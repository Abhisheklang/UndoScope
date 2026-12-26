use crate::diff;
use crate::prose;
use crate::semantic;
use crate::store::{now_millis, FileSummary, Store, Version};
use ignore::{Walk, WalkBuilder};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, PartialEq)]
pub enum Outcome {
    Unchanged,
    Captured(i64),
    Deleted(i64),
}

// The largest file capture will read into memory and store, by
// default. A watched folder with a multi-GB log or VM image in it
// used to be read whole, chunked, and stored version after version
// with no limit anywhere. Files over the cap get a too-large marker
// version naming their size, so the timeline says plainly that the
// file was seen and not captured, instead of pretending it is not
// there. UNDOSCOPE_MAX_FILE_MB raises or lowers the cap; 0 removes
// it, at the operator's own risk.
pub const DEFAULT_MAX_CAPTURE_BYTES: u64 = 64 * 1024 * 1024;

pub fn max_capture_bytes() -> Option<u64> {
    match std::env::var("UNDOSCOPE_MAX_FILE_MB") {
        Ok(text) => match text.trim().parse::<u64>() {
            Ok(0) => None,
            Ok(mb) => Some(mb.saturating_mul(1024 * 1024)),
            Err(_) => Some(DEFAULT_MAX_CAPTURE_BYTES),
        },
        Err(_) => Some(DEFAULT_MAX_CAPTURE_BYTES),
    }
}

// Paths inside the store are stored relative to the watched root, always
// with forward slashes so the index reads the same on every platform.
// A path that is not valid UTF-8 has no exact recorded form: it
// returns None here and capture refuses it loudly, rather than a
// lossy conversion merging two different names into one history and
// restoring to a mangled name.
pub fn rel_string(root: &Path, abs: &Path) -> Option<String> {
    let rel = abs.strip_prefix(root).ok()?;
    if rel.as_os_str().is_empty() {
        return None;
    }
    let text = rel.to_str()?;
    #[cfg(windows)]
    let text = text.replace('\\', "/");
    #[cfg(not(windows))]
    let text = text.to_string();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

fn rel_or_err(root: &Path, abs: &Path) -> io::Result<Option<String>> {
    if abs.strip_prefix(root).is_err() {
        return Ok(None);
    }
    match rel_string(root, abs) {
        Some(rel) => Ok(Some(rel)),
        None => {
            if abs == root {
                Ok(None)
            } else {
                Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "{} is not valid UTF-8, so its history cannot be recorded exactly; it was not captured",
                        abs.display()
                    ),
                ))
            }
        }
    }
}

#[cfg(unix)]
fn mode_of(meta: &fs::Metadata) -> Option<i64> {
    use std::os::unix::fs::PermissionsExt;
    Some((meta.permissions().mode() & 0o7777) as i64)
}

#[cfg(not(unix))]
fn mode_of(_meta: &fs::Metadata) -> Option<i64> {
    None
}

fn mtime_of(meta: &fs::Metadata) -> Option<i64> {
    meta.modified().ok().and_then(|t| {
        t.duration_since(std::time::UNIX_EPOCH)
            .ok()
            .map(|d| d.as_millis() as i64)
    })
}

// Reads a regular file without following a symlink swapped in after
// the caller's check, without blocking on a FIFO, and without
// reading past the capture cap. On Unix the open itself refuses
// symlinks (O_NOFOLLOW) and does not block (O_NONBLOCK), and the
// handle is then checked to be a regular file. Other platforms
// check the metadata before and after the open; the window is
// narrower than it was and is named in the report.
fn read_capture_file(abs: &Path, cap: Option<u64>) -> io::Result<Vec<u8>> {
    use std::io::Read;
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(target_os = "macos")]
        const O_NONBLOCK: i32 = 0x0004;
        #[cfg(not(target_os = "macos"))]
        const O_NONBLOCK: i32 = 0o4000;
        #[cfg(target_os = "macos")]
        const O_NOFOLLOW: i32 = 0x0100;
        #[cfg(not(target_os = "macos"))]
        const O_NOFOLLOW: i32 = 0o400000;
        options.custom_flags(O_NOFOLLOW | O_NONBLOCK);
    }
    let mut file = options.open(abs)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a regular file", abs.display()),
        ));
    }
    if let Some(cap) = cap {
        if meta.len() > cap {
            return Err(too_large_error(abs, meta.len(), cap));
        }
    }
    let limit = cap.map(|c| c + 1).unwrap_or(u64::MAX);
    let mut bytes = Vec::new();
    file.by_ref().take(limit).read_to_end(&mut bytes)?;
    if let Some(cap) = cap {
        if bytes.len() as u64 > cap {
            return Err(too_large_error(abs, bytes.len() as u64, cap));
        }
    }
    Ok(bytes)
}

fn too_large_error(abs: &Path, size: u64, cap: u64) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "{} is {size} bytes, over the {cap} byte capture limit (UNDOSCOPE_MAX_FILE_MB changes it)",
            abs.display()
        ),
    )
}


// Records a symlink state: the target text is the content, the kind
// says it is a link, so a restore can recreate the link instead of
// writing the target text as a file or losing the link entirely.
fn record_symlink(
    store: &mut Store,
    rel: &str,
    abs: &Path,
    kind: &str,
) -> io::Result<i64> {
    let target = fs::read_link(abs)?;
    let target_text = target.to_str().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "the symlink at {} points at a path that is not valid UTF-8, so it cannot be recorded exactly",
                abs.display()
            ),
        )
    })?;
    let bytes = target_text.as_bytes().to_vec();
    store.with_write_lock(|store| {
        let hash = store.put_content(&bytes)?;
        store.add_version(
            rel,
            Some(&hash),
            bytes.len() as i64,
            kind,
            None,
            None,
            now_millis(),
        )
    })
}

// Records the current state of one file. If the content matches the latest
// recorded version this is a no-op for the timeline, which is what makes
// rescans and chatty filesystem events cheap, but the content is still
// handed to the store so a damaged or missing chunk file is rewritten
// from the bytes in hand instead of staying damaged forever.
pub fn capture_path(store: &mut Store, root: &Path, abs: &Path) -> io::Result<Outcome> {
    capture_path_with_cap(store, root, abs, max_capture_bytes())
}

pub fn capture_path_with_cap(
    store: &mut Store,
    root: &Path,
    abs: &Path,
    cap: Option<u64>,
) -> io::Result<Outcome> {
    let rel = match rel_or_err(root, abs)? {
        Some(r) => r,
        None => return Ok(Outcome::Unchanged),
    };
    let prev = store.latest_version(&rel)?;
    let link_meta = fs::symlink_metadata(abs).ok();
    // A symlink is not followed: its target may live outside the
    // folder. But a recorded file replaced by a symlink has changed
    // state, and that change is recorded as a symlink version, not
    // silently left as the old content and not read through.
    if link_meta
        .as_ref()
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return match &prev {
            Some(p) if p.kind == "symlink" => {
                let target = fs::read_link(abs)?;
                let same = target
                    .to_str()
                    .map(|t| {
                        p.hash.as_deref()
                            == Some(blake3::hash(t.as_bytes()).to_hex().to_string().as_str())
                    })
                    .unwrap_or(false);
                if same {
                    Ok(Outcome::Unchanged)
                } else {
                    Ok(Outcome::Captured(record_symlink(
                        store, &rel, abs, "symlink",
                    )?))
                }
            }
            Some(p) if p.hash.is_some() || p.kind == "too-large" => Ok(Outcome::Captured(
                record_symlink(store, &rel, abs, "symlink")?,
            )),
            _ => Ok(Outcome::Unchanged),
        };
    }
    if link_meta.is_none() {
        return match prev {
            Some(p) if p.hash.is_some() || p.kind == "too-large" => {
                let id = store.with_write_lock(|store| {
                    let id = store.add_version(
                        &rel,
                        None,
                        0,
                        "deleted",
                        None,
                        None,
                        now_millis(),
                    )?;
                    store.add_events(id, &[semantic::file_deleted()])?;
                    Ok(id)
                })?;
                Ok(Outcome::Deleted(id))
            }
            _ => Ok(Outcome::Unchanged),
        };
    }
    let Some(meta) = link_meta else {
        return Ok(Outcome::Unchanged);
    };
    if !meta.is_file() {
        // A directory or device where a file was. Capture records
        // nothing for it; restore and rewind refuse to overwrite it
        // because their snapshot cannot capture it either.
        return Ok(Outcome::Unchanged);
    }
    if let Some(cap) = cap {
        if meta.len() > cap {
            let size = meta.len() as i64;
            let mtime = mtime_of(&meta);
            if let Some(p) = &prev {
                if p.kind == "too-large" && p.size == size && p.mtime_ms == mtime {
                    return Ok(Outcome::Unchanged);
                }
            }
            let id = store.add_version_meta(
                &rel,
                None,
                size,
                "too-large",
                None,
                None,
                now_millis(),
                mode_of(&meta),
                mtime,
            )?;
            return Ok(Outcome::Captured(id));
        }
    }
    let bytes = match read_capture_file(abs, cap) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            // Vanished between the check and the read. The next
            // event or sweep records the deletion with full context.
            return Ok(Outcome::Unchanged);
        }
        // A read error is reported, not swallowed as Unchanged: a
        // file that cannot be read is not a file that did not
        // change, and scan and sweep isolate the error per file.
        Err(e) => return Err(e),
    };
    let hash = blake3::hash(&bytes).to_hex().to_string();
    if let Some(p) = &prev {
        if p.hash.as_deref() == Some(hash.as_str()) && p.kind != "symlink" {
            // Self-heal any damaged chunk from the bytes in hand.
            store.put_content(&bytes)?;
            // A permission change with no content change is still a
            // state change a restore should be able to undo.
            let mode = mode_of(&meta);
            if mode.is_some() && p.mode.is_some() && mode != p.mode {
                let id = record(
                    store,
                    &rel,
                    &bytes,
                    "modified",
                    prev.as_ref(),
                    mode,
                    mtime_of(&meta),
                )?;
                return Ok(Outcome::Captured(id));
            }
            return Ok(Outcome::Unchanged);
        }
    }
    let kind = match &prev {
        None => "created",
        Some(p) if p.hash.is_none() && p.kind != "too-large" => "created",
        Some(_) => "modified",
    };
    let id = record(
        store,
        &rel,
        &bytes,
        kind,
        prev.as_ref(),
        mode_of(&meta),
        mtime_of(&meta),
    )?;
    Ok(Outcome::Captured(id))
}

#[allow(clippy::too_many_arguments)]
fn record(
    store: &mut Store,
    rel: &str,
    bytes: &[u8],
    kind: &str,
    prev: Option<&Version>,
    mode: Option<i64>,
    mtime_ms: Option<i64>,
) -> io::Result<i64> {
    let counts = match prev {
        Some(p) if p.kind != "symlink" => match &p.hash {
            Some(old_hash) => store
                .read_content(old_hash)
                .ok()
                .and_then(|old| diff::line_counts(&old, bytes)),
            None => None,
        },
        _ => None,
    };
    let (added, removed) = match counts {
        Some((a, r)) => (Some(a), Some(r)),
        None => (None, None),
    };
    // Content, version, and events land in one transaction under
    // the store write lock. A failure attaching events no longer
    // leaves a version that the next capture sees as latest and
    // never names, and prune cannot interleave with the recording.
    let rel_owned = rel.to_string();
    let bytes_owned = bytes.to_vec();
    let kind_owned = kind.to_string();
    let prev_owned = prev.cloned();
    store.with_write_lock(|store| {
        let hash = store.put_content(&bytes_owned)?;
        let id = store.add_version_meta(
            &rel_owned,
            Some(&hash),
            bytes_owned.len() as i64,
            &kind_owned,
            added,
            removed,
            now_millis(),
            mode,
            mtime_ms,
        )?;
        attach_events(
            store,
            id,
            &rel_owned,
            &bytes_owned,
            &kind_owned,
            prev_owned.as_ref(),
        )?;
        Ok(id)
    })
}

fn attach_events(
    store: &Store,
    version_id: i64,
    rel: &str,
    bytes: &[u8],
    kind: &str,
    prev: Option<&crate::store::Version>,
) -> io::Result<()> {
    match kind {
        "created" => {
            let mut events = vec![semantic::file_created()];
            let hash = blake3::hash(bytes).to_hex().to_string();
            if let Some(old_path) = store.deleted_path_for_hash(&hash, rel)? {
                events.push(semantic::file_renamed(&old_path));
            }
            store.add_events(version_id, &events)
        }
        "modified" | "snapshot" | "restored" => {
            let events = match prev {
                Some(p) => match &p.hash {
                    Some(old_hash) => store
                        .read_content(old_hash)
                        .map(|old| {
                            if prose::is_prose(rel) {
                                prose::analyze_prose(rel, &old, bytes)
                            } else {
                                semantic::analyze(rel, &old, bytes)
                            }
                        })
                        .unwrap_or_default(),
                    None => Vec::new(),
                },
                None => Vec::new(),
            };
            if events.is_empty() {
                return Ok(());
            }
            store.add_events(version_id, &events)
        }
        _ => Ok(()),
    }
}

// The newest recorded content of a file strictly before a version:
// what a modified or deleted version changed away from.
fn content_before(store: &Store, path: &str, version_id: i64) -> Option<Vec<u8>> {
    let history = store.versions_for(path).ok()?;
    let prev = history.iter().filter(|v| v.id < version_id).max_by_key(|v| v.id)?;
    let hash = prev.hash.as_ref()?;
    store.read_content(hash).ok()
}

struct MoveCandidate {
    version_id: i64,
    path: String,
    func: semantic::LooseFn,
    // A function-removed or function-added row exists on the version
    // and is taken back when the pair matches.
    event_row: bool,
}

// Cross-file move detection, run once over a batch of versions captured
// together: one scan, or one debounce window of the watcher. A function
// that disappears from one file and a highly similar one that appears
// in another file in the same batch are reported as one move, on both
// files, instead of a removal here and an addition there. The matching
// is the rename matching from the semantic engine, so a function that
// was edited on the way still pairs up, and the confidence is the
// rename score. Changes that land in separate batches are never
// paired: the window is the evidence, and outside it there is none.
pub fn cross_file_moves(store: &Store, version_ids: &[i64]) -> io::Result<usize> {
    let mut removals: Vec<MoveCandidate> = Vec::new();
    let mut additions: Vec<MoveCandidate> = Vec::new();
    // Created files are parsed only if the batch also removed
    // something; in a plain scan of new files there is nothing to pair.
    let mut created: Vec<(i64, String, Vec<u8>)> = Vec::new();

    for &id in version_ids {
        let Some(v) = store.version_by_id(id)? else {
            continue;
        };
        match v.kind.as_str() {
            "modified" => {
                let events = store.events_for_version(id)?;
                let removed: Vec<&str> = events
                    .iter()
                    .filter(|e| e.kind == "function-removed")
                    .map(|e| e.subject.as_str())
                    .collect();
                let added: Vec<&str> = events
                    .iter()
                    .filter(|e| e.kind == "function-added")
                    .map(|e| e.subject.as_str())
                    .collect();
                if !removed.is_empty() {
                    if let Some(old) = content_before(store, &v.path, id) {
                        let fns = semantic::functions_in(&v.path, &old);
                        for name in removed {
                            if let Some(f) = fns.iter().find(|f| f.name == name) {
                                removals.push(MoveCandidate {
                                    version_id: id,
                                    path: v.path.clone(),
                                    func: f.clone(),
                                    event_row: true,
                                });
                            }
                        }
                    }
                }
                if !added.is_empty() {
                    if let Some(hash) = &v.hash {
                        if let Ok(bytes) = store.read_content(hash) {
                            let fns = semantic::functions_in(&v.path, &bytes);
                            for name in added {
                                if let Some(f) = fns.iter().find(|f| f.name == name) {
                                    additions.push(MoveCandidate {
                                        version_id: id,
                                        path: v.path.clone(),
                                        func: f.clone(),
                                        event_row: true,
                                    });
                                }
                            }
                        }
                    }
                }
            }
            "deleted" => {
                if let Some(old) = content_before(store, &v.path, id) {
                    for f in semantic::functions_in(&v.path, &old) {
                        removals.push(MoveCandidate {
                            version_id: id,
                            path: v.path.clone(),
                            func: f,
                            event_row: false,
                        });
                    }
                }
            }
            "created" => {
                if let Some(hash) = &v.hash {
                    if let Ok(bytes) = store.read_content(hash) {
                        created.push((id, v.path.clone(), bytes));
                    }
                }
            }
            _ => {}
        }
    }
    if !removals.is_empty() {
        for (id, path, bytes) in &created {
            for f in semantic::functions_in(path, bytes) {
                additions.push(MoveCandidate {
                    version_id: *id,
                    path: path.clone(),
                    func: f,
                    event_row: false,
                });
            }
        }
    }
    if removals.is_empty() || additions.is_empty() {
        return Ok(0);
    }

    let mut scored: Vec<(f64, usize, usize)> = Vec::new();
    for (r, rem) in removals.iter().enumerate() {
        for (a, add) in additions.iter().enumerate() {
            if rem.path == add.path {
                continue;
            }
            if let Some(score) = semantic::rename_match(&rem.func, &add.func) {
                scored.push((score, r, a));
            }
        }
    }
    scored.sort_by(|x, y| y.0.partial_cmp(&x.0).unwrap_or(std::cmp::Ordering::Equal));
    // The delete-and-replace of events lands under the store write
    // lock, so prune cannot remove a version between the two.
    store.with_write_lock_ref(|store| {
    let mut used_old: HashSet<usize> = HashSet::new();
    let mut used_new: HashSet<usize> = HashSet::new();
    let mut made = 0;
    for (score, r, a) in scored {
        if used_old.contains(&r) || used_new.contains(&a) {
            continue;
        }
        used_old.insert(r);
        used_new.insert(a);
        let rem = &removals[r];
        let add = &additions[a];
        if rem.event_row {
            store.delete_event(rem.version_id, "function-removed", &rem.func.name)?;
        }
        if add.event_row {
            store.delete_event(add.version_id, "function-added", &add.func.name)?;
        }
        let (out_detail, in_detail) = if rem.func.name == add.func.name {
            (
                format!("to `{}`", add.path),
                format!("from `{}`", rem.path),
            )
        } else {
            (
                format!("to `{}` as `{}`", add.path, add.func.name),
                format!("from `{}` (was `{}`)", rem.path, rem.func.name),
            )
        };
        store.add_events(
            rem.version_id,
            &[semantic::SemEvent::detected(
                "block-moved-across-files",
                &rem.func.name,
                &out_detail,
                score,
            )],
        )?;
        store.add_events(
            add.version_id,
            &[semantic::SemEvent::detected(
                "block-moved-across-files",
                &add.func.name,
                &in_detail,
                score,
            )],
        )?;
        made += 1;
    }
    Ok(made)
    })
}

// Records the current state of a file as a snapshot version, even when that
// state is already the latest recorded version. Restore uses this so the
// timeline always shows the exact state a restore overwrote, and that state
// stays one restore away. When the file already matches the restore target
// there is nothing to snapshot.
pub fn capture_snapshot(
    store: &mut Store,
    root: &Path,
    abs: &Path,
    target_hash: Option<&str>,
) -> io::Result<()> {
    let rel = match rel_or_err(root, abs)? {
        Some(r) => r,
        None => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} is outside the watched folder", abs.display()),
            ))
        }
    };
    let prev = store.latest_version(&rel)?;
    // Fail closed. Whatever is at the path now must be recorded
    // before anything overwrites it: a symlink is recorded as a
    // symlink, an absence as an absence, a regular file as its
    // content. A directory, an unreadable file, or a file over the
    // capture limit cannot be snapshotted, so the restore or
    // rewind that asked for the snapshot is refused instead of
    // destroying the only copy and calling it undoable.
    let meta = match fs::symlink_metadata(abs) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if target_hash.is_some() {
                store.add_version(&rel, None, 0, "snapshot", None, None, now_millis())?;
            }
            return Ok(());
        }
        Err(e) => return Err(e),
    };
    if meta.file_type().is_symlink() {
        let target = fs::read_link(abs)?;
        let same_as_target = target
            .to_str()
            .map(|t| {
                target_hash
                    == Some(blake3::hash(t.as_bytes()).to_hex().to_string().as_str())
            })
            .unwrap_or(false);
        if !same_as_target {
            record_symlink(store, &rel, abs, "symlink")?;
        }
        return Ok(());
    }
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "{} is not a regular file, so its current state cannot be captured before overwriting it; nothing was changed",
                abs.display()
            ),
        ));
    }
    let bytes = read_capture_file(abs, max_capture_bytes()).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!(
                "the current state of {} could not be captured ({e}); nothing was changed",
                abs.display()
            ),
        )
    })?;
    let hash = blake3::hash(&bytes).to_hex().to_string();
    if Some(hash.as_str()) == target_hash {
        // Already holding the target content. Still make sure the
        // store really holds it, healing any damaged chunk.
        store.put_content(&bytes)?;
        return Ok(());
    }
    record(
        store,
        &rel,
        &bytes,
        "snapshot",
        prev.as_ref(),
        mode_of(&meta),
        mtime_of(&meta),
    )?;
    Ok(())
}

// Walks a folder and captures everything in it, then runs the
// cross-file move check over the scan as one capture window. Used for
// the initial scan when watching starts and to sweep up a directory
// that appeared in a burst. The .git folder and the store itself (if
// it sits inside the root) are never captured.
pub fn scan_tree(store: &mut Store, root: &Path) -> io::Result<usize> {
    let (count, batch) = scan_tree_ids(store, root)?;
    cross_file_moves(store, &batch)?;
    Ok(count)
}

fn canonical_root(root: &Path) -> PathBuf {
    root.canonicalize().unwrap_or_else(|_| root.to_path_buf())
}

// Directory names that hold machine-generated content: dependency
// trees, build output, tool caches. They are never captured, on top
// of whatever .gitignore says, because their contents are regenerated
// by tools and watching them drowns the history that matters. The
// list stays tight on purpose: names like dist or build are not on
// it, because those hold hand-written files often enough.
pub fn builtin_skip_dir(name: &std::ffi::OsStr) -> bool {
    matches!(
        name.to_str(),
        Some(
            "node_modules"
                | "target"
                | "__pycache__"
                | ".cache"
                | ".venv"
                | "venv"
                | ".next"
                | ".turbo"
                | ".gradle"
                | ".pytest_cache"
                | ".mypy_cache"
        )
    )
}

// The one tree walk every scan shares: .gitignore rules apply, the
// .git folder, the built-in skip list and the store itself (if it
// sits inside the root) are never entered.
fn build_walker(root: &Path, store_dir: &Path) -> Walk {
    // Canonical on both sides. A relative or symlinked --store
    // inside the watched folder used to defeat this exclusion, and
    // the store captured its own index and chunks as they changed.
    let store_dir = store_dir
        .canonicalize()
        .unwrap_or_else(|_| store_dir.to_path_buf());
    WalkBuilder::new(root)
        .hidden(false)
        .follow_links(false)
        .require_git(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(false)
        .parents(false)
        .filter_entry(move |entry| {
            let p = entry.path();
            if p.file_name().map(|n| n == ".git").unwrap_or(false) {
                return false;
            }
            // Depth 0 is the root itself: a folder named like a skip
            // entry is still watchable when it is the chosen root.
            if entry.depth() > 0
                && entry.file_type().map(|t| t.is_dir()).unwrap_or(false)
                && p.file_name().map(builtin_skip_dir).unwrap_or(false)
            {
                return false;
            }
            if p.starts_with(&store_dir) {
                return false;
            }
            if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                if let Ok(canonical) = p.canonicalize() {
                    if canonical.starts_with(&store_dir) {
                        return false;
                    }
                }
            }
            true
        })
        .build()
}

// The scan without the cross-file check, returning the captured
// version ids, for callers that fold more captures into the same
// window before checking (the watcher, after a directory burst, has
// deletions of its own to add).
pub fn scan_tree_ids(store: &mut Store, root: &Path) -> io::Result<(usize, Vec<i64>)> {
    let root = canonical_root(root);
    let store_dir = store.dir().to_path_buf();
    let mut count = 0;
    let mut batch: Vec<i64> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    for entry in build_walker(&root, &store_dir) {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                errors.push(e.to_string());
                continue;
            }
        };
        let is_file = entry.file_type().map(|t| t.is_file()).unwrap_or(false);
        let is_link = entry.file_type().map(|t| t.is_symlink()).unwrap_or(false);
        if is_file || is_link {
            // One bad file must not abort the scan: an unreadable
            // file, a non-UTF8 name, or a wedged content is logged
            // and the rest of the tree is still captured.
            match capture_path(store, &root, entry.path()) {
                Ok(Outcome::Captured(id)) => {
                    count += 1;
                    batch.push(id);
                }
                Ok(_) => {}
                Err(e) => errors.push(format!("{}: {e}", entry.path().display())),
            }
        }
    }
    for error in &errors {
        eprintln!("undoscope: scan skipped {error}");
    }
    Ok((count, batch))
}

// Could this file have changed since its latest version was captured?
// No, if the size still matches and the file's mtime is no newer than
// the capture time: any write after the capture would have moved the
// mtime past it. Tools that set an mtime backwards (cp -p, tar) can
// defeat the check, which is why it only skips the read; the watcher
// events remain the primary path and a full scan still reads
// everything.
fn unchanged_since(abs: &Path, latest: &FileSummary) -> bool {
    let Ok(meta) = fs::metadata(abs) else {
        return false;
    };
    if meta.len() as i64 != latest.latest_size {
        return false;
    }
    let Ok(mtime) = meta.modified() else {
        return false;
    };
    let mtime_ms = mtime
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(i64::MAX);
    mtime_ms <= latest.latest_at
}

// The watcher's safety net. Filesystem events are the fast path, but
// an event can be lost (a full OS queue, a read that failed while the
// file was mid-write) and a lost event used to mean a lost version:
// nothing ever looked at that path again. The sweep walks the tree on
// an interval and records whatever the events missed, deletions
// included. It stays cheap on a settled tree because unchanged files
// are settled by stat alone and never read; only a file that fails
// the check goes through the full capture path, which hashes the
// content and decides for sure.
pub fn sweep_tree(store: &mut Store, root: &Path) -> io::Result<usize> {
    Ok(sweep_changes(store, root)?.len())
}

// The sweep itself, naming what it captured: each change it records,
// as (recorded path, was a deletion). The watcher prints these so a
// sweep capture is as visible in its output as an event capture; the
// count alone used to leave it silent about which files it had seen.
// A snapshot of the tree as it stands: recorded path to (size,
// mtime). The watcher takes one when capture resumes after a pause,
// so changes made while paused are the new baseline and are not
// captured on resume or by later sweeps. A file that changes again
// after the baseline is captured normally.
pub fn tree_baseline(root: &Path, store_dir: &Path) -> HashMap<String, (i64, i64)> {
    let root = canonical_root(root);
    let mut out = HashMap::new();
    for entry in build_walker(&root, store_dir) {
        let Ok(entry) = entry else { continue };
        if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
            continue;
        }
        if let Some(rel) = rel_string(&root, entry.path()) {
            if let Ok(meta) = entry.metadata() {
                out.insert(
                    rel,
                    (meta.len() as i64, mtime_of(&meta).unwrap_or(0)),
                );
            }
        }
    }
    out
}

pub fn sweep_changes(store: &mut Store, root: &Path) -> io::Result<Vec<(String, bool)>> {
    sweep_changes_excluding(store, root, &mut None)
}

pub fn sweep_changes_excluding(
    store: &mut Store,
    root: &Path,
    baseline: &mut Option<HashMap<String, (i64, i64)>>,
) -> io::Result<Vec<(String, bool)>> {
    let root = canonical_root(root);
    let store_dir = store.dir().to_path_buf();
    let latest: HashMap<String, FileSummary> = store
        .file_summaries()?
        .into_iter()
        .map(|s| (s.path.clone(), s))
        .collect();
    let mut seen: HashSet<String> = HashSet::new();
    let mut batch: Vec<i64> = Vec::new();
    let mut changes: Vec<(String, bool)> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    for entry in build_walker(&root, &store_dir) {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                errors.push(e.to_string());
                continue;
            }
        };
        let is_file = entry.file_type().map(|t| t.is_file()).unwrap_or(false);
        let is_link = entry.file_type().map(|t| t.is_symlink()).unwrap_or(false);
        if !is_file && !is_link {
            continue;
        }
        let abs = entry.path();
        let Some(rel) = rel_string(&root, abs) else {
            errors.push(format!(
                "{}: not valid UTF-8, not captured",
                abs.display()
            ));
            continue;
        };
        seen.insert(rel.clone());
        if is_file {
            if let Some(baseline) = baseline.as_mut() {
                if let Ok(meta) = fs::metadata(abs) {
                    let stat = (meta.len() as i64, mtime_of(&meta).unwrap_or(0));
                    if baseline.get(&rel) == Some(&stat) {
                        continue;
                    }
                    baseline.remove(&rel);
                }
            }
        }
        if is_file {
            if let Some(sum) = latest.get(&rel) {
                if sum.latest_kind != "deleted"
                    && sum.latest_kind != "symlink"
                    && unchanged_since(abs, sum)
                {
                    continue;
                }
            }
        }
        match capture_path(store, &root, abs) {
            Ok(Outcome::Captured(id)) => {
                changes.push((rel, false));
                batch.push(id);
            }
            Ok(Outcome::Deleted(id)) => {
                changes.push((rel, true));
                batch.push(id);
            }
            Ok(Outcome::Unchanged) => {}
            Err(e) => errors.push(format!("{}: {e}", abs.display())),
        }
    }
    // Files the index knows but the walk never met. Gone from disk
    // means a deletion to record; still there in any form (an
    // ignore rule changed, or it became a symlink the walk does not
    // yield as a file) means capture_path decides its state. One
    // failure does not stop the rest or the cross-file check.
    for path in latest.keys() {
        if seen.contains(path) {
            continue;
        }
        let abs = root.join(path);
        // A regular file the walk did not yield is ignored or
        // skipped now; capturing it here would override the ignore
        // rules. Only an absence or a symlink (a state change the
        // walk may not surface) is decided here.
        match fs::symlink_metadata(&abs) {
            Ok(m) if m.is_file() => continue,
            Ok(m) if m.is_dir() => continue,
            _ => {}
        }
        // A file absent from the pause baseline was deleted while
        // paused (or never present); recording its deletion now
        // would capture paused-period state.
        if let Some(baseline) = baseline.as_mut() {
            if !baseline.contains_key(path) {
                continue;
            }
            baseline.remove(path);
        }
        match capture_path(store, &root, &abs) {
            Ok(Outcome::Captured(id)) => {
                changes.push((path.clone(), false));
                batch.push(id);
            }
            Ok(Outcome::Deleted(id)) => {
                changes.push((path.clone(), true));
                batch.push(id);
            }
            Ok(Outcome::Unchanged) => {}
            Err(e) => errors.push(format!("{}: {e}", abs.display())),
        }
    }
    for error in &errors {
        eprintln!("undoscope: sweep skipped {error}");
    }
    cross_file_moves(store, &batch)?;
    Ok(changes)
}

// What a folder rewind did, per file. started_at is kept for the
// undo hint older callers print (started_at - 1): snapshots are
// stamped strictly after everything recorded before the rewind and
// post-rewind captures strictly after the snapshots, so that hint
// lands exactly on the snapshot batch even when the whole rewind
// happens inside one millisecond. undo_at names that moment
// directly.
#[derive(Debug, Default)]
pub struct RewindReport {
    pub restored: usize, // files put back to an earlier state
    pub removed: usize,  // files deleted because they did not exist yet then
    pub unchanged: usize,
    pub started_at: i64,
    pub undo_at: i64,
    // Per-file failures and files left alone, in plain words.
    pub failed: Vec<String>,
    pub dry_run: bool,
}

// The on-disk path a recorded file maps to, with the escapes closed
// off. Recorded paths are relative by construction, but the index is
// only a file: a store made by someone else can name absolute paths
// or .. segments, and a folder can gain a symlink where a directory
// used to be. Neither may turn a restore or a rewind into a write or
// a deletion outside the watched folder.
fn target_path(root: &Path, rel: &str) -> io::Result<PathBuf> {
    let escapes = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("the recorded path {rel} would land outside the watched folder"),
        )
    };
    let mut abs = root.to_path_buf();
    let mut parts: Vec<&std::ffi::OsStr> = Vec::new();
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(part) => {
                parts.push(part);
                abs.push(part);
            }
            Component::CurDir => {}
            _ => return Err(escapes()),
        }
    }
    if parts.is_empty() {
        return Err(escapes());
    }
    // A parent that already exists must be a real directory: writing
    // through a symlinked one leaves the folder just the same.
    let mut cur = root.to_path_buf();
    for part in &parts[..parts.len() - 1] {
        cur.push(part);
        if let Ok(md) = fs::symlink_metadata(&cur) {
            if md.file_type().is_symlink() || !md.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "the recorded path {rel} passes through {}, which is not a real folder inside the watched folder",
                        cur.display()
                    ),
                ));
            }
        }
    }
    Ok(abs)
}

// Writes a file's restored content atomically: a unique temp file
// in the same folder, synced, then renamed over the target, so a
// crash mid-restore leaves the old file or the new one, never half
// of each. A symlink at the path is replaced, never written
// through. Permission bits come from the recorded version when it
// has them, else from the file being replaced, so the executable
// bit survives a restore. Ownership, xattrs, and mtime are not
// recorded and are not restored; the usage text says so.
fn write_restored(abs: &Path, bytes: &[u8], mode: Option<i64>) -> io::Result<()> {
    use std::io::Write;
    let parent = abs.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "restore target has no parent folder")
    })?;
    fs::create_dir_all(parent)?;
    let existing_mode = fs::symlink_metadata(abs)
        .ok()
        .filter(|m| m.is_file())
        .and_then(|m| mode_of(&m));
    let want_mode = mode.or(existing_mode);
    let mut rand = [0u8; 8];
    {
        use chacha20poly1305::aead::rand_core::RngCore;
        chacha20poly1305::aead::OsRng.fill_bytes(&mut rand);
    }
    let tmp = parent.join(format!(
        ".undoscope-restore-{}-{}",
        std::process::id(),
        rand.iter().map(|b| format!("{b:02x}")).collect::<String>()
    ));
    let write_tmp = (|| -> io::Result<()> {
        let mut file = fs::File::create(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        #[cfg(unix)]
        if let Some(mode) = want_mode {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(mode as u32 & 0o7777))?;
        }
        Ok(())
    })();
    if let Err(e) = write_tmp {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    // Rename over the target. On Windows that fails while the
    // target exists, so remove it first there; the snapshot taken
    // before the restore is what makes that window recoverable.
    #[cfg(windows)]
    if fs::symlink_metadata(abs).is_ok() {
        if let Err(e) = fs::remove_file(abs) {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
    }
    match fs::rename(&tmp, abs) {
        Ok(()) => {
            #[cfg(unix)]
            if let Ok(dir) = fs::File::open(parent) {
                let _ = dir.sync_all();
            }
            Ok(())
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

fn remove_current(abs: &Path) -> io::Result<()> {
    match fs::symlink_metadata(abs) {
        Ok(m) if m.is_dir() && !m.file_type().is_symlink() => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is a folder, not a file; it was left alone", abs.display()),
        )),
        Ok(_) => fs::remove_file(abs),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn apply_symlink(abs: &Path, target_text: &str) -> io::Result<()> {
    if let Some(parent) = abs.parent() {
        fs::create_dir_all(parent)?;
    }
    remove_current(abs)?;
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target_text, abs)
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(target_text, abs).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!(
                    "recreating the symlink at {} failed ({e}); Windows may require developer mode or an elevated prompt for symlinks",
                    abs.display()
                ),
            )
        })
    }
    #[cfg(not(any(unix, windows)))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "recreating a symlink is not supported on this platform",
        ))
    }
}

// Puts one file into the state a target version describes, assuming the
// current state has already been snapshotted by the caller.
fn apply_state(store: &Store, root: &Path, target: &Version) -> io::Result<()> {
    let abs = target_path(root, &target.path)?;
    if target.kind == "too-large" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "{} was recorded as too large to capture, so there is no content to restore",
                target.path
            ),
        ));
    }
    match &target.hash {
        Some(hash) => {
            let bytes = store.read_content(hash)?;
            if target.kind == "symlink" {
                let text = String::from_utf8(bytes).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("the recorded symlink target for {} is damaged", target.path),
                    )
                })?;
                apply_symlink(&abs, &text)
            } else {
                write_restored(&abs, &bytes, target.mode)
            }
        }
        None => remove_current(&abs),
    }
}

// After a restore or rewind, the newest version must describe the
// state the file is actually in, or prune can delete the live
// file's history and the timeline misstates the present. Capturing
// the file normally does that; when it cannot (the restored file
// is over the capture limit, so capture records a too-large
// marker), a restored version naming the target content is
// recorded directly.
fn ensure_latest_state(
    store: &mut Store,
    root: &Path,
    abs: &Path,
    rel: &str,
    target: Option<&Version>,
) -> io::Result<()> {
    let _ = capture_path(store, root, abs)?;
    let latest = store.latest_version(rel)?;
    match target {
        Some(t) => {
            let describes = match (&latest, &t.hash) {
                (Some(l), Some(h)) => l.hash.as_deref() == Some(h.as_str()),
                (Some(l), None) => l.hash.is_none(),
                _ => false,
            };
            if !describes {
                store.add_version_meta(
                    rel,
                    t.hash.as_deref(),
                    t.size,
                    if t.hash.is_some() { "restored" } else { "deleted" },
                    None,
                    None,
                    now_millis(),
                    t.mode,
                    None,
                )?;
            }
        }
        None => {
            if let Some(l) = latest {
                if l.hash.is_some() {
                    store.add_version(rel, None, 0, "deleted", None, None, now_millis())?;
                }
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum RewindAction {
    Restore,
    Remove,
    Unchanged,
    LeaveAlone,
}

struct RewindPlan {
    path: String,
    abs: PathBuf,
    target: Option<Version>,
    action: RewindAction,
}

// Works out what a rewind would do to every recorded file, and
// validates all of it before anything is mutated: target paths,
// target contents readable and hash-verified, current states
// snapshot-able. A failure anywhere is a failure of the whole
// rewind, reported with every problem named, instead of a
// half-rewound folder and one error line.
fn plan_rewind(
    store: &Store,
    root: &Path,
    at_millis: i64,
) -> io::Result<(Vec<RewindPlan>, Vec<String>)> {
    let mut plans = Vec::new();
    let mut failures = Vec::new();
    for path in store.all_paths()? {
        let target = store.version_at(&path, at_millis)?;
        let abs = match target_path(root, &path) {
            Ok(abs) => abs,
            Err(e) => {
                failures.push(e.to_string());
                continue;
            }
        };
        // Current state must be snapshot-able if it exists.
        let current_meta = fs::symlink_metadata(&abs).ok();
        let mut snapshot_able = true;
        if let Some(meta) = &current_meta {
            if meta.file_type().is_symlink() {
                if fs::read_link(&abs)
                    .map(|t| t.to_str().is_none())
                    .unwrap_or(true)
                {
                    failures.push(format!(
                        "{path}: the current symlink target is not valid UTF-8 and cannot be captured before overwriting it"
                    ));
                    snapshot_able = false;
                }
            } else if meta.is_file() {
                if let Err(e) = read_capture_file(&abs, max_capture_bytes()) {
                    failures.push(format!(
                        "{path}: the current state cannot be captured ({e})"
                    ));
                    snapshot_able = false;
                }
            } else {
                failures.push(format!(
                    "{path}: a folder or special file is in the way and cannot be captured before overwriting it"
                ));
                snapshot_able = false;
            }
        }
        if !snapshot_able {
            continue;
        }
        let current_hash: Option<String> = match &current_meta {
            Some(meta) if meta.file_type().is_symlink() => fs::read_link(&abs)
                .ok()
                .and_then(|t| t.to_str().map(|t| blake3::hash(t.as_bytes()).to_hex().to_string())),
            Some(meta) if meta.is_file() => read_capture_file(&abs, max_capture_bytes())
                .ok()
                .map(|b| blake3::hash(&b).to_hex().to_string()),
            _ => None,
        };
        let current_is_link = current_meta
            .as_ref()
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false);
        match target {
            Some(t) => {
                if t.kind == "too-large" {
                    plans.push(RewindPlan {
                        path: path.clone(),
                        abs,
                        target: Some(t),
                        action: RewindAction::LeaveAlone,
                    });
                    failures.push(format!(
                        "{path}: left alone, its state at that time was recorded as too large to capture"
                    ));
                    continue;
                }
                if let Some(hash) = &t.hash {
                    if let Err(e) = store.read_content(hash) {
                        failures.push(format!(
                            "{path}: the recorded content cannot be read back ({e})"
                        ));
                        continue;
                    }
                }
                let same_kind = (t.kind == "symlink") == current_is_link;
                let same_mode = match (t.mode, current_meta.as_ref().and_then(mode_of)) {
                    (Some(want), Some(have)) => want == have,
                    _ => true,
                };
                let action = if current_hash == t.hash
                    && same_kind
                    && same_mode
                    && current_meta.is_some()
                {
                    RewindAction::Unchanged
                } else if current_meta.is_none() && t.hash.is_none() {
                    RewindAction::Unchanged
                } else if t.hash.is_none() {
                    RewindAction::Remove
                } else {
                    RewindAction::Restore
                };
                plans.push(RewindPlan {
                    path,
                    abs,
                    target: Some(t),
                    action,
                });
            }
            None => {
                // No recorded state at that moment: the file arrived
                // later, as far as history knows.
                let latest = store.latest_version(&path)?;
                let recorded_present = latest
                    .as_ref()
                    .map(|l| l.hash.is_some() || l.kind == "too-large")
                    .unwrap_or(false);
                let action = if current_meta.is_some() && recorded_present {
                    RewindAction::Remove
                } else {
                    RewindAction::Unchanged
                };
                plans.push(RewindPlan {
                    path,
                    abs,
                    target: None,
                    action,
                });
            }
        }
    }
    Ok((plans, failures))
}

// What a rewind would do, changing nothing.
pub fn rewind_preview(store: &Store, root: &Path, at_millis: i64) -> io::Result<RewindReport> {
    let (plans, failures) = plan_rewind(store, root, at_millis)?;
    let mut report = RewindReport {
        failed: failures,
        dry_run: true,
        ..Default::default()
    };
    for plan in &plans {
        match plan.action {
            RewindAction::Restore => report.restored += 1,
            RewindAction::Remove => report.removed += 1,
            RewindAction::Unchanged | RewindAction::LeaveAlone => report.unchanged += 1,
        }
    }
    Ok(report)
}

// Rewinds a whole folder to a moment in time: every recorded file goes
// back to the newest version captured at or before that moment, and a
// file with no version that far back is removed, because as far as the
// history knows it did not exist yet. Files on disk that were never
// recorded are left alone, as are empty folders and ignored files:
// a rewind restores recorded file contents and permission bits, it
// does not recreate the folder tree exactly. Each file's current
// state is snapshotted first, in a batch stamped after everything
// recorded before, and the state the rewind leaves behind is
// recorded after that, so rewinding to undo_at undoes this rewind.
pub fn rewind_folder(store: &mut Store, root: &Path, at_millis: i64) -> io::Result<RewindReport> {
    let (plans, failures) = plan_rewind(store, root, at_millis)?;
    // LeaveAlone notes are not preflight failures; everything else
    // in the list aborts the rewind before any file is touched.
    let blocking: Vec<&String> = failures
        .iter()
        .filter(|f| !f.contains("left alone"))
        .collect();
    if !blocking.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "rewind refused, nothing was changed: {}",
                blocking
                    .iter()
                    .map(|f| f.as_str())
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
        ));
    }
    let snap_at = now_millis().max(store.max_captured_at()? + 1);
    let mut report = RewindReport {
        started_at: snap_at + 1,
        undo_at: snap_at,
        failed: failures,
        ..Default::default()
    };
    // Phase one: snapshot every current state that will change.
    store.set_clock_stamp(Some(snap_at));
    let mut snapshot_errors: Vec<String> = Vec::new();
    for plan in &plans {
        if matches!(plan.action, RewindAction::Restore | RewindAction::Remove) {
            let target_hash = plan.target.as_ref().and_then(|t| t.hash.as_deref());
            if let Err(e) = capture_snapshot(store, root, &plan.abs, target_hash) {
                snapshot_errors.push(format!("{}: {e}", plan.path));
            }
        }
    }
    if !snapshot_errors.is_empty() {
        store.set_clock_stamp(None);
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "rewind refused before changing any file, a current state could not be captured: {}",
                snapshot_errors.join("; ")
            ),
        ));
    }
    // Phase two: apply, collecting per-file results. A failure here
    // (a disk error preflight could not see) does not stop the
    // rest, and the report and undo hint are always produced.
    store.set_clock_stamp(Some(snap_at + 1));
    for plan in &plans {
        match plan.action {
            RewindAction::Unchanged | RewindAction::LeaveAlone => {
                report.unchanged += 1;
                if plan.action == RewindAction::Unchanged {
                    if let Err(e) = ensure_latest_state(
                        store,
                        root,
                        &plan.abs,
                        &plan.path,
                        plan.target.as_ref(),
                    ) {
                        report.failed.push(format!("{}: {e}", plan.path));
                    }
                }
            }
            RewindAction::Restore | RewindAction::Remove => {
                let applied = match &plan.target {
                    Some(t) => apply_state(store, root, t),
                    None => remove_current(&plan.abs),
                };
                match applied {
                    Ok(()) => {
                        if plan.action == RewindAction::Restore {
                            report.restored += 1;
                        } else {
                            report.removed += 1;
                        }
                        if let Err(e) = ensure_latest_state(
                            store,
                            root,
                            &plan.abs,
                            &plan.path,
                            plan.target.as_ref(),
                        ) {
                            report.failed.push(format!(
                                "{}: restored, but recording the restored state failed ({e})",
                                plan.path
                            ));
                        }
                        // A folder emptied by a removal is left in
                        // place: removing it could delete a folder
                        // the user made for other files.
                    }
                    Err(e) => {
                        report.failed.push(format!("{}: {e}", plan.path));
                    }
                }
            }
        }
    }
    store.set_clock_stamp(None);
    let hard_failures: Vec<&String> = report
        .failed
        .iter()
        .filter(|f| !f.contains("left alone"))
        .collect();
    if !hard_failures.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::Other,
            format!(
                "rewind finished with problems: {} restored, {} removed, {} already there, {} failed ({}). The state before this rewind was captured as snapshot versions; to undo it: undoscope rewind --at {}",
                report.restored,
                report.removed,
                report.unchanged,
                hard_failures.len(),
                hard_failures
                    .iter()
                    .map(|f| f.as_str())
                    .collect::<Vec<_>>()
                    .join("; "),
                report.undo_at
            ),
        ));
    }
    Ok(report)
}

// The events between two contents of one file, named by the same
// engines that name a captured version's changes: the semantic
// engine for code, the prose engine for Markdown and text.
pub fn events_between(path: &str, old: &[u8], new: &[u8]) -> Vec<semantic::SemEvent> {
    if prose::is_prose(path) {
        prose::analyze_prose(path, old, new)
    } else {
        semantic::analyze(path, old, new)
    }
}

// What a restore would do, worked out without writing anything: the
// version it would restore, what the file holds on disk now (None
// when it is not there, or is a symlink, which a restore replaces
// rather than reads through), and what the version holds (None when
// the version records a deletion).
#[derive(Debug)]
pub struct RestorePreview {
    pub version: crate::store::Version,
    pub current: Option<Vec<u8>>,
    pub target: Option<Vec<u8>>,
    // The current symlink target, when the path is a symlink now.
    // A restore records it as a snapshot before replacing the link.
    pub current_symlink: Option<String>,
}

pub fn restore_preview(store: &Store, version_id: i64) -> io::Result<RestorePreview> {
    let root = store.root()?;
    let version = store
        .version_by_id(version_id)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such version"))?;
    let abs = target_path(&root, &version.path)?;
    let is_link = fs::symlink_metadata(&abs)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false);
    let current_symlink = if is_link {
        fs::read_link(&abs)
            .ok()
            .and_then(|t| t.to_str().map(|t| t.to_string()))
    } else {
        None
    };
    let current = if is_link {
        None
    } else {
        read_capture_file(&abs, max_capture_bytes()).ok()
    };
    if version.kind == "too-large" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "{} was recorded as too large to capture, so there is no content to restore",
                version.path
            ),
        ));
    }
    let target = match &version.hash {
        Some(hash) => Some(store.read_content(hash)?),
        None => None,
    };
    Ok(RestorePreview {
        version,
        current,
        target,
        current_symlink,
    })
}

// Two versions of one file, side by side: their contents and the
// events between them. The pair is validated in plain words, because
// both the CLI and the web UI show the message as it comes back.
#[derive(Debug)]
pub struct Comparison {
    pub from: crate::store::Version,
    pub to: crate::store::Version,
    pub old: Option<Vec<u8>>,
    pub new: Option<Vec<u8>>,
    pub events: Vec<semantic::SemEvent>,
}

pub fn compare_versions(
    store: &Store,
    path: &str,
    from_id: i64,
    to_id: i64,
) -> io::Result<Comparison> {
    let plain = |msg: String| io::Error::new(io::ErrorKind::InvalidInput, msg);
    let from = store
        .version_by_id(from_id)?
        .ok_or_else(|| plain(format!("there is no version {from_id}")))?;
    let to = store
        .version_by_id(to_id)?
        .ok_or_else(|| plain(format!("there is no version {to_id}")))?;
    if from.path != path || to.path != path {
        return Err(plain(format!(
            "versions {from_id} and {to_id} are not both versions of {path}"
        )));
    }
    if from.id == to.id {
        return Err(plain("pick two different versions to compare".to_string()));
    }
    if from.id > to.id {
        return Err(plain(format!(
            "version {from_id} is newer than version {to_id}; swap them to compare in the order they happened"
        )));
    }
    let old = match &from.hash {
        Some(hash) => Some(store.read_content(hash)?),
        None => None,
    };
    let new = match &to.hash {
        Some(hash) => Some(store.read_content(hash)?),
        None => None,
    };
    // A deletion on either side compares as the empty content: what
    // appeared from nothing, or what went back to nothing.
    let events = if (old.is_none() && new.is_none())
        || from.kind == "symlink"
        || to.kind == "symlink"
        || from.kind == "too-large"
        || to.kind == "too-large"
    {
        Vec::new()
    } else {
        events_between(
            path,
            old.as_deref().unwrap_or(&[]),
            new.as_deref().unwrap_or(&[]),
        )
    };
    Ok(Comparison {
        from,
        to,
        old,
        new,
        events,
    })
}

// Restores one file to a recorded version. The current content is captured
// first as a snapshot version, so restoring is never destructive: restoring
// to that snapshot undoes the restore.
pub fn restore_version(store: &mut Store, version_id: i64) -> io::Result<String> {
    let root = store.root()?;
    let target = store
        .version_by_id(version_id)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such version"))?;
    let abs = target_path(&root, &target.path)?;
    if target.kind == "too-large" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "{} was recorded as too large to capture, so there is no content to restore",
                target.path
            ),
        ));
    }
    // Validate the target content, hash-verified, before taking the
    // snapshot: a restore that then fails must not pollute the
    // history with a snapshot of a state nothing overwrote.
    if let Some(hash) = &target.hash {
        store.read_content(hash)?;
    }
    // Fail-closed snapshot: symlink, absence, and regular file are
    // all recorded; anything else refuses the restore.
    capture_snapshot(store, &root, &abs, target.hash.as_deref())?;
    apply_state(store, &root, &target)?;
    // Record the restored state as the newest version, so prune
    // cannot delete the live file's history and the timeline shows
    // the file's present.
    ensure_latest_state(store, &root, &abs, &target.path, Some(&target))?;
    Ok(target.path)
}
