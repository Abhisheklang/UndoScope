use crate::diff;
use crate::prose;
use crate::semantic;
use crate::store::{FileSummary, now_millis, Store};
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

// Paths inside the store are stored relative to the watched root, always
// with forward slashes so the index reads the same on every platform.
pub fn rel_string(root: &Path, abs: &Path) -> Option<String> {
    let rel = abs.strip_prefix(root).ok()?;
    let s = rel.to_string_lossy().replace('\\', "/");
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

// Records the current state of one file. If the content matches the latest
// recorded version this is a no-op, which is what makes rescans and chatty
// filesystem events cheap.
pub fn capture_path(store: &mut Store, root: &Path, abs: &Path) -> io::Result<Outcome> {
    let rel = match rel_string(root, abs) {
        Some(r) => r,
        None => return Ok(Outcome::Unchanged),
    };
    // A symlink is not a file in the folder. The tree walk skips
    // them, but the watcher hands event paths straight here, and
    // following one would pull the link target's contents into the
    // history even though they live outside the watched folder.
    if fs::symlink_metadata(abs)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Ok(Outcome::Unchanged);
    }
    let prev = store.latest_version(&rel)?;

    if !abs.exists() {
        return match prev {
            Some(p) if p.hash.is_some() => {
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
                Ok(Outcome::Deleted(id))
            }
            _ => Ok(Outcome::Unchanged),
        };
    }
    if !abs.is_file() {
        return Ok(Outcome::Unchanged);
    }
    let bytes = match fs::read(abs) {
        Ok(b) => b,
        // A file can vanish or be mid-write between the event and the read.
        // Skipping is right: the next event or scan will see it settled.
        Err(_) => return Ok(Outcome::Unchanged),
    };

    let hash = blake3::hash(&bytes).to_hex().to_string();
    if let Some(p) = &prev {
        if p.hash.as_deref() == Some(hash.as_str()) {
            return Ok(Outcome::Unchanged);
        }
    }

    let kind = match &prev {
        None => "created",
        Some(p) if p.hash.is_none() => "created",
        Some(_) => "modified",
    };
    let id = record(store, &rel, &bytes, &kind, prev.as_ref())?;
    Ok(Outcome::Captured(id))
}

fn record(
    store: &mut Store,
    rel: &str,
    bytes: &[u8],
    kind: &str,
    prev: Option<&crate::store::Version>,
) -> io::Result<i64> {
    let counts = match prev {
        Some(p) => match &p.hash {
            Some(old_hash) => store
                .read_content(old_hash)
                .ok()
                .and_then(|old| diff::line_counts(&old, bytes)),
            None => None,
        },
        None => None,
    };
    let (added, removed) = match counts {
        Some((a, r)) => (Some(a), Some(r)),
        None => (None, None),
    };
    let hash = store.put_content(bytes)?;
    let id = store.add_version(
        rel,
        Some(&hash),
        bytes.len() as i64,
        kind,
        added,
        removed,
        now_millis(),
    )?;
    attach_events(store, id, rel, bytes, kind, prev)?;
    Ok(id)
}

// Semantic events for a version, recorded alongside it. A created file
// gets a file-created event, plus a file-renamed event when its content
// matches a file that was deleted, which is the only evidence a rename
// leaves. A modified code file gets the events the tree comparison
// finds; anything else gets none and keeps its line counts.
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
        "modified" => {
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
    let rel = match rel_string(root, abs) {
        Some(r) => r,
        None => return Ok(()),
    };
    // A symlink has no state of its own to snapshot; what it points
    // at lives outside the folder and is not this file's content.
    if fs::symlink_metadata(abs)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Ok(());
    }
    let prev = store.latest_version(&rel)?;
    if !abs.exists() {
        if target_hash.is_some() {
            if let Some(p) = &prev {
                if p.hash.is_some() {
                    store.add_version(&rel, None, 0, "snapshot", None, None, now_millis())?;
                }
            }
        }
        return Ok(());
    }
    let bytes = match fs::read(abs) {
        Ok(b) => b,
        Err(_) => return Ok(()),
    };
    let hash = blake3::hash(&bytes).to_hex().to_string();
    if Some(hash.as_str()) == target_hash {
        return Ok(());
    }
    record(store, &rel, &bytes, "snapshot", prev.as_ref())?;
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
    let store_dir = store_dir.to_path_buf();
    WalkBuilder::new(root)
        .hidden(false)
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
            true
        })
        .build()
}

// The scan without the cross-file check, returning the captured
// version ids, for callers that fold more captures into the same
// window before checking (the watcher, after a directory burst, has
// deletions of its own to add).
pub fn scan_tree_ids(store: &mut Store, root: &Path) -> io::Result<(usize, Vec<i64>)> {
    let store_dir = store.dir().to_path_buf();
    let mut count = 0;
    let mut batch: Vec<i64> = Vec::new();
    for entry in build_walker(root, &store_dir) {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        if entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
            if let Outcome::Captured(id) = capture_path(store, root, entry.path())? {
                count += 1;
                batch.push(id);
            }
        }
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
pub fn sweep_changes(store: &mut Store, root: &Path) -> io::Result<Vec<(String, bool)>> {
    let store_dir = store.dir().to_path_buf();
    let latest: HashMap<String, FileSummary> = store
        .file_summaries()?
        .into_iter()
        .map(|s| (s.path.clone(), s))
        .collect();
    let mut seen: HashSet<String> = HashSet::new();
    let mut batch: Vec<i64> = Vec::new();
    let mut changes: Vec<(String, bool)> = Vec::new();
    for entry in build_walker(root, &store_dir) {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
            continue;
        }
        let abs = entry.path();
        let Some(rel) = rel_string(root, abs) else {
            continue;
        };
        seen.insert(rel.clone());
        if let Some(sum) = latest.get(&rel) {
            if sum.latest_kind != "deleted" && unchanged_since(abs, sum) {
                continue;
            }
        }
        if let Outcome::Captured(id) = capture_path(store, root, abs)? {
            changes.push((rel, false));
            batch.push(id);
        }
    }
    // Files the index knows but the walk never met. If one is gone
    // from disk, its deletion is recorded here; if it is still there
    // (an ignore rule changed, say), it is left alone.
    for path in latest.keys() {
        if seen.contains(path) {
            continue;
        }
        let abs = root.join(path);
        if !abs.exists() {
            if let Outcome::Deleted(id) = capture_path(store, root, &abs)? {
                changes.push((path.clone(), true));
                batch.push(id);
            }
        }
    }
    cross_file_moves(store, &batch)?;
    Ok(changes)
}

// What a folder rewind did, per file. started_at is the moment the
// rewind began: rewinding to just before it is the undo of this rewind,
// because every snapshot and post-rewind capture carries a later time.
#[derive(Debug, Default)]
pub struct RewindReport {
    pub restored: usize, // files put back to an earlier state
    pub removed: usize,  // files deleted because they did not exist yet then
    pub unchanged: usize,
    pub started_at: i64,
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
            if md.file_type().is_symlink() {
                return Err(escapes());
            }
        }
    }
    Ok(abs)
}

// Writes a file's restored content. If the path itself has become a
// symlink, the link is replaced by a real file: the content lands
// where the history says the file is, never through the link into
// whatever it points at.
fn write_restored(abs: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = abs.parent() {
        fs::create_dir_all(parent)?;
    }
    if fs::symlink_metadata(abs)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        fs::remove_file(abs)?;
    }
    fs::write(abs, bytes)
}

// Puts one file into the state a target version describes, assuming the
// current state has already been snapshotted by the caller.
fn apply_state(store: &Store, root: &Path, target: &crate::store::Version) -> io::Result<()> {
    let abs = target_path(root, &target.path)?;
    match &target.hash {
        Some(hash) => {
            let bytes = store.read_content(hash)?;
            write_restored(&abs, &bytes)?;
        }
        None => {
            if abs.exists() {
                fs::remove_file(&abs)?;
            }
        }
    }
    Ok(())
}

// Rewinds a whole folder to a moment in time: every recorded file goes
// back to the newest version captured at or before that moment, and a
// file with no version that far back is removed, because as far as the
// history knows it did not exist yet. Files on disk that were never
// recorded are left alone. Each file's current state is snapshotted
// first, and the state the rewind leaves behind is recorded too, so
// rewinding to just before the rewind started undoes it.
pub fn rewind_folder(store: &mut Store, root: &Path, at_millis: i64) -> io::Result<RewindReport> {
    let mut report = RewindReport {
        started_at: now_millis(),
        ..Default::default()
    };
    for path in store.all_paths()? {
        let target = store.version_at(&path, at_millis)?;
        let abs = target_path(root, &path)?;
        match target {
            Some(t) => {
                capture_snapshot(store, root, &abs, t.hash.as_deref())?;
                let current = match fs::read(&abs) {
                    Ok(b) => Some(blake3::hash(&b).to_hex().to_string()),
                    Err(_) => None,
                };
                if current == t.hash {
                    report.unchanged += 1;
                } else if t.hash.is_none() {
                    apply_state(store, root, &t)?;
                    report.removed += 1;
                } else {
                    apply_state(store, root, &t)?;
                    report.restored += 1;
                }
                // Record the state the file is in now. Without this the
                // newest version can be the pre-rewind snapshot (which,
                // for a file that was absent, records an absence) while
                // the file on disk holds the target content, and a prune
                // would then treat the live content as an old version.
                capture_path(store, root, &abs)?;
            }
            None => {
                // No recorded state at that moment. If the file exists now
                // and has history at all, it arrived later: snapshot, then
                // remove. A file whose latest version is already a
                // deletion needs nothing.
                let latest = store.latest_version(&path)?;
                let recorded = latest.map(|l| l.hash.is_some()).unwrap_or(false);
                if abs.exists() && recorded {
                    capture_snapshot(store, root, &abs, None)?;
                    fs::remove_file(&abs)?;
                    capture_path(store, root, &abs)?;
                    report.removed += 1;
                } else {
                    report.unchanged += 1;
                }
            }
        }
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
    let current = if is_link { None } else { fs::read(&abs).ok() };
    let target = match &version.hash {
        Some(hash) => Some(store.read_content(hash)?),
        None => None,
    };
    Ok(RestorePreview {
        version,
        current,
        target,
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
    let events = if old.is_none() && new.is_none() {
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

    capture_snapshot(store, &root, &abs, target.hash.as_deref())?;

    match &target.hash {
        Some(hash) => {
            let bytes = store.read_content(hash)?;
            write_restored(&abs, &bytes)?;
        }
        None => {
            if abs.exists() {
                fs::remove_file(&abs)?;
            }
        }
    }
    Ok(target.path)
}
