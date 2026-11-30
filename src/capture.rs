use crate::diff;
use crate::semantic;
use crate::store::{now_millis, Store};
use ignore::WalkBuilder;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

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
                .read_blob(old_hash)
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
    let hash = store.put_blob(bytes)?;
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
                        .read_blob(old_hash)
                        .map(|old| semantic::analyze(rel, &old, bytes))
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

// Walks a folder and captures everything in it. Used for the initial scan
// when watching starts and to sweep up a directory that appeared in a burst.
// The .git folder and the store itself (if it sits inside the root) are
// never captured.
pub fn scan_tree(store: &mut Store, root: &Path) -> io::Result<usize> {
    let store_dir = store.dir().to_path_buf();
    let mut count = 0;
    let walker = WalkBuilder::new(root)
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
            if p.starts_with(&store_dir) {
                return false;
            }
            true
        })
        .build();
    for entry in walker {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        if entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
            if let Outcome::Captured(_) = capture_path(store, root, entry.path())? {
                count += 1;
            }
        }
    }
    Ok(count)
}

// Restores one file to a recorded version. The current content is captured
// first as a snapshot version, so restoring is never destructive: restoring
// to that snapshot undoes the restore.
pub fn restore_version(store: &mut Store, version_id: i64) -> io::Result<String> {
    let root = store.root()?;
    let target = store
        .version_by_id(version_id)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such version"))?;
    let abs: PathBuf = root.join(&target.path);

    capture_snapshot(store, &root, &abs, target.hash.as_deref())?;

    match &target.hash {
        Some(hash) => {
            let bytes = store.read_blob(hash)?;
            if let Some(parent) = abs.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&abs, &bytes)?;
        }
        None => {
            if abs.exists() {
                fs::remove_file(&abs)?;
            }
        }
    }
    Ok(target.path)
}
