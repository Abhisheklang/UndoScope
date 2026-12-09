use crate::capture::{
    builtin_skip_dir, capture_path, cross_file_moves, rel_string, scan_tree, scan_tree_ids,
    sweep_changes, sweep_tree, Outcome,
};
use crate::store::Store;
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use notify::{RecommendedWatcher, RecursiveMode, Watcher};
use std::collections::HashSet;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::mpsc::channel;
use std::time::{Duration, Instant};

// How long the folder has to go quiet before a burst of saves is captured.
// Editors often write a file several times in a few hundred milliseconds;
// capturing each write would fill the timeline with half-written states.
const QUIET: Duration = Duration::from_millis(300);
const TICK: Duration = Duration::from_millis(100);
// How often the watcher re-walks the tree on its own, looking for
// changes the events missed. Half a minute keeps a dropped event from
// staying dropped for long; the sweep itself is stat-only on files
// that have not changed, so running it this often is cheap.
const SWEEP: Duration = Duration::from_secs(30);

// A recorded path on its way to the terminal. A file name is data
// the folder's owner did not necessarily choose (a checkout, an
// archive, a shared drive can all plant one), and a name holding a
// newline or an escape sequence would otherwise print as log lines
// the watcher never wrote, or as control codes in the user's
// terminal. Control characters print as the replacement character;
// the name in the index is untouched.
fn printable(rel: &str) -> String {
    rel.chars()
        .map(|c| if c.is_control() { '\u{fffd}' } else { c })
        .collect()
}

fn build_matcher(root: &Path) -> Gitignore {
    let mut builder = GitignoreBuilder::new(root);
    let gitignore = root.join(".gitignore");
    if gitignore.exists() {
        let _ = builder.add(gitignore);
    }
    builder.build().unwrap_or_else(|_| Gitignore::empty())
}

// Paths are judged on the part below the root, so a root that itself
// sits inside a folder named target or .cache stays watchable.
fn is_skipped(root: &Path, store_dir: &Path, path: &Path) -> bool {
    if path.starts_with(store_dir) {
        return true;
    }
    let rel = path.strip_prefix(root).unwrap_or(path);
    rel.components()
        .any(|c| c.as_os_str() == ".git" || builtin_skip_dir(c.as_os_str()))
}

// Where a folder's store lives when none is named: under
// ~/.undoscope, keyed by a hash of the folder's path, so every folder
// gets a store of its own and no two folders ever share one.
pub fn default_store_for(root: &Path) -> PathBuf {
    let key = blake3::hash(root.to_string_lossy().as_bytes()).to_hex();
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_default();
    home.join(".undoscope").join(&key[..12])
}

pub fn watch(root: &Path, store: &mut Store) -> io::Result<()> {
    let root = root.canonicalize()?;
    store.set_root(&root)?;
    let matcher = build_matcher(&root);
    let store_dir = store.dir().canonicalize().unwrap_or_else(|_| store.dir().to_path_buf());

    let scanned = scan_tree(store, &root)?;
    println!(
        "undoscope: watching {} ({} file{} captured in the initial scan)",
        root.display(),
        scanned,
        if scanned == 1 { "" } else { "s" }
    );
    println!("undoscope: store at {}", store_dir.display());
    println!("undoscope: Ctrl-C to stop");

    let (tx, rx) = channel();
    let mut watcher: RecommendedWatcher = notify::recommended_watcher(move |res| {
        let _ = tx.send(res);
    })
    .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
    watcher
        .watch(&root, RecursiveMode::Recursive)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;

    let mut pending: HashSet<PathBuf> = HashSet::new();
    let mut last_event = Instant::now();
    let mut last_sweep = Instant::now();

    loop {
        match rx.recv_timeout(TICK) {
            Ok(Ok(event)) => {
                for path in event.paths {
                    pending.insert(path);
                }
                last_event = Instant::now();
            }
            Ok(Err(e)) => {
                // The OS dropped events (queue overflow is the usual cause).
                // A full sweep is the honest recovery: it is idempotent, so
                // whatever was missed gets picked up here.
                eprintln!("undoscope: watcher reported an error ({e}), rescanning");
                let _ = sweep_tree(store, &root);
                last_sweep = Instant::now();
            }
            Err(_) => {}
        }

        // The pause flag lives in the store because the web UI, a
        // separate process, is what flips it. While it is set, events
        // are drained and dropped: nothing is recorded.
        if store.is_paused() {
            pending.clear();
            continue;
        }

        if !pending.is_empty() && last_event.elapsed() >= QUIET {
            let mut paths: Vec<PathBuf> = pending.drain().collect();
            paths.sort();
            // A directory appearing in a burst can hold files whose events
            // raced the new watch on that folder. One full sweep covers all
            // of them; per-file handling then only needs the deletions,
            // which a tree walk cannot see.
            if paths.iter().any(|p| p.is_dir()) {
                // The sweep and the deletions it raced are one window.
                let mut batch: Vec<i64> = Vec::new();
                if let Ok((_, ids)) = scan_tree_ids(store, &root) {
                    batch.extend(ids);
                }
                for path in &paths {
                    if !path.exists() && !is_skipped(&root, &store_dir, path) {
                        if let Ok(Outcome::Deleted(id)) = capture_path(store, &root, path) {
                            batch.push(id);
                        }
                    }
                }
                let _ = cross_file_moves(store, &batch);
                // The burst just paid for a full walk of the tree, so
                // the periodic sweep's clock starts over from here.
                last_sweep = Instant::now();
                continue;
            }
            // One quiet period is one capture window: everything
            // captured in it is checked together for functions that
            // moved between files.
            let mut batch: Vec<i64> = Vec::new();
            for path in paths {
                if is_skipped(&root, &store_dir, &path) {
                    continue;
                }
                let is_dir = false;
                if matcher.matched(&path, is_dir).is_ignore() {
                    continue;
                }
                match capture_path(store, &root, &path) {
                    Ok(Outcome::Captured(id)) => {
                        batch.push(id);
                        if let Some(rel) = rel_string(&root, &path) {
                            println!("captured {}", printable(&rel));
                        }
                    }
                    Ok(Outcome::Deleted(id)) => {
                        batch.push(id);
                        if let Some(rel) = rel_string(&root, &path) {
                            println!("captured {} (deleted)", printable(&rel));
                        }
                    }
                    Ok(Outcome::Unchanged) => {}
                    Err(e) => eprintln!(
                        "undoscope: capture failed for {}: {e}",
                        printable(&path.display().to_string())
                    ),
                }
            }
            if let Err(e) = cross_file_moves(store, &batch) {
                eprintln!("undoscope: cross-file move check failed: {e}");
            }
        }

        // The periodic sweep. Events are the fast path; this is what
        // recovers the paths whose events never arrived or whose one
        // capture attempt failed at the wrong moment. Its captures
        // print the same per-file lines the event path prints, so the
        // output shows what the sweep saw, not only that it ran.
        if last_sweep.elapsed() >= SWEEP {
            last_sweep = Instant::now();
            match sweep_changes(store, &root) {
                Ok(changes) => {
                    for (rel, deleted) in &changes {
                        if *deleted {
                            println!("captured {} (deleted)", printable(rel));
                        } else {
                            println!("captured {}", printable(rel));
                        }
                    }
                    if !changes.is_empty() {
                        println!(
                            "undoscope: sweep picked up {} change(s) the events missed",
                            changes.len()
                        );
                    }
                }
                Err(e) => eprintln!("undoscope: sweep failed: {e}"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn printed_paths_cannot_forge_log_lines() {
        // A planted file name with a newline in it printed, before
        // this, as a second log line in the watcher's own words,
        // and an escape sequence reached the terminal raw.
        assert_eq!(printable("evil\ncaptured planted.txt (deleted)"), "evil\u{fffd}captured planted.txt (deleted)");
        assert_eq!(printable("red\u{1b}[31mname.txt"), "red\u{fffd}[31mname.txt");
        assert_eq!(printable("plain name.txt"), "plain name.txt");
    }
}
