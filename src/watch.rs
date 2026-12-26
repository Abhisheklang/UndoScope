use crate::capture::{
    builtin_skip_dir, capture_path, cross_file_moves, rel_string, scan_tree, scan_tree_ids,
    sweep_changes_excluding, tree_baseline, Outcome,
};
use std::collections::HashMap;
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
pub fn printable(rel: &str) -> String {
    rel.chars()
        .map(|c| if c.is_control() { '\u{fffd}' } else { c })
        .collect()
}

// The event path's ignore decision must be the scan's: nested
// .gitignore files count, not only the root one, or an ignored file
// is captured the first time it is edited live. Every .gitignore in
// the tree is loaded, and the matcher is rebuilt when one changes.
fn build_matcher(root: &Path, store_dir: &Path) -> Gitignore {
    let mut builder = GitignoreBuilder::new(root);
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let gitignore = dir.join(".gitignore");
        if gitignore.is_file() {
            let _ = builder.add(gitignore);
        }
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                let is_dir = entry
                    .file_type()
                    .map(|t| t.is_dir())
                    .unwrap_or(false);
                if !is_dir {
                    continue;
                }
                let name = entry.file_name();
                if name == ".git" || builtin_skip_dir(&name) || path.starts_with(store_dir) {
                    continue;
                }
                stack.push(path);
            }
        }
    }
    builder.build().unwrap_or_else(|_| Gitignore::empty())
}

// Whether the ignore rules cover a path, checking its parent
// folders too: a directory pattern like build/ matches the folder,
// and Gitignore::matched alone does not look at parents, so files
// under an ignored folder were captured on the event path.
fn is_ignored(matcher: &Gitignore, root: &Path, path: &Path, is_dir: bool) -> bool {
    if matcher.matched(path, is_dir).is_ignore() {
        return true;
    }
    let mut parent = path.parent();
    while let Some(dir) = parent {
        if dir == root || !dir.starts_with(root) {
            break;
        }
        if matcher.matched(dir, true).is_ignore() {
            return true;
        }
        parent = dir.parent();
    }
    false
}

// Paths are judged on the part below the root, so a root that itself
// sits inside a folder named target or .cache stays watchable.
fn is_skipped(root: &Path, store_dir: &Path, path: &Path) -> bool {
    if path.starts_with(store_dir) {
        return true;
    }
    let rel = path.strip_prefix(root).unwrap_or(path);
    let parts: Vec<_> = rel.components().collect();
    let path_is_dir = path.is_dir();
    parts.iter().enumerate().any(|(i, c)| {
        if c.as_os_str() == ".git" {
            return true;
        }
        // The built-in list names directories. A file called
        // "target" is a file, and the scan captures it; the event
        // path must agree.
        builtin_skip_dir(c.as_os_str()) && (i + 1 < parts.len() || path_is_dir)
    })
}

// Where a folder's store lives when none is named: under the
// platform data directory, keyed by a hash of the folder's
// canonical path. HOME is not set on Windows, where this used to
// produce a relative .undoscope under the working directory, a
// different store per directory and possibly inside the watched
// folder. No determinable home is an error, not a relative guess.
// A legacy ~/.undoscope/<12 hex> store is reused when it exists, so
// upgrading does not orphan existing history.
pub fn default_store_for(root: &Path) -> io::Result<PathBuf> {
    let canonical = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    // Case-insensitive filesystems treat case variants as one
    // folder; the key does too there.
    #[cfg(any(windows, target_os = "macos"))]
    let key_text = canonical.to_string_lossy().to_lowercase();
    #[cfg(not(any(windows, target_os = "macos")))]
    let key_text = canonical.to_string_lossy().to_string();
    let key = blake3::hash(key_text.as_bytes()).to_hex();
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        // The legacy key was hashed from the path as spelled, case
        // included, so it is recomputed that way here.
        let legacy_key = blake3::hash(canonical.to_string_lossy().as_bytes()).to_hex();
        let legacy = home.join(".undoscope").join(&legacy_key[..12]);
        if legacy.join("index.db").exists() {
            return Ok(legacy);
        }
    }
    let base = data_dir().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "could not determine a home or data directory for the default store; pass --store <dir>",
        )
    })?;
    Ok(base.join("undoscope").join(&key[..32]))
}

fn data_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        if let Some(dir) = std::env::var_os("LOCALAPPDATA") {
            return Some(PathBuf::from(dir));
        }
        let profile = std::env::var_os("USERPROFILE")?;
        return Some(PathBuf::from(profile).join("AppData").join("Local"));
    }
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME")?;
        return Some(
            PathBuf::from(home)
                .join("Library")
                .join("Application Support"),
        );
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        if let Some(dir) = std::env::var_os("XDG_DATA_HOME") {
            let dir = PathBuf::from(dir);
            if dir.is_absolute() {
                return Some(dir);
            }
        }
        let home = std::env::var_os("HOME")?;
        Some(PathBuf::from(home).join(".local").join("share"))
    }
}

pub fn watch(root: &Path, store: &mut Store) -> io::Result<()> {
    let root = root.canonicalize()?;
    store.set_root(&root)?;
    let store_dir = store
        .dir()
        .canonicalize()
        .unwrap_or_else(|_| store.dir().to_path_buf());
    let mut matcher = build_matcher(&root, &store_dir);

    // Pause means capture stops, including the initial scan and
    // including on resume: changes made while paused become the
    // baseline and are not recorded. The next change to a file
    // after resume captures its then-current content, which is the
    // first state capture can honestly claim to have seen.
    let mut was_paused = store.is_paused();
    let mut baseline: Option<HashMap<String, (i64, i64)>> = None;
    if was_paused {
        baseline = Some(tree_baseline(&root, &store_dir));
        println!(
            "undoscope: watching {} (capture is paused; changes made while paused will not be recorded)",
            root.display()
        );
    } else {
        let scanned = scan_tree(store, &root)?;
        println!(
            "undoscope: watching {} ({} file{} captured in the initial scan)",
            root.display(),
            scanned,
            if scanned == 1 { "" } else { "s" }
        );
    }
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
                // A full sweep is the honest recovery, unless capture
                // is paused, in which case nothing is recorded.
                if store.is_paused() {
                    eprintln!("undoscope: watcher reported an error ({e}); capture is paused, so nothing was recorded");
                } else {
                    eprintln!("undoscope: watcher reported an error ({e}), rescanning");
                    let _ = sweep_changes_excluding(store, &root, &mut baseline);
                    last_sweep = Instant::now();
                }
            }
            Err(_) => {}
        }

        // The pause flag lives in the store because the web UI, a
        // separate process, is what flips it. While it is set, events
        // are drained and dropped: nothing is recorded.
        let paused = store.is_paused();
        if paused {
            pending.clear();
            was_paused = true;
            continue;
        }
        if was_paused {
            // Resume: the tree as it stands is the baseline.
            // Paused-period changes are discarded, not deferred to
            // an immediate sweep.
            was_paused = false;
            baseline = Some(tree_baseline(&root, &store_dir));
            matcher = build_matcher(&root, &store_dir);
            pending.clear();
            last_sweep = Instant::now();
            println!("undoscope: capture resumed; changes made while paused were not recorded");
            continue;
        }

        if !pending.is_empty() && last_event.elapsed() >= QUIET {
            let mut paths: Vec<PathBuf> = pending.drain().collect();
            paths.sort();
            if paths
                .iter()
                .any(|p| p.file_name().map(|n| n == ".gitignore").unwrap_or(false))
            {
                matcher = build_matcher(&root, &store_dir);
            }
            // A directory appearing in a burst can hold files whose events
            // raced the new watch on that folder. One full sweep covers all
            // of them; per-file handling then only needs the deletions,
            // which a tree walk cannot see.
            if paths.iter().any(|p| p.is_dir()) {
                let mut batch: Vec<i64> = Vec::new();
                if baseline.is_some() {
                    // A scan would capture paused-period state the
                    // baseline exists to exclude; the sweep honours it.
                    // Its captures print like any other: a burst that
                    // happens to name a directory (editing a file in a
                    // folder with a subfolder does) must not capture
                    // silently while a plain burst prints each file.
                    if let Ok(changes) = sweep_changes_excluding(store, &root, &mut baseline) {
                        for (rel, deleted) in &changes {
                            if *deleted {
                                println!("captured {} (deleted)", printable(rel));
                            } else {
                                println!("captured {}", printable(rel));
                            }
                        }
                    }
                } else if let Ok((_, ids)) = scan_tree_ids(store, &root) {
                    batch.extend(ids);
                }
                for path in &paths {
                    if !path.exists() && !is_skipped(&root, &store_dir, path) {
                        if let Ok(Outcome::Deleted(id)) = capture_path(store, &root, path) {
                            batch.push(id);
                        }
                    }
                }
                for id in &batch {
                    if let Ok(Some(version)) = store.version_by_id(*id) {
                        if version.kind == "deleted" {
                            println!("captured {} (deleted)", printable(&version.path));
                        } else {
                            println!("captured {}", printable(&version.path));
                        }
                    }
                }
                let _ = cross_file_moves(store, &batch);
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
                let is_dir = std::fs::symlink_metadata(&path)
                    .map(|m| m.is_dir())
                    .unwrap_or(false);
                if is_ignored(&matcher, &root, &path, is_dir) {
                    // A deletion of a recorded file is still recorded
                    // even if a new ignore rule now covers it; the
                    // rule governs capture, not forgetting.
                    let recorded = rel_string(&root, &path)
                        .and_then(|rel| store.latest_version(&rel).ok().flatten())
                        .map(|v| v.hash.is_some())
                        .unwrap_or(false);
                    if path.exists() || !recorded {
                        continue;
                    }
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

        if last_sweep.elapsed() >= SWEEP {
            last_sweep = Instant::now();
            match sweep_changes_excluding(store, &root, &mut baseline) {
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

    #[test]
    fn nested_gitignore_and_directory_patterns_apply_to_events() {
        let base = std::env::temp_dir().join(format!(
            "undoscope-watch-ignore-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("root");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::create_dir_all(root.join("build")).unwrap();
        std::fs::write(root.join(".gitignore"), "build/\n").unwrap();
        std::fs::write(root.join("sub").join(".gitignore"), "secret.txt\n").unwrap();
        let matcher = build_matcher(&root, &base.join("store"));
        assert!(
            matcher
                .matched(root.join("sub").join("secret.txt"), false)
                .is_ignore(),
            "nested .gitignore must apply on the event path"
        );
        assert!(
            is_ignored(
                &matcher,
                &root,
                &root.join("build").join("out.txt"),
                false
            ),
            "directory patterns must apply to files under them"
        );
        assert!(
            !matcher.matched(root.join("sub").join("keep.txt"), false).is_ignore()
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn builtin_skip_names_directories_not_files() {
        let root = Path::new("/watched");
        let store = Path::new("/store");
        assert!(!is_skipped(root, store, Path::new("/watched/target")));
        assert!(is_skipped(
            root,
            store,
            Path::new("/watched/target/debug/app")
        ));
        assert!(is_skipped(root, store, Path::new("/watched/.git/config")));
    }
}
