// Regression tests for the Lane A audit fixes: store integrity,
// restore and rewind safety, CLI dry-run, and the semantic guards.
// Each test names the audit item it pins down.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use undoscope::capture::{
    capture_path, capture_path_with_cap, restore_version, rewind_folder, rewind_preview,
    scan_tree, sweep_changes_excluding, tree_baseline, Outcome,
};
use undoscope::store::Store;

fn tmpdir(tag: &str) -> PathBuf {
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let p = std::env::temp_dir().join(format!(
        "undoscope-lane-a-{tag}-{}-{unique}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn setup(tag: &str) -> (PathBuf, PathBuf, Store) {
    let base = tmpdir(tag);
    let root = base.join("watched");
    let store_dir = base.join("store");
    fs::create_dir_all(&root).unwrap();
    let mut store = Store::open(&store_dir, true).unwrap();
    store.set_root(&root.canonicalize().unwrap()).unwrap();
    (root.canonicalize().unwrap(), store_dir, store)
}

fn captured(store: &mut Store, root: &PathBuf, file: &PathBuf) -> i64 {
    match capture_path(store, root, file).unwrap() {
        Outcome::Captured(id) | Outcome::Deleted(id) => id,
        other => panic!("expected a capture, got {other:?}"),
    }
}

fn chunk_file(store_dir: &PathBuf, hash: &str) -> PathBuf {
    store_dir.join("chunks").join(&hash[..2]).join(hash)
}

// A1: a partial content_chunks list left by an interrupted put is
// repaired by the next put of the same content, not fatal forever.
#[test]
fn partial_content_is_repaired_not_wedged() {
    let (_root, store_dir, mut store) = setup("partial");
    let data = vec![b'x'; 50_000];
    let hash = store.put_content(&data).unwrap();
    {
        let conn = rusqlite::Connection::open(store_dir.join("index.db")).unwrap();
        conn.execute(
            "DELETE FROM content_chunks WHERE content_hash = ?1 AND seq > 0",
            rusqlite::params![hash],
        )
        .unwrap();
        conn.execute(
            "DELETE FROM contents WHERE hash = ?1",
            rusqlite::params![hash],
        )
        .unwrap();
    }
    let again = store.put_content(&data).unwrap();
    assert_eq!(again, hash);
    assert_eq!(store.read_content(&hash).unwrap(), data);
}

// A1: two processes capturing the same new content at once both
// succeed and the content reads back whole.
#[test]
fn concurrent_put_of_same_content() {
    let (_root, store_dir, _store) = setup("concurrent");
    let data = vec![b'y'; 80_000];
    let mut handles = Vec::new();
    for _ in 0..4 {
        let dir = store_dir.clone();
        let bytes = data.clone();
        handles.push(std::thread::spawn(move || {
            let mut store = Store::open(&dir, false).unwrap();
            store.put_content(&bytes).unwrap()
        }));
    }
    let hashes: Vec<String> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert!(hashes.iter().all(|h| h == &hashes[0]));
    let store = Store::open(&store_dir, false).unwrap();
    assert_eq!(store.read_content(&hashes[0]).unwrap(), data);
}

// A2: a deleted or truncated chunk file is rewritten when the same
// content is captured again, including the unchanged-content path.
#[test]
fn damaged_chunk_self_heals_on_recapture() {
    let (root, store_dir, mut store) = setup("heal");
    let file = root.join("a.txt");
    fs::write(&file, "heal me please, this content matters\n").unwrap();
    captured(&mut store, &root, &file);
    let hash = store
        .latest_version("a.txt")
        .unwrap()
        .unwrap()
        .hash
        .unwrap();
    let chunk = chunk_file(&store_dir, &hash);
    fs::remove_file(&chunk).unwrap();
    assert!(store.read_content(&hash).is_err());
    // Same content, latest version: capture is a timeline no-op but
    // must still heal the store from the bytes in hand.
    assert_eq!(
        capture_path(&mut store, &root, &file).unwrap(),
        Outcome::Unchanged
    );
    assert_eq!(
        store.read_content(&hash).unwrap(),
        b"heal me please, this content matters\n"
    );
    // Truncated chunk, healed through put_content directly.
    fs::write(&chunk, b"he").unwrap();
    store
        .put_content(b"heal me please, this content matters\n")
        .unwrap();
    assert_eq!(
        store.read_content(&hash).unwrap(),
        b"heal me please, this content matters\n"
    );
}

// A3: swapped or tampered chunks are an error on read, never
// silently restored bytes.
#[test]
fn swapped_chunks_fail_hash_verification() {
    let (_root, store_dir, mut store) = setup("swap");
    let a = store.put_content(b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap();
    let b = store.put_content(b"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").unwrap();
    let (fa, fb) = (chunk_file(&store_dir, &a), chunk_file(&store_dir, &b));
    let (ba, bb) = (fs::read(&fa).unwrap(), fs::read(&fb).unwrap());
    fs::write(&fa, &bb).unwrap();
    fs::write(&fb, &ba).unwrap();
    assert!(store.read_content(&a).is_err());
    assert!(store.read_content(&b).is_err());
}

// A4: restore records the restored state as newest, so an age prune
// cannot delete the live file's history.
#[test]
fn restore_records_state_and_prune_keeps_it() {
    let (root, _dir, mut store) = setup("restore-state");
    let file = root.join("a.txt");
    fs::write(&file, "old\n").unwrap();
    let v1 = captured(&mut store, &root, &file);
    fs::write(&file, "new\n").unwrap();
    captured(&mut store, &root, &file);
    restore_version(&mut store, v1).unwrap();
    let latest = store.latest_version("a.txt").unwrap().unwrap();
    assert_eq!(
        store.read_content(latest.hash.as_ref().unwrap()).unwrap(),
        b"old\n"
    );
    store.prune(Some(i64::MAX), None).unwrap();
    let latest = store.latest_version("a.txt").unwrap().unwrap();
    assert_eq!(
        store.read_content(latest.hash.as_ref().unwrap()).unwrap(),
        b"old\n"
    );
}

// A5: restoring over a symlink records the link, and restoring the
// snapshot recreates it.
#[cfg(unix)]
#[test]
fn restore_over_symlink_is_undoable() {
    let (root, _dir, mut store) = setup("link-restore");
    let file = root.join("a.txt");
    fs::write(&file, "first\n").unwrap();
    let v1 = captured(&mut store, &root, &file);
    fs::write(&file, "second\n").unwrap();
    captured(&mut store, &root, &file);
    let victim = root.join("victim.txt");
    fs::write(&victim, "do not touch\n").unwrap();
    fs::remove_file(&file).unwrap();
    std::os::unix::fs::symlink(&victim, &file).unwrap();

    restore_version(&mut store, v1).unwrap();
    assert_eq!(fs::read_to_string(&file).unwrap(), "first\n");
    assert_eq!(fs::read_to_string(&victim).unwrap(), "do not touch\n");
    let snapshot = store
        .versions_for("a.txt")
        .unwrap()
        .into_iter()
        .find(|v| v.kind == "symlink")
        .expect("the symlink was recorded");
    restore_version(&mut store, snapshot.id).unwrap();
    assert!(fs::symlink_metadata(&file).unwrap().file_type().is_symlink());
    assert_eq!(fs::read_link(&file).unwrap(), victim);
}

// A5/A6: a directory in the way refuses the whole rewind before any
// other file is touched.
#[test]
fn rewind_preflight_aborts_before_mutating() {
    let (root, _dir, mut store) = setup("rewind-preflight");
    let a = root.join("a.txt");
    let b = root.join("b.txt");
    fs::write(&a, "a one\n").unwrap();
    fs::write(&b, "b one\n").unwrap();
    captured(&mut store, &root, &a);
    captured(&mut store, &root, &b);
    let at = undoscope::store::now_millis();
    std::thread::sleep(std::time::Duration::from_millis(5));
    fs::write(&a, "a two\n").unwrap();
    captured(&mut store, &root, &a);
    fs::remove_file(&b).unwrap();
    fs::create_dir_all(&b).unwrap();

    let result = rewind_folder(&mut store, &root, at);
    assert!(result.is_err());
    assert_eq!(
        fs::read_to_string(&a).unwrap(),
        "a two\n",
        "no file was rewound when preflight failed"
    );
}

// A28: the undo of a rewind restores even uncaptured pre-rewind
// state, because snapshots are stamped as their own batch.
#[test]
fn rewind_undo_restores_uncaptured_state() {
    let (root, _dir, mut store) = setup("rewind-undo");
    let file = root.join("a.txt");
    fs::write(&file, "recorded\n").unwrap();
    captured(&mut store, &root, &file);
    let at = undoscope::store::now_millis();
    std::thread::sleep(std::time::Duration::from_millis(5));
    fs::write(&file, "uncaptured edit\n").unwrap();

    let report = rewind_folder(&mut store, &root, at).unwrap();
    assert_eq!(fs::read_to_string(&file).unwrap(), "recorded\n");
    rewind_folder(&mut store, &root, report.undo_at).unwrap();
    assert_eq!(fs::read_to_string(&file).unwrap(), "uncaptured edit\n");
}

// A7: --dry-run on prune and rewind changes nothing, and options a
// command does not use are refused.
#[test]
fn cli_dry_run_and_option_allowlist() {
    let (root, store_dir, mut store) = setup("cli-dry");
    let file = root.join("a.txt");
    fs::write(&file, "one\n").unwrap();
    captured(&mut store, &root, &file);
    fs::write(&file, "two\n").unwrap();
    captured(&mut store, &root, &file);
    drop(store);
    let bin = env!("CARGO_BIN_EXE_undoscope");
    let store_arg = store_dir.to_str().unwrap();

    let out = Command::new(bin)
        .args(["prune", "--dry-run", "--max-mb", "0", "--store", store_arg])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("nothing was removed"));
    let store = Store::open(&store_dir, false).unwrap();
    assert_eq!(store.versions_for("a.txt").unwrap().len(), 2);
    drop(store);

    let out = Command::new(bin)
        .args(["rewind", "--dry-run", "--at", "0", "--store", store_arg])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(file.exists(), "dry-run rewind removed the file");

    // Without --yes, a rewind removing everything is refused.
    let out = Command::new(bin)
        .args(["rewind", "--at", "0", "--store", store_arg])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(file.exists());

    for args in [
        vec!["watch", root.to_str().unwrap(), "--dry-run"],
        vec!["timeline", "--encrypt", "--store", store_arg],
        vec!["search", "hello", "world", "--store", store_arg],
        vec!["search", "--kind", "no-such-kind", "--store", store_arg],
    ] {
        let out = Command::new(bin).args(&args).output().unwrap();
        assert!(!out.status.success(), "{args:?} should be refused");
    }
}

// A8: a store inside the watched folder, named relatively, is not
// captured into itself.
#[test]
fn store_inside_root_is_not_captured() {
    let base = tmpdir("store-in-tree");
    let root = base.join("watched");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("a.txt"), "hello\n").unwrap();
    let root = root.canonicalize().unwrap();
    // Open through a relative path, as --store ./store would.
    let relative = root.join(".").join("store");
    let mut store = Store::open(&relative, true).unwrap();
    store.set_root(&root).unwrap();
    let count = scan_tree(&mut store, &root).unwrap();
    assert_eq!(count, 1);
    assert_eq!(store.all_paths().unwrap(), vec!["a.txt".to_string()]);
    // A second scan still sees only the one file.
    scan_tree(&mut store, &root).unwrap();
    assert_eq!(store.all_paths().unwrap(), vec!["a.txt".to_string()]);
}

// A9 + A19: empty passphrase refused; flipping the encrypted flag
// does not downgrade the store to plain.
#[test]
fn empty_passphrase_and_downgrade_guard() {
    let base = tmpdir("passphrase");
    let store_dir = base.join("store");
    assert!(Store::open_encrypted(&store_dir, true, "").is_err());
    {
        let mut store = Store::open_encrypted(&store_dir, true, "correct horse").unwrap();
        store.put_content(b"secret contents\n").unwrap();
    }
    {
        let conn = rusqlite::Connection::open(store_dir.join("index.db")).unwrap();
        conn.execute("DELETE FROM meta WHERE key = 'encrypted'", [])
            .unwrap();
    }
    assert!(Store::is_encrypted(&store_dir));
    assert!(
        Store::open(&store_dir, false).is_err(),
        "a store with a salt and key check must not open plain"
    );
    assert!(Store::open_encrypted(&store_dir, false, "correct horse").is_ok());
}

// A10: read-only open does not migrate or write.
#[test]
fn readonly_open_refuses_unmigrated_store() {
    let base = tmpdir("readonly");
    let store_dir = base.join("store");
    fs::create_dir_all(&store_dir).unwrap();
    {
        let conn = rusqlite::Connection::open(store_dir.join("index.db")).unwrap();
        conn.execute_batch(
            "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE files (id INTEGER PRIMARY KEY, path TEXT NOT NULL UNIQUE);
             CREATE TABLE blobs (hash TEXT PRIMARY KEY, size INTEGER NOT NULL);
             CREATE TABLE versions (id INTEGER PRIMARY KEY, file_id INTEGER NOT NULL,
                 hash TEXT, size INTEGER NOT NULL, captured_at INTEGER NOT NULL,
                 kind TEXT NOT NULL, lines_added INTEGER, lines_removed INTEGER);",
        )
        .unwrap();
    }
    assert!(Store::open_readonly(&store_dir).is_err());
    let conn = rusqlite::Connection::open(store_dir.join("index.db")).unwrap();
    let blobs: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='blobs'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(blobs, 1, "read-only open migrated the store");
}

// A11: orphan chunks are collected even when no version is doomed,
// and they do not count against the size cap.
#[test]
fn prune_collects_orphans_and_cap_excludes_them() {
    let (root, _dir, mut store) = setup("prune-orphan");
    let file = root.join("a.txt");
    fs::write(&file, "live content here\n").unwrap();
    captured(&mut store, &root, &file);
    // An orphan content no version names.
    store.put_content(&vec![b'z'; 5000]).unwrap();
    let report = store.prune_dry_run(None, Some(10_000)).unwrap();
    assert_eq!(report.versions_removed, 0, "orphans must not doom live history");
    assert!(report.chunks_removed >= 1);
    let report = store.prune(None, Some(10_000)).unwrap();
    assert_eq!(report.versions_removed, 0);
    assert!(report.chunks_removed >= 1);
    assert_eq!(store.versions_for("a.txt").unwrap().len(), 1);
}

// A14: one bad file does not abort the scan. Linux only: macOS
// filesystems refuse to create a non-UTF8 name at all.
#[cfg(target_os = "linux")]
#[test]
fn scan_isolates_one_bad_file() {
    use std::os::unix::ffi::OsStrExt;
    let (root, _dir, mut store) = setup("scan-isolate");
    fs::write(root.join("good.txt"), "good\n").unwrap();
    let bad_name = std::ffi::OsStr::from_bytes(b"bad-\xff.txt");
    fs::write(root.join(bad_name), "bad\n").unwrap();
    let count = scan_tree(&mut store, &root).unwrap();
    assert_eq!(count, 1);
    assert_eq!(store.all_paths().unwrap(), vec!["good.txt".to_string()]);
}

// A15: the pause baseline excludes paused-period changes from the
// sweep, and a later change is captured.
#[test]
fn pause_baseline_discards_paused_changes() {
    let (root, store_dir, mut store) = setup("pause");
    let file = root.join("a.txt");
    fs::write(&file, "before pause\n").unwrap();
    captured(&mut store, &root, &file);
    // Changed while paused; baseline taken at resume.
    fs::write(&file, "while paused\n").unwrap();
    let mut baseline = Some(tree_baseline(&root, &store_dir));
    let changes = sweep_changes_excluding(&mut store, &root, &mut baseline).unwrap();
    assert!(changes.is_empty(), "{changes:?}");
    assert_eq!(store.versions_for("a.txt").unwrap().len(), 1);
    // A change after resume is captured.
    std::thread::sleep(std::time::Duration::from_millis(5));
    fs::write(&file, "after resume, longer\n").unwrap();
    let changes = sweep_changes_excluding(&mut store, &root, &mut baseline).unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(store.versions_for("a.txt").unwrap().len(), 2);
}

// A17: over the cap, a marker version is recorded and no content is
// stored; restore of the marker refuses plainly.
#[test]
fn too_large_marker() {
    let (root, _dir, mut store) = setup("too-large");
    let file = root.join("big.bin");
    fs::write(&file, vec![b'x'; 5000]).unwrap();
    let outcome = capture_path_with_cap(&mut store, &root, &file, Some(1024)).unwrap();
    let id = match outcome {
        Outcome::Captured(id) => id,
        other => panic!("expected a marker capture, got {other:?}"),
    };
    let version = store.version_by_id(id).unwrap().unwrap();
    assert_eq!(version.kind, "too-large");
    assert_eq!(version.size, 5000);
    assert!(version.hash.is_none());
    assert!(restore_version(&mut store, id).is_err());
    // Shrinking under the cap captures normally again.
    fs::write(&file, "small\n").unwrap();
    captured(&mut store, &root, &file);
    assert_eq!(
        store.latest_version("big.bin").unwrap().unwrap().kind,
        "modified"
    );
}

// A18: verify reports orphan chunk files and dangling events.
#[test]
fn verify_reports_orphans_and_dangling_rows() {
    let (root, store_dir, mut store) = setup("verify-extra");
    let file = root.join("a.txt");
    fs::write(&file, "content\n").unwrap();
    captured(&mut store, &root, &file);
    assert!(store.verify().unwrap().problems.is_empty());
    fs::write(
        store_dir.join("chunks").join("ab").join("orphan.part"),
        b"leftover",
    )
    .unwrap_or_else(|_| {
        fs::create_dir_all(store_dir.join("chunks").join("ab")).unwrap();
        fs::write(
            store_dir.join("chunks").join("ab").join("orphan.part"),
            b"leftover",
        )
        .unwrap();
    });
    {
        let conn = rusqlite::Connection::open(store_dir.join("index.db")).unwrap();
        conn.execute_batch("PRAGMA foreign_keys = OFF;").unwrap();
        conn.execute(
            "INSERT INTO events(version_id, kind, subject, detail, detected)
             VALUES (99999, 'function-added', 'ghost', '', 0)",
            [],
        )
        .unwrap();
    }
    let report = store.verify().unwrap();
    assert!(
        report.problems.iter().any(|p| p.contains("not in the index")),
        "{:?}",
        report.problems
    );
    assert!(
        report.problems.iter().any(|p| p.contains("versions that do not exist")),
        "{:?}",
        report.problems
    );
}

// A21: the executable bit is recorded and restored.
#[cfg(unix)]
#[test]
fn restore_puts_back_executable_bit() {
    use std::os::unix::fs::PermissionsExt;
    let (root, _dir, mut store) = setup("mode");
    let file = root.join("run.sh");
    fs::write(&file, "#!/bin/sh\necho hi\n").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o755)).unwrap();
    let v1 = captured(&mut store, &root, &file);
    fs::remove_file(&file).unwrap();
    captured(&mut store, &root, &file);
    restore_version(&mut store, v1).unwrap();
    let mode = fs::metadata(&file).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o755);
}

// A24: ordinary path spellings resolve, and --limit applies to a
// single file's timeline.
#[test]
fn cli_path_spellings_and_limit() {
    let (root, store_dir, mut store) = setup("spellings");
    fs::create_dir_all(root.join("src")).unwrap();
    let file = root.join("src").join("a.txt");
    for text in ["one\n", "two\n", "three\n"] {
        fs::write(&file, text).unwrap();
        captured(&mut store, &root, &file);
    }
    drop(store);
    let bin = env!("CARGO_BIN_EXE_undoscope");
    let store_arg = store_dir.to_str().unwrap();
    for spelling in ["./src/a.txt", "src//a.txt", "src/sub/../a.txt", "src/a.txt"] {
        let out = Command::new(bin)
            .args(["timeline", spelling, "--limit", "2", "--store", store_arg])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{spelling}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(
            stdout.matches("src/a.txt").count(),
            2,
            "{spelling} with --limit 2 printed: {stdout}"
        );
    }
}

// A25: content search counts what it skipped.
#[test]
fn search_counts_skips() {
    let (root, _dir, mut store) = setup("search-skips");
    let bin_file = root.join("data.bin");
    fs::write(&bin_file, [0xff, 0x00, b'n', b'e', b'e', b'd', b'l', b'e']).unwrap();
    captured(&mut store, &root, &bin_file);
    let text_file = root.join("notes.txt");
    fs::write(&text_file, "a needle in text\n").unwrap();
    captured(&mut store, &root, &text_file);
    let report = store.search_content_report("needle", 10).unwrap();
    assert_eq!(report.hits.len(), 1);
    assert_eq!(report.skipped_binary, 1);
}

// A26: same-named functions in different Rust modules do not pair.
#[test]
fn rust_modules_qualify_function_names() {
    let old = "mod a { pub fn run() { let x = compute_alpha_value(); use_it(x); } }\n\
               mod b { pub fn run() { let y = compute_beta_value(); use_it(y); } }\n";
    let new = "mod a { pub fn run() { let x = compute_alpha_value(); use_it(x); } }\n\
               mod b { pub fn run() { let y = compute_gamma_value(); use_it(y); } }\n";
    let events = undoscope::semantic::analyze("a.rs", old.as_bytes(), new.as_bytes());
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].subject, "b::run");
}

// A29: a crafted file name cannot forge timeline lines.
#[cfg(unix)]
#[test]
fn timeline_sanitizes_crafted_names() {
    let (root, store_dir, mut store) = setup("terminal");
    let file = root.join("evil\ncaptured planted.txt");
    fs::write(&file, "x\n").unwrap();
    captured(&mut store, &root, &file);
    drop(store);
    let out = Command::new(env!("CARGO_BIN_EXE_undoscope"))
        .args(["timeline", "--store", store_dir.to_str().unwrap()])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("\ncaptured planted.txt"),
        "forged line in: {stdout}"
    );
}

// A30: machine config comments, relative paths, and duplicates.
#[test]
fn machine_config_parsing() {
    let base = tmpdir("machine-config");
    fs::create_dir_all(base.join("one")).unwrap();
    fs::create_dir_all(base.join("two")).unwrap();
    let config = base.join("machine.conf");
    fs::write(
        &config,
        "# folders\none # the first\ntwo\none\n\n",
    )
    .unwrap();
    let roots = undoscope::machine::read_config(&config).unwrap();
    assert_eq!(roots.len(), 2);
    assert!(roots[0].ends_with("one"));
    assert!(roots[1].ends_with("two"));
}

// Rewind preview counts without changing anything.
#[test]
fn rewind_preview_is_read_only() {
    let (root, _dir, mut store) = setup("rewind-preview");
    let file = root.join("a.txt");
    fs::write(&file, "one\n").unwrap();
    captured(&mut store, &root, &file);
    let at = undoscope::store::now_millis();
    std::thread::sleep(std::time::Duration::from_millis(5));
    fs::write(&file, "two\n").unwrap();
    captured(&mut store, &root, &file);
    let versions_before = store.versions_for("a.txt").unwrap().len();
    let report = rewind_preview(&store, &root, at).unwrap();
    assert_eq!(report.restored, 1);
    assert!(report.dry_run);
    assert_eq!(fs::read_to_string(&file).unwrap(), "two\n");
    assert_eq!(store.versions_for("a.txt").unwrap().len(), versions_before);
}
