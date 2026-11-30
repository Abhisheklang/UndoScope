use std::fs;
use std::path::PathBuf;

use undoscope::capture::{capture_path, Outcome};
use undoscope::store::Store;

fn tmpdir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir()
        .join(format!("undoscope-semantic-{tag}-{}", std::process::id()));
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
    store.set_root(&root).unwrap();
    (root, store_dir, store)
}

fn capture(store: &mut Store, root: &PathBuf, file: &PathBuf) -> i64 {
    match capture_path(store, root, file).unwrap() {
        Outcome::Captured(id) => id,
        other => panic!("expected a capture, got {other:?}"),
    }
}

#[test]
fn rename_is_stored_on_the_new_version() {
    let (root, _dir, mut store) = setup("rename");
    let file = root.join("greet.rs");
    fs::write(
        &file,
        "fn greet() -> &'static str {\n    \"hi\"\n}\n\nfn main() {\n    println!(\"{}\", greet());\n}\n",
    )
    .unwrap();
    capture(&mut store, &root, &file);

    // Rename the function and its call site in one save. The rename is
    // the event; the caller changing its text is not a second event.
    fs::write(
        &file,
        "fn hello() -> &'static str {\n    \"hi\"\n}\n\nfn main() {\n    println!(\"{}\", hello());\n}\n",
    )
    .unwrap();
    let v2 = capture(&mut store, &root, &file);

    let events = store.events_for_version(v2).unwrap();
    assert_eq!(events.len(), 1);
    let ev = &events[0];
    assert_eq!(ev.kind, "function-renamed");
    assert_eq!(ev.subject, "greet");
    assert!(ev.detail.contains("hello"), "detail was {}", ev.detail);
    assert!(ev.detected);
    assert!(ev.confidence.unwrap() > 0.5);
}

#[test]
fn plain_files_keep_the_line_diff_and_get_no_events() {
    // A .log file has no engine at all: not code, not prose (.txt is
    // prose since v1.1 and gets paragraph events; see tests/prose.rs).
    let (root, _dir, mut store) = setup("plain");
    let file = root.join("list.log");
    fs::write(&file, "one\ntwo\nthree\n").unwrap();
    capture(&mut store, &root, &file);
    fs::write(&file, "one\ntwo\nthree\nfour\n").unwrap();
    let v2 = capture(&mut store, &root, &file);

    assert!(store.events_for_version(v2).unwrap().is_empty());
    let versions = store.versions_for("list.log").unwrap();
    assert_eq!(versions[0].lines_added, Some(1));
    assert_eq!(versions[0].lines_removed, Some(0));
}

#[test]
fn unparsable_code_falls_back_to_the_line_diff() {
    let (root, _dir, mut store) = setup("unparsable");
    let file = root.join("broken.rs");
    fs::write(&file, "fn ok() {}\n").unwrap();
    capture(&mut store, &root, &file);
    fs::write(&file, "fn ok( {}\n").unwrap();
    let v2 = capture(&mut store, &root, &file);

    assert!(store.events_for_version(v2).unwrap().is_empty());
    let versions = store.versions_for("broken.rs").unwrap();
    assert_eq!(versions[0].lines_added, Some(1));
    assert_eq!(versions[0].lines_removed, Some(1));
}

// The v0.1 schema as shipped, copied from the v0.1 Store::open: same
// tables, no events table. Opening it with the current Store must add
// the table and then accept events, without touching what is there.
const V01_SCHEMA: &str = "
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE files (id INTEGER PRIMARY KEY, path TEXT NOT NULL UNIQUE);
CREATE TABLE blobs (hash TEXT PRIMARY KEY, size INTEGER NOT NULL);
CREATE TABLE versions (
    id INTEGER PRIMARY KEY,
    file_id INTEGER NOT NULL REFERENCES files(id),
    hash TEXT,
    size INTEGER NOT NULL,
    captured_at INTEGER NOT NULL,
    kind TEXT NOT NULL,
    lines_added INTEGER,
    lines_removed INTEGER
);
CREATE INDEX versions_file ON versions(file_id, id);";

#[test]
fn v01_store_opens_and_takes_events() {
    let base = tmpdir("migrate");
    let store_dir = base.join("store");
    fs::create_dir_all(store_dir.join("blobs")).unwrap();
    {
        let conn = rusqlite::Connection::open(store_dir.join("index.db")).unwrap();
        conn.execute_batch(V01_SCHEMA).unwrap();
    }

    let mut store = Store::open(&store_dir, false).unwrap();
    let root = base.join("watched");
    fs::create_dir_all(&root).unwrap();
    store.set_root(&root).unwrap();

    let file = root.join("a.py");
    fs::write(&file, "def f():\n    return 1\n").unwrap();
    capture(&mut store, &root, &file);
    fs::write(&file, "def f():\n    return 2\n").unwrap();
    let v2 = capture(&mut store, &root, &file);

    let events = store.events_for_version(v2).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, "body-changed");
    assert_eq!(events[0].subject, "f");
}
