use std::fs;
use std::path::PathBuf;

use undoscope::capture::{capture_path, restore_version, Outcome};
use undoscope::store::Store;

fn tmpdir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "undoscope-test-{tag}-{}",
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
    store.set_root(&root).unwrap();
    (root, store_dir, store)
}

#[test]
fn capture_restore_and_undo_the_restore() {
    let (root, _dir, mut store) = setup("restore");
    let file = root.join("notes.txt");

    fs::write(&file, "first draft\n").unwrap();
    let v1 = match capture_path(&mut store, &root, &file).unwrap() {
        Outcome::Captured(id) => id,
        other => panic!("expected a capture, got {other:?}"),
    };

    fs::write(&file, "second draft, quite different\n").unwrap();
    capture_path(&mut store, &root, &file).unwrap();

    restore_version(&mut store, v1).unwrap();
    assert_eq!(fs::read_to_string(&file).unwrap(), "first draft\n");

    // The restore captured the pre-restore state as a snapshot. Restoring to
    // it is the undo of the restore.
    let versions = store.versions_for("notes.txt").unwrap();
    let snapshot = versions
        .iter()
        .find(|v| v.kind == "snapshot")
        .expect("restore should have taken a snapshot first");
    let snapshot_id = snapshot.id;
    assert_eq!(
        store.read_content(snapshot.hash.as_ref().unwrap()).unwrap(),
        b"second draft, quite different\n"
    );

    restore_version(&mut store, snapshot_id).unwrap();
    assert_eq!(
        fs::read_to_string(&file).unwrap(),
        "second draft, quite different\n"
    );
}

#[test]
fn identical_files_share_one_blob() {
    let (root, _dir, mut store) = setup("dedup");
    let a = root.join("a.txt");
    let b = root.join("sub").join("b.txt");
    fs::create_dir_all(b.parent().unwrap()).unwrap();
    fs::write(&a, "same content in two places\n").unwrap();
    fs::write(&b, "same content in two places\n").unwrap();

    capture_path(&mut store, &root, &a).unwrap();
    capture_path(&mut store, &root, &b).unwrap();

    let s = store.stats().unwrap();
    assert_eq!(s.files, 2);
    assert_eq!(s.versions, 2);
    assert_eq!(s.chunks, 1);
    assert_eq!(s.raw_bytes, 2 * 27);
    assert_eq!(s.stored_bytes, 27);
}

#[test]
fn recapturing_unchanged_content_is_a_noop() {
    let (root, _dir, mut store) = setup("noop");
    let file = root.join("a.txt");
    fs::write(&file, "steady\n").unwrap();
    capture_path(&mut store, &root, &file).unwrap();
    let again = capture_path(&mut store, &root, &file).unwrap();
    assert_eq!(again, Outcome::Unchanged);
    assert_eq!(store.stats().unwrap().versions, 1);
}

#[test]
fn delete_is_recorded_and_can_be_undone() {
    let (root, _dir, mut store) = setup("delete");
    let file = root.join("gone.txt");
    fs::write(&file, "here today\n").unwrap();
    let v1 = match capture_path(&mut store, &root, &file).unwrap() {
        Outcome::Captured(id) => id,
        other => panic!("expected a capture, got {other:?}"),
    };

    fs::remove_file(&file).unwrap();
    let gone = capture_path(&mut store, &root, &file).unwrap();
    assert!(matches!(gone, Outcome::Deleted(_)));

    restore_version(&mut store, v1).unwrap();
    assert_eq!(fs::read_to_string(&file).unwrap(), "here today\n");
}

#[test]
fn line_counts_land_on_the_version() {
    let (root, _dir, mut store) = setup("counts");
    let file = root.join("list.txt");
    fs::write(&file, "one\ntwo\nthree\n").unwrap();
    capture_path(&mut store, &root, &file).unwrap();
    fs::write(&file, "one\ntwo\nthree\nfour\n").unwrap();
    capture_path(&mut store, &root, &file).unwrap();

    let versions = store.versions_for("list.txt").unwrap();
    let latest = &versions[0];
    assert_eq!(latest.lines_added, Some(1));
    assert_eq!(latest.lines_removed, Some(0));
}
