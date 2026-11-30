use std::fs;
use std::path::PathBuf;

use undoscope::capture::{scan_tree, sweep_tree};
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

fn setup(tag: &str) -> (PathBuf, Store) {
    let base = tmpdir(tag);
    let root = base.join("watched");
    let store_dir = base.join("store");
    fs::create_dir_all(&root).unwrap();
    let mut store = Store::open(&store_dir, true).unwrap();
    store.set_root(&root).unwrap();
    (root, store)
}

#[test]
fn sweep_records_a_missed_edit_and_a_missed_delete() {
    let (root, mut store) = setup("sweep-recover");
    fs::write(root.join("a.txt"), "first\n").unwrap();
    fs::write(root.join("b.txt"), "keep me\n").unwrap();
    scan_tree(&mut store, &root).unwrap();

    // Both changes land with no capture in between, which is what a
    // dropped filesystem event leaves behind.
    fs::write(root.join("a.txt"), "first, edited while nobody watched\n").unwrap();
    fs::remove_file(root.join("b.txt")).unwrap();

    assert_eq!(sweep_tree(&mut store, &root).unwrap(), 2);
    assert_eq!(store.versions_for("a.txt").unwrap().len(), 2);
    let b = store.latest_version("b.txt").unwrap().unwrap();
    assert_eq!(b.kind, "deleted");
}

#[test]
fn sweep_of_an_unchanged_tree_records_nothing() {
    let (root, mut store) = setup("sweep-idle");
    fs::write(root.join("a.txt"), "settled\n").unwrap();
    scan_tree(&mut store, &root).unwrap();
    assert_eq!(sweep_tree(&mut store, &root).unwrap(), 0);
    assert_eq!(sweep_tree(&mut store, &root).unwrap(), 0);
    assert_eq!(store.versions_for("a.txt").unwrap().len(), 1);
}

#[test]
fn sweep_reads_a_same_size_edit() {
    let (root, mut store) = setup("sweep-samesize");
    let file = root.join("a.txt");
    fs::write(&file, "aaaa\n").unwrap();
    scan_tree(&mut store, &root).unwrap();
    // Same length, different words. The size half of the sweep's
    // quick check cannot tell this apart; the mtime gives it away,
    // so the file gets read and hashed after all.
    std::thread::sleep(std::time::Duration::from_millis(20));
    fs::write(&file, "bbbb\n").unwrap();
    assert_eq!(sweep_tree(&mut store, &root).unwrap(), 1);
    assert_eq!(store.versions_for("a.txt").unwrap().len(), 2);
}
