use std::fs;
use std::path::PathBuf;

use undoscope::capture::rewind_folder;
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

// Records a version with an explicit timestamp, so rewind and prune
// tests can lay out a history in the past instead of racing the clock.
fn record_at(store: &mut Store, path: &str, content: Option<&[u8]>, at: i64, kind: &str) {
    let hash = match content {
        Some(bytes) => Some(store.put_content(bytes).unwrap()),
        None => None,
    };
    let size = content.map(|b| b.len() as i64).unwrap_or(0);
    store
        .add_version(path, hash.as_deref(), size, kind, None, None, at)
        .unwrap();
}

#[test]
fn rewind_round_trip_and_undo() {
    let (root, _dir, mut store) = setup("rewind");
    let a = root.join("a.txt");
    let b = root.join("b.txt");
    let c = root.join("c.txt");

    // a changed at 2000, b arrived at 2000, c was deleted at 2000.
    record_at(&mut store, "a.txt", Some(b"one\n"), 1000, "created");
    record_at(&mut store, "a.txt", Some(b"two\n"), 2000, "modified");
    record_at(&mut store, "b.txt", Some(b"bee\n"), 2000, "created");
    record_at(&mut store, "c.txt", Some(b"see\n"), 1000, "created");
    record_at(&mut store, "c.txt", None, 2000, "deleted");
    fs::write(&a, "two\n").unwrap();
    fs::write(&b, "bee\n").unwrap();

    let report = rewind_folder(&mut store, &root, 1500).unwrap();
    assert_eq!(report.restored, 2, "a goes back, c comes back");
    assert_eq!(report.removed, 1, "b did not exist at 1500");
    assert_eq!(fs::read_to_string(&a).unwrap(), "one\n");
    assert!(!b.exists());
    assert_eq!(fs::read_to_string(&c).unwrap(), "see\n");

    // The undo of a rewind is a rewind to just before it started: every
    // snapshot and post-rewind capture is newer than that moment, so
    // the folder returns to the state the first rewind found.
    let undo_at = report.started_at - 1;
    let report = rewind_folder(&mut store, &root, undo_at).unwrap();
    assert_eq!(report.restored, 2, "a and b come forward again");
    assert_eq!(report.removed, 1, "c is deleted again");
    assert_eq!(fs::read_to_string(&a).unwrap(), "two\n");
    assert_eq!(fs::read_to_string(&b).unwrap(), "bee\n");
    assert!(!c.exists());
}

#[test]
fn rewind_records_the_state_it_leaves_behind() {
    // Regression test for a real failure: a file removed by a rewind and
    // brought back by a second rewind ended with an absence snapshot as
    // its newest version, so a prune treated the live content as an old
    // version and deleted its blob. After any rewind, the newest version
    // of a file must describe the state the file is actually in.
    let (root, _dir, mut store) = setup("rewind-state");
    let b = root.join("b.txt");
    record_at(&mut store, "b.txt", Some(b"bee\n"), 2000, "created");
    fs::write(&b, "bee\n").unwrap();

    let report = rewind_folder(&mut store, &root, 1500).unwrap();
    assert_eq!(report.removed, 1);
    assert!(!b.exists());

    let undo_at = report.started_at - 1;
    let report = rewind_folder(&mut store, &root, undo_at).unwrap();
    assert_eq!(report.restored, 1);
    assert_eq!(fs::read_to_string(&b).unwrap(), "bee\n");

    let bee_hash = blake3::hash(b"bee\n").to_hex().to_string();
    let latest = store.latest_version("b.txt").unwrap().unwrap();
    assert_eq!(latest.hash.as_deref(), Some(bee_hash.as_str()));

    // Pruning everything older than any real time must keep the content
    // the file currently holds.
    store.prune(Some(i64::MAX), None).unwrap();
    assert_eq!(store.read_content(&bee_hash).unwrap(), b"bee\n");
    assert_eq!(store.versions_for("b.txt").unwrap().len(), 1);
}

#[test]
fn prune_by_age_keeps_the_latest_version() {
    let (root, store_dir, mut store) = setup("prune-age");
    let _ = &root;
    record_at(&mut store, "x.txt", Some(b"first"), 1000, "created");
    record_at(&mut store, "x.txt", Some(b"second"), 2000, "modified");
    record_at(&mut store, "x.txt", Some(b"third"), 3000, "modified");
    // w shares its only content with z's first version. w's version is
    // its latest, so it is protected, and the shared content must
    // survive z's old version being pruned.
    record_at(&mut store, "z.txt", Some(b"shared"), 1000, "created");
    record_at(&mut store, "z.txt", Some(b"z newer"), 3000, "modified");
    record_at(&mut store, "w.txt", Some(b"shared"), 1000, "created");

    let report = store.prune(Some(2500), None).unwrap();
    assert_eq!(report.versions_removed, 3, "x v1, x v2 and z v1 are old and not latest");
    let shared_hash = blake3::hash(b"shared").to_hex().to_string();
    assert_eq!(store.read_content(&shared_hash).unwrap(), b"shared");
    let third_hash = blake3::hash(b"third").to_hex().to_string();
    assert_eq!(store.read_content(&third_hash).unwrap(), b"third");
    // The pruned chunks are gone from the disk, not just from the
    // index. "first" is a single chunk, so its chunk hash is the hash
    // of the content itself.
    let first_hash = blake3::hash(b"first").to_hex().to_string();
    let chunk_file = store_dir
        .join("chunks")
        .join(&first_hash[..2])
        .join(&first_hash);
    assert!(!chunk_file.exists());
    assert_eq!(report.chunks_removed, 2, "first and second, shared survives");
    // Every file still has exactly its latest version.
    assert_eq!(store.versions_for("x.txt").unwrap().len(), 1);
    assert_eq!(store.versions_for("w.txt").unwrap().len(), 1);
    assert_eq!(store.versions_for("z.txt").unwrap().len(), 1);
}

#[test]
fn prune_by_size_drops_oldest_first() {
    let (_root, _dir, mut store) = setup("prune-size");
    let hundred = vec![b'x'; 100];
    let two_hundred = vec![b'y'; 200];
    let three_hundred = vec![b'z'; 300];
    record_at(&mut store, "x.txt", Some(&hundred), 1000, "created");
    record_at(&mut store, "x.txt", Some(&two_hundred), 2000, "modified");
    record_at(&mut store, "x.txt", Some(&three_hundred), 3000, "modified");
    record_at(&mut store, "y.txt", Some(&vec![b'q'; 50]), 1000, "created");
    // Stored is 650 bytes. A 400 byte cap has to drop x's two oldest
    // versions (300 freed) and then stop: the latest versions stay.
    let report = store.prune(None, Some(400)).unwrap();
    assert_eq!(report.versions_removed, 2);
    assert_eq!(report.bytes_freed, 300);
    let s = store.stats().unwrap();
    assert_eq!(s.stored_bytes, 350);
    assert_eq!(store.versions_for("x.txt").unwrap().len(), 1);
    assert_eq!(store.versions_for("y.txt").unwrap().len(), 1);
}

#[test]
fn prune_with_no_matching_versions_removes_nothing() {
    let (_root, _dir, mut store) = setup("prune-none");
    record_at(&mut store, "x.txt", Some(b"only"), 1000, "created");
    // The only version is the latest, so even an age rule that covers
    // it and a zero size cap cannot touch it.
    let report = store.prune(Some(9999), Some(0)).unwrap();
    assert_eq!(report.versions_removed, 0);
    assert_eq!(store.stats().unwrap().versions, 1);
}
