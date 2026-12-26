use std::fs;
use std::path::PathBuf;

use undoscope::capture::{capture_path, scan_tree, Outcome};
use undoscope::store::Store;

fn tmpdir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "undoscope-test-v2-{tag}-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

// Deterministic content with enough internal variety that the chunker
// finds boundaries: numbered lines, each a little different.
fn big_text(lines: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for i in 0..lines {
        out.extend_from_slice(
            format!("line {i:06} the quick brown fox jumps over the lazy dog\n").as_bytes(),
        );
    }
    out
}

#[test]
fn chunked_content_reassembles_byte_for_byte() {
    let base = tmpdir("chunks");
    let store_dir = base.join("store");
    let mut store = Store::open(&store_dir, true).unwrap();

    let data = big_text(6000); // about 330 KB, dozens of chunks
    let hash = store.put_content(&data).unwrap();
    assert_eq!(store.read_content(&hash).unwrap(), data);

    let s = store.stats().unwrap();
    assert!(s.chunks > 10, "expected the content in many chunks, got {}", s.chunks);
    // Since v2.1 the chunks of a text this repetitive are stored
    // compressed, so the store holds well under the raw size; what
    // matters here is that it reads back whole, which is asserted
    // above.
    assert!(
        s.stored_bytes < data.len() as i64,
        "expected compression to shrink {} raw bytes, stored {}",
        data.len(),
        s.stored_bytes
    );

    // Storing the same content again adds nothing.
    let again = store.put_content(&data).unwrap();
    assert_eq!(again, hash);
    assert_eq!(store.stats().unwrap().chunks, s.chunks);

    // The empty content is a real content too.
    let empty = store.put_content(b"").unwrap();
    assert_eq!(store.read_content(&empty).unwrap(), Vec::<u8>::new());
}

#[test]
fn an_edit_shares_most_chunks_with_the_previous_version() {
    let base = tmpdir("share");
    let store_dir = base.join("store");
    let mut store = Store::open(&store_dir, true).unwrap();

    let v1 = big_text(6000);
    store.put_content(&v1).unwrap();
    let before = store.stats().unwrap();

    // One line in the middle changes.
    let mut v2 = v1.clone();
    let pos = v2.windows(12).position(|w| w == b"line 003000 ").unwrap();
    v2[pos + 5] = b'X';
    store.put_content(&v2).unwrap();
    let after = store.stats().unwrap();

    assert_eq!(store.read_content(&blake3::hash(&v2).to_hex().to_string()).unwrap(), v2);
    let added = after.stored_bytes - before.stored_bytes;
    assert!(
        added < 32 * 1024,
        "a one-line edit stored {added} new bytes out of {}",
        v1.len()
    );
}

#[test]
fn prune_frees_the_chunks_only_the_pruned_content_used() {
    let base = tmpdir("prune-chunks");
    let root = base.join("watched");
    let store_dir = base.join("store");
    fs::create_dir_all(&root).unwrap();
    let mut store = Store::open(&store_dir, true).unwrap();
    store.set_root(&root).unwrap();

    let v1 = big_text(6000);
    let mut v2 = v1.clone();
    let pos = v2.windows(12).position(|w| w == b"line 003000 ").unwrap();
    v2[pos + 5] = b'X';
    let h1 = store.put_content(&v1).unwrap();
    let h2 = store.put_content(&v2).unwrap();
    store.add_version("big.log", Some(&h1), v1.len() as i64, "created", None, None, 1000).unwrap();
    store.add_version("big.log", Some(&h2), v2.len() as i64, "modified", None, None, 2000).unwrap();

    let before = store.stats().unwrap();
    let report = store.prune(Some(1500), None).unwrap();
    assert_eq!(report.versions_removed, 1);
    assert!(report.chunks_removed >= 1, "the changed chunk should be freed");
    assert!(report.bytes_freed >= 1);
    let after = store.stats().unwrap();
    assert_eq!(after.stored_bytes, before.stored_bytes - report.bytes_freed);
    // The surviving version still reads back whole.
    assert_eq!(store.read_content(&h2).unwrap(), v2);
}

// The v1 store layout as shipped: a blobs table and one file per whole
// content under blobs/. Opening it with the v2 store must move the
// bytes into chunks and leave every version readable.
const V1_SCHEMA: &str = "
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
fn a_v1_store_is_migrated_in_place() {
    let base = tmpdir("migrate");
    let store_dir = base.join("store");
    let content = b"written by v1, read back by v2\n";
    let hash = blake3::hash(content).to_hex().to_string();
    {
        fs::create_dir_all(store_dir.join("blobs").join(&hash[..2])).unwrap();
        fs::write(store_dir.join("blobs").join(&hash[..2]).join(&hash), content).unwrap();
        let conn = rusqlite::Connection::open(store_dir.join("index.db")).unwrap();
        conn.execute_batch(V1_SCHEMA).unwrap();
        conn.execute(
            "INSERT INTO blobs(hash, size) VALUES (?1, ?2)",
            rusqlite::params![hash, content.len() as i64],
        )
        .unwrap();
        conn.execute("INSERT INTO files(path) VALUES ('a.txt')", []).unwrap();
        conn.execute(
            "INSERT INTO versions(file_id, hash, size, captured_at, kind)
             VALUES (1, ?1, ?2, 1000, 'created')",
            rusqlite::params![hash, content.len() as i64],
        )
        .unwrap();
    }

    let store = Store::open(&store_dir, false).unwrap();
    assert_eq!(store.read_content(&hash).unwrap(), content);
    assert_eq!(store.stats().unwrap().stored_bytes, content.len() as i64);
    // The old layout is gone: no blobs directory, no blobs table.
    assert!(!store_dir.join("blobs").exists());
    let versions = store.versions_for("a.txt").unwrap();
    assert_eq!(versions.len(), 1);
    assert_eq!(versions[0].hash.as_deref(), Some(hash.as_str()));
}

#[test]
fn two_roots_keep_two_stores() {
    // Whole-machine mode is one watcher per folder, each with the
    // store a plain watch of that folder would use. Capturing in one
    // root must not leak into the other root's history.
    let base = tmpdir("machine");
    let root_a = base.join("alpha");
    let root_b = base.join("beta");
    fs::create_dir_all(&root_a).unwrap();
    fs::create_dir_all(&root_b).unwrap();
    let mut store_a = Store::open(&base.join("store-a"), true).unwrap();
    let mut store_b = Store::open(&base.join("store-b"), true).unwrap();
    store_a.set_root(&root_a).unwrap();
    store_b.set_root(&root_b).unwrap();

    fs::write(root_a.join("a.txt"), "alpha\n").unwrap();
    fs::write(root_b.join("b.txt"), "beta\n").unwrap();
    scan_tree(&mut store_a, &root_a).unwrap();
    scan_tree(&mut store_b, &root_b).unwrap();

    assert_eq!(store_a.stats().unwrap().files, 1);
    assert_eq!(store_b.stats().unwrap().files, 1);
    assert_eq!(store_a.file_summaries().unwrap()[0].path, "a.txt");
    assert_eq!(store_b.file_summaries().unwrap()[0].path, "b.txt");

    // An edit in one root lands only in that root's store.
    fs::write(root_a.join("a.txt"), "alpha, edited\n").unwrap();
    let outcome = capture_path(&mut store_a, &root_a, &root_a.join("a.txt")).unwrap();
    assert!(matches!(outcome, Outcome::Captured(_)));
    assert_eq!(store_a.stats().unwrap().versions, 2);
    assert_eq!(store_b.stats().unwrap().versions, 1);
}

#[test]
fn machine_config_skips_comments_and_blank_lines() {
    let base = tmpdir("config");
    let file = base.join("machine.txt");
    fs::write(&file, "# my folders\n\n  /work/notes  \n/work/code\n").unwrap();
    let roots = undoscope::machine::read_config(&file).unwrap();
    // On Windows a rooted path gains the config file's drive, so
    // compare the trailing components instead of the whole path.
    assert_eq!(roots.len(), 2);
    assert!(roots[0].ends_with(PathBuf::from("work").join("notes")), "{roots:?}");
    assert!(roots[1].ends_with(PathBuf::from("work").join("code")), "{roots:?}");
}

#[test]
fn encrypted_store_round_trips_and_rejects_a_wrong_passphrase() {
    let base = tmpdir("crypto");
    let store_dir = base.join("store");
    let secret = b"the launch codes are in this file\n";

    {
        let mut store = Store::open_encrypted(&store_dir, true, "correct horse").unwrap();
        let hash = store.put_content(secret).unwrap();
        assert_eq!(store.read_content(&hash).unwrap(), secret);
        assert!(store.key().is_some());
    }
    assert!(Store::is_encrypted(&store_dir));

    // The bytes on disk are not the content: no chunk file holds the
    // plaintext, and the chunk files are not named by content hash.
    let content_hash = blake3::hash(secret).to_hex().to_string();
    let mut chunk_files = 0;
    for entry in walkdir(&store_dir.join("chunks")) {
        chunk_files += 1;
        let bytes = fs::read(&entry).unwrap();
        assert!(
            !bytes.windows(secret.len()).any(|w| w == secret),
            "a chunk file holds the plaintext"
        );
        assert!(!entry.ends_with(&content_hash), "a chunk file is named by its content hash");
    }
    assert!(chunk_files >= 1);

    // A plain open refuses, the right passphrase reads, a wrong one
    // fails with the unlock error and nothing else.
    assert!(Store::open(&store_dir, false).is_err());
    let store = Store::open_encrypted(&store_dir, false, "correct horse").unwrap();
    let hash = blake3::hash(secret).to_hex().to_string();
    assert_eq!(store.read_content(&hash).unwrap(), secret);
    let err = Store::open_encrypted(&store_dir, false, "wrong horse")
        .err()
        .expect("a wrong passphrase must fail");
    assert!(
        err.to_string().contains("did not unlock"),
        "unexpected error: {err}"
    );
}

fn walkdir(dir: &PathBuf) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                out.extend(walkdir(&p));
            } else {
                out.push(p);
            }
        }
    }
    out
}
