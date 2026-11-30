use std::fs;
use std::path::PathBuf;

use undoscope::capture::{
    capture_path, compare_versions, restore_preview, scan_tree, sweep_changes, Outcome,
};
use undoscope::store::{valid_moment_name, Store};

fn tmpdir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "undoscope-test-v21-{tag}-{}",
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

fn setup(tag: &str) -> (PathBuf, PathBuf, Store) {
    let base = tmpdir(tag);
    let root = base.join("watched");
    let store_dir = base.join("store");
    fs::create_dir_all(&root).unwrap();
    let mut store = Store::open(&store_dir, true).unwrap();
    store.set_root(&root).unwrap();
    (root, store_dir, store)
}

fn captured(store: &mut Store, root: &PathBuf, file: &PathBuf) -> i64 {
    match capture_path(store, root, file).unwrap() {
        Outcome::Captured(id) => id,
        other => panic!("expected a capture, got {other:?}"),
    }
}

#[test]
fn compressed_chunks_round_trip_and_shrink_text() {
    let base = tmpdir("compress");
    let store_dir = base.join("store");
    let mut store = Store::open(&store_dir, true).unwrap();

    let data = big_text(6000); // about 330 KB of repetitive text
    let hash = store.put_content(&data).unwrap();
    assert_eq!(store.read_content(&hash).unwrap(), data);
    let s = store.stats().unwrap();
    assert!(
        s.stored_bytes < data.len() as i64 / 2,
        "330 KB of numbered lines should compress hard, stored {}",
        s.stored_bytes
    );

    // The shrink is compression, marked per chunk in the index.
    let conn = rusqlite::Connection::open(store_dir.join("index.db")).unwrap();
    let deflated: i64 = conn
        .query_row("SELECT COUNT(*) FROM chunks WHERE codec = 1", [], |r| r.get(0))
        .unwrap();
    assert!(deflated > 0, "no chunk carries the deflate marker");

    // Incompressible bytes are stored raw instead of grown: the
    // marker says so, and they still read back.
    let mut noise = Vec::with_capacity(100_000);
    let mut x: u64 = 7;
    for _ in 0..100_000 {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
        noise.push((x >> 33) as u8);
    }
    let nhash = store.put_content(&noise).unwrap();
    assert_eq!(store.read_content(&nhash).unwrap(), noise);
    let raw_for_noise: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM content_chunks cc JOIN chunks c ON c.hash = cc.chunk_hash
             WHERE cc.content_hash = ?1 AND c.codec = 0",
            rusqlite::params![nhash],
            |r| r.get(0),
        )
        .unwrap();
    let all_for_noise: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM content_chunks WHERE content_hash = ?1",
            rusqlite::params![nhash],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(raw_for_noise, all_for_noise);

    // An encrypted store compresses first and encrypts second: the
    // round trip works and the stored bytes show the compression.
    let enc_dir = base.join("enc-store");
    let mut enc = Store::open_encrypted(&enc_dir, true, "correct horse").unwrap();
    let ehash = enc.put_content(&data).unwrap();
    assert_eq!(enc.read_content(&ehash).unwrap(), data);
    assert!(enc.stats().unwrap().stored_bytes < data.len() as i64);
}

// The v2.0 store layout as shipped: a chunks table with no codec
// column, no moments or pins tables, and chunk files holding the
// plain bytes. Opening it with the current store must read every
// content, take new (compressed) captures alongside the old chunks,
// and verify clean.
const V2_SCHEMA: &str = "
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE files (id INTEGER PRIMARY KEY, path TEXT NOT NULL UNIQUE);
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
CREATE INDEX versions_file ON versions(file_id, id);
CREATE TABLE events (
    id INTEGER PRIMARY KEY,
    version_id INTEGER NOT NULL REFERENCES versions(id),
    kind TEXT NOT NULL,
    subject TEXT NOT NULL,
    detail TEXT NOT NULL,
    confidence REAL,
    detected INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX events_version ON events(version_id);
CREATE TABLE contents (hash TEXT PRIMARY KEY);
CREATE TABLE chunks (hash TEXT PRIMARY KEY, size INTEGER NOT NULL);
CREATE TABLE content_chunks (
    content_hash TEXT NOT NULL,
    seq INTEGER NOT NULL,
    chunk_hash TEXT NOT NULL,
    PRIMARY KEY (content_hash, seq)
);
CREATE INDEX content_chunks_chunk ON content_chunks(chunk_hash);";

#[test]
fn a_v2_store_with_raw_chunks_opens_reads_and_verifies() {
    let base = tmpdir("migrate-v2");
    let store_dir = base.join("store");
    let content = big_text(600); // about 33 KB, several chunks
    let hash = blake3::hash(&content).to_hex().to_string();
    {
        fs::create_dir_all(store_dir.join("chunks")).unwrap();
        let conn = rusqlite::Connection::open(store_dir.join("index.db")).unwrap();
        conn.execute_batch(V2_SCHEMA).unwrap();
        conn.execute("INSERT INTO contents(hash) VALUES (?1)", rusqlite::params![hash])
            .unwrap();
        for (seq, part) in undoscope::chunk::split(&content).iter().enumerate() {
            let chunk_hash = blake3::hash(part).to_hex().to_string();
            let dir = store_dir.join("chunks").join(&chunk_hash[..2]);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join(&chunk_hash), part).unwrap();
            conn.execute(
                "INSERT INTO chunks(hash, size) VALUES (?1, ?2)",
                rusqlite::params![chunk_hash, part.len() as i64],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO content_chunks(content_hash, seq, chunk_hash) VALUES (?1, ?2, ?3)",
                rusqlite::params![hash, seq as i64, chunk_hash],
            )
            .unwrap();
        }
        conn.execute("INSERT INTO files(path) VALUES ('big.log')", []).unwrap();
        conn.execute(
            "INSERT INTO versions(file_id, hash, size, captured_at, kind)
             VALUES (1, ?1, ?2, 1000, 'created')",
            rusqlite::params![hash, content.len() as i64],
        )
        .unwrap();
    }

    let mut store = Store::open(&store_dir, false).unwrap();
    // The v2.0 content reads back byte for byte.
    assert_eq!(store.read_content(&hash).unwrap(), content);
    // New captures land alongside the old chunks, compressed, and
    // both generations read back.
    let fresh = big_text(700);
    let fresh_hash = store.put_content(&fresh).unwrap();
    assert_eq!(store.read_content(&fresh_hash).unwrap(), fresh);
    assert_eq!(store.read_content(&hash).unwrap(), content);
    // The new tables exist and work on the migrated store.
    store.add_moment("from v2", 2000).unwrap();
    assert_eq!(store.moment_at("from v2").unwrap(), Some(2000));
    // And the whole mixed store verifies clean.
    let report = store.verify().unwrap();
    assert!(
        report.problems.is_empty(),
        "a migrated store should verify clean, got: {:?}",
        report.problems
    );
    assert!(report.chunks_checked > 0 && report.contents_checked >= 2);
}

#[test]
fn verify_names_a_corrupt_chunk_and_a_dangling_version() {
    let (root, store_dir, mut store) = setup("verify");
    let a = root.join("a.py");
    let b = root.join("b.txt");
    fs::write(&a, "def greet(name):\n    return 'hello ' + name\n").unwrap();
    fs::write(&b, "plain notes\n").unwrap();
    captured(&mut store, &root, &a);
    captured(&mut store, &root, &b);

    let clean = store.verify().unwrap();
    assert!(clean.problems.is_empty(), "clean store: {:?}", clean.problems);
    assert!(clean.chunks_checked >= 2 && clean.contents_checked >= 2);

    // Corrupt a.py's chunk file in place, same length, wrong bytes.
    let a_hash = store.latest_version("a.py").unwrap().unwrap().hash.unwrap();
    let conn = rusqlite::Connection::open(store_dir.join("index.db")).unwrap();
    let chunk_hash: String = conn
        .query_row(
            "SELECT chunk_hash FROM content_chunks WHERE content_hash = ?1 ORDER BY seq LIMIT 1",
            rusqlite::params![a_hash],
            |r| r.get(0),
        )
        .unwrap();
    let chunk_file = store_dir
        .join("chunks")
        .join(&chunk_hash[..2])
        .join(&chunk_hash);
    let mut bytes = fs::read(&chunk_file).unwrap();
    for byte in bytes.iter_mut() {
        *byte = byte.wrapping_add(1);
    }
    fs::write(&chunk_file, &bytes).unwrap();

    // And give b.txt a version naming a content that is not there.
    conn.execute(
        "INSERT INTO versions(file_id, hash, size, captured_at, kind)
         VALUES ((SELECT id FROM files WHERE path = 'b.txt'), ?1, 10, 3000, 'modified')",
        rusqlite::params!["f".repeat(64)],
    )
    .unwrap();
    drop(conn);

    let report = store.verify().unwrap();
    assert!(
        report.problems.iter().any(|p| p.contains("a.py")),
        "the corrupt chunk must be named with its file: {:?}",
        report.problems
    );
    assert!(
        report
            .problems
            .iter()
            .any(|p| p.contains("b.txt") && p.contains("not in the store")),
        "the dangling version must be named with its file: {:?}",
        report.problems
    );
}

#[test]
fn moments_round_trip_and_names_are_labels() {
    let base = tmpdir("moments");
    let store_dir = base.join("store");
    let mut store = Store::open(&store_dir, true).unwrap();

    assert!(store.moments().unwrap().is_empty());
    store.add_moment("before the refactor", 1_700_000_000_000).unwrap();
    store.add_moment("release day", 1_700_100_000_000).unwrap();
    assert_eq!(
        store.moment_at("before the refactor").unwrap(),
        Some(1_700_000_000_000)
    );
    assert_eq!(store.moment_at("no such moment").unwrap(), None);
    let listed = store.moments().unwrap();
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0].0, "release day", "newest first");
    // Recording the same name again moves the moment.
    store.add_moment("release day", 1_700_200_000_000).unwrap();
    assert_eq!(store.moment_at("release day").unwrap(), Some(1_700_200_000_000));

    assert!(valid_moment_name("before the refactor"));
    assert!(valid_moment_name("v2 backup"));
    assert!(valid_moment_name("pre-release_1.2"));
    assert!(!valid_moment_name(""));
    assert!(!valid_moment_name("   "));
    assert!(!valid_moment_name("12345"), "a bare number is a timestamp, not a name");
    assert!(!valid_moment_name("a/b"), "no path separators in a label");
    assert!(!valid_moment_name("semi;colon"));
    assert!(!valid_moment_name(&"x".repeat(65)));
}

#[test]
fn restore_preview_writes_nothing() {
    let (root, _dir, mut store) = setup("preview");
    let file = root.join("notes.txt");
    fs::write(&file, "first draft\n").unwrap();
    let v1 = captured(&mut store, &root, &file);
    fs::write(&file, "second draft, rewritten\n").unwrap();
    captured(&mut store, &root, &file);

    let preview = restore_preview(&store, v1).unwrap();
    assert_eq!(preview.version.id, v1);
    assert_eq!(preview.current.as_deref(), Some(b"second draft, rewritten\n".as_slice()));
    assert_eq!(preview.target.as_deref(), Some(b"first draft\n".as_slice()));

    // Nothing moved: the file keeps its current words and the store
    // gains no snapshot version.
    assert_eq!(fs::read(&file).unwrap(), b"second draft, rewritten\n");
    assert_eq!(store.stats().unwrap().versions, 2);
}

#[test]
fn compare_versions_names_the_change_and_rejects_bad_pairs() {
    let (root, _dir, mut store) = setup("compare");
    let file = root.join("a.py");
    fs::write(&file, "def greet(name):\n    return 'hello ' + name\n").unwrap();
    let v1 = captured(&mut store, &root, &file);
    fs::write(&file, "def say_hello(name):\n    return 'hello ' + name\n").unwrap();
    let v2 = captured(&mut store, &root, &file);

    let cmp = compare_versions(&store, "a.py", v1, v2).unwrap();
    assert!(
        cmp.events.iter().any(|e| e.kind == "function-renamed"),
        "the rename should be named: {:?}",
        cmp.events.iter().map(|e| &e.kind).collect::<Vec<_>>()
    );
    assert_eq!(cmp.old.as_deref(), Some(b"def greet(name):\n    return 'hello ' + name\n".as_slice()));

    let reversed = compare_versions(&store, "a.py", v2, v1).unwrap_err();
    assert!(reversed.to_string().contains("newer"), "plain message: {reversed}");
    let same = compare_versions(&store, "a.py", v1, v1).unwrap_err();
    assert!(same.to_string().contains("two different"), "plain message: {same}");
    let wrong_file = compare_versions(&store, "other.py", v1, v2).unwrap_err();
    assert!(wrong_file.to_string().contains("not both versions"), "plain message: {wrong_file}");
    let missing = compare_versions(&store, "a.py", v1, 9999).unwrap_err();
    assert!(missing.to_string().contains("no version 9999"), "plain message: {missing}");
}

#[test]
fn prune_never_touches_a_pinned_file() {
    let base = tmpdir("pins");
    let store_dir = base.join("store");
    let mut store = Store::open(&store_dir, true).unwrap();
    let record = |store: &mut Store, path: &str, body: &[u8], at: i64, kind: &str| {
        let hash = store.put_content(body).unwrap();
        store
            .add_version(path, Some(&hash), body.len() as i64, kind, None, None, at)
            .unwrap();
    };
    record(&mut store, "keep.txt", b"keep, first\n", 1000, "created");
    record(&mut store, "keep.txt", b"keep, second\n", 2000, "modified");
    record(&mut store, "drop.txt", b"drop, first\n", 1000, "created");
    record(&mut store, "drop.txt", b"drop, second\n", 2000, "modified");

    store.set_pinned("keep.txt", true).unwrap();
    assert!(store.is_pinned("keep.txt").unwrap());
    assert!(!store.is_pinned("drop.txt").unwrap());
    let summaries = store.file_summaries().unwrap();
    assert!(summaries.iter().find(|f| f.path == "keep.txt").unwrap().pinned);
    assert!(!summaries.iter().find(|f| f.path == "drop.txt").unwrap().pinned);

    // Everything older than 1500 may go. drop.txt loses its first
    // version; keep.txt loses nothing, and the report says why.
    let report = store.prune(Some(1500), None).unwrap();
    assert_eq!(report.versions_removed, 1);
    assert_eq!(report.kept_pinned, 1);
    assert_eq!(store.versions_for("keep.txt").unwrap().len(), 2);
    assert_eq!(store.versions_for("drop.txt").unwrap().len(), 1);
    // The pinned history still reads back whole.
    let first = store.versions_for("keep.txt").unwrap()[1].hash.clone().unwrap();
    assert_eq!(store.read_content(&first).unwrap(), b"keep, first\n");

    // Unpin, and the same rule takes the old version after all.
    store.set_pinned("keep.txt", false).unwrap();
    let report = store.prune(Some(1500), None).unwrap();
    assert_eq!(report.versions_removed, 1);
    assert_eq!(report.kept_pinned, 0);
    assert_eq!(store.versions_for("keep.txt").unwrap().len(), 1);
}

#[test]
fn sweep_changes_reports_what_it_captured() {
    let (root, _dir, mut store) = setup("sweep-names");
    fs::write(root.join("a.txt"), "first\n").unwrap();
    fs::write(root.join("b.txt"), "keep me\n").unwrap();
    scan_tree(&mut store, &root).unwrap();

    fs::write(root.join("a.txt"), "first, edited while nobody watched\n").unwrap();
    fs::remove_file(root.join("b.txt")).unwrap();

    let changes = sweep_changes(&mut store, &root).unwrap();
    assert_eq!(changes.len(), 2);
    assert!(changes.contains(&("a.txt".to_string(), false)), "the edit: {changes:?}");
    assert!(changes.contains(&("b.txt".to_string(), true)), "the deletion: {changes:?}");
    // A settled tree sweeps clean.
    assert!(sweep_changes(&mut store, &root).unwrap().is_empty());
}

#[test]
fn versions_with_event_kind_filters_the_timeline() {
    let (root, _dir, mut store) = setup("kind-filter");
    let file = root.join("a.py");
    fs::write(&file, "def greet(name):\n    return 'hello ' + name\n").unwrap();
    captured(&mut store, &root, &file);
    fs::write(&file, "def say_hello(name):\n    return 'hello ' + name\n").unwrap();
    let v2 = captured(&mut store, &root, &file);
    let notes = root.join("notes.txt");
    fs::write(&notes, "just some words\n").unwrap();
    captured(&mut store, &root, &notes);

    let kinds = store.event_kinds().unwrap();
    assert!(kinds.contains(&"function-renamed".to_string()), "kinds: {kinds:?}");

    let renames = store.versions_with_event_kind("function-renamed", 100).unwrap();
    assert_eq!(renames.len(), 1);
    assert_eq!(renames[0].id, v2);
    assert!(
        store
            .versions_with_event_kind("heading-renamed", 100)
            .unwrap()
            .is_empty()
    );
}
