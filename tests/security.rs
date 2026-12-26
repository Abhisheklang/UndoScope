// Security regression tests. Each one was written against a concrete
// suspicion, run against the code as found, and kept because it either
// caught the bug (and now guards the fix) or pinned down behaviour
// that turned out to be safe. The store directory is treated as
// untrusted input throughout: an index.db somebody else made must not
// be able to steer reads, writes or deletions outside the folders the
// tool was pointed at, and must not be able to panic it either.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;

use undoscope::capture::{capture_path, restore_version, rewind_folder, Outcome};
use undoscope::store::{now_millis, Store};
use undoscope::web::{serve_with_token, StoreSpot};

const TOKEN: &str = "test-token-0123456789abcdef0123456789";

fn tmpdir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("undoscope-sec-{tag}-{}", std::process::id()));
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

fn captured(store: &mut Store, root: &PathBuf, file: &PathBuf) -> i64 {
    match capture_path(store, root, file).unwrap() {
        Outcome::Captured(id) => id,
        other => panic!("expected a capture, got {other:?}"),
    }
}

// ---------------------------------------------------------------- web

fn start_server(tag: &str, port: u16) -> (PathBuf, PathBuf) {
    let base = tmpdir(tag);
    let root = base.join("watched");
    fs::create_dir_all(&root).unwrap();
    let store_dir = base.join("store");
    {
        let mut st = Store::open(&store_dir, true).unwrap();
        st.set_root(&root).unwrap();
    }
    let spot = StoreSpot {
        dir: store_dir.clone(),
        key: None,
        label: root.display().to_string(),
    };
    std::thread::spawn(move || {
        let _ = serve_with_token(vec![spot], port, Some(TOKEN.to_string()));
    });
    for _ in 0..100 {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    (root, store_dir)
}

fn http(port: u16, raw: &str) -> String {
    // Act as the browser that opened the printed link: carry the
    // run-token cookie on every request.
    let raw = match raw.split_once("\r\n\r\n") {
        Some((head, body)) if !head.contains("Cookie:") => format!(
            "{head}\r\nCookie: undoscope_token_{port}={TOKEN}\r\n\r\n{body}"
        ),
        _ => raw.to_string(),
    };
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(raw.as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

#[test]
fn the_web_ui_ignores_posts_from_other_origins() {
    // The CSRF shape: a form on any web page can POST to the UI with
    // no preflight, and the body parses as form fields. If the server
    // acts on it, any site the user visits while the UI runs can
    // pause capture, restore, rewind or prune their history.
    let (_root, store_dir) = start_server("web-csrf", 18101);
    let store = Store::open(&store_dir, false).unwrap();
    assert!(!store.is_paused());
    let foreign = http(
        18101,
        "POST /pause HTTP/1.1\r\nHost: 127.0.0.1:18101\r\nOrigin: https://evil.example\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 4\r\n\r\nto=1",
    );
    assert!(
        foreign.contains("403"),
        "a foreign post was not refused: {foreign:.80}"
    );
    assert!(
        !store.is_paused(),
        "a cross-site form post paused capture"
    );
    // The page's own posts carry its exact Origin and the form
    // token, and must still work. The answer is a 303 back to a GET.
    let body = format!("to=1&_t={TOKEN}");
    let own = http(
        18101,
        &format!(
            "POST /pause HTTP/1.1\r\nHost: 127.0.0.1:18101\r\nOrigin: http://127.0.0.1:18101\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ),
    );
    assert!(own.contains("303"), "the UI's own post was refused: {own:.80}");
    assert!(store.is_paused());
}

#[test]
fn the_web_ui_only_answers_loopback_hosts() {
    // DNS rebinding: an attacker's domain resolves to 127.0.0.1, the
    // browser asks for the attacker's host name, and without a Host
    // check the UI answers with the user's history, readable by the
    // attacker's page.
    let (_root, _dir) = start_server("web-host", 18102);
    let foreign = http(18102, "GET / HTTP/1.1\r\nHost: evil.example\r\n\r\n");
    assert!(
        foreign.contains("403"),
        "a foreign Host was not refused: {foreign:.80}"
    );
    assert!(!foreign.contains("unique chunks"));
    let by_ip = http(18102, "GET / HTTP/1.1\r\nHost: 127.0.0.1:18102\r\n\r\n");
    assert!(by_ip.contains("200"), "the loopback address was refused");
    let by_name = http(18102, "GET / HTTP/1.1\r\nHost: localhost:18102\r\n\r\n");
    assert!(by_name.contains("200"), "localhost was refused");
}

#[test]
fn the_web_ui_drops_a_connection_that_never_finishes_its_request() {
    // A client that sends half a request and holds the connection
    // must not hold the connection's thread forever.
    let (_root, _dir) = start_server("web-stall", 18103);
    let mut s = TcpStream::connect(("127.0.0.1", 18103)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(12))).unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n").unwrap();
    let mut buf = [0u8; 64];
    match s.read(&mut buf) {
        Ok(0) => {}
        Ok(n) => panic!("a partial request got a {n} byte response"),
        Err(e) => assert!(
            !matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ),
            "the server left a stalled connection open: {e}"
        ),
    }
}

#[test]
fn web_read_pages_do_not_reach_the_filesystem() {
    // Path parameters are index keys, not filesystem paths: traversal
    // text and null bytes must stay inert. (This held before the
    // audit; the test pins it.)
    let (_root, _dir) = start_server("web-paths", 18104);
    let page = http(
        18104,
        "GET /file?path=..%2F..%2Fetc%2Fpasswd HTTP/1.1\r\nHost: 127.0.0.1:18104\r\n\r\n",
    );
    assert!(page.contains("No versions recorded"));
    assert!(!page.contains("root:"));
    let bad = http(
        18104,
        "GET /version?id=1%00 HTTP/1.1\r\nHost: 127.0.0.1:18104\r\n\r\n",
    );
    assert!(bad.contains("400"), "a null byte id was not a 400: {bad:.80}");
}

#[test]
fn an_oversized_head_closes_the_connection_and_the_server_carries_on() {
    let (_root, _dir) = start_server("web-bighead", 18105);
    let mut s = TcpStream::connect(("127.0.0.1", 18105)).unwrap();
    let junk = vec![b'A'; 200 * 1024];
    let _ = s.write_all(&junk);
    drop(s);
    std::thread::sleep(Duration::from_millis(200));
    let page = http(18105, "GET / HTTP/1.1\r\nHost: 127.0.0.1:18105\r\n\r\n");
    assert!(page.contains("200"), "the server did not carry on");
}

// ------------------------------------------------------- write paths

#[test]
fn restore_refuses_a_recorded_path_that_escapes_the_root() {
    // The index is just a file. A store made by someone else can name
    // a version with a path that climbs out of the watched folder, or
    // an absolute one; restoring it must not write there.
    let (root, _dir, mut store) = setup("escape-restore");
    let hash = store.put_content(b"written outside\n").unwrap();
    let rel_id = store
        .add_version("../outside.txt", Some(&hash), 16, "created", None, None, 1000)
        .unwrap();
    let abs_target = root.parent().unwrap().join("abs-outside.txt");
    let abs_id = store
        .add_version(
            &abs_target.to_string_lossy(),
            Some(&hash),
            16,
            "created",
            None,
            None,
            1000,
        )
        .unwrap();
    assert!(restore_version(&mut store, rel_id).is_err());
    assert!(restore_version(&mut store, abs_id).is_err());
    assert!(!root.parent().unwrap().join("outside.txt").exists());
    assert!(!abs_target.exists());
}

#[test]
fn rewind_refuses_a_recorded_path_that_escapes_the_root() {
    let (root, _dir, mut store) = setup("escape-rewind");
    let hash = store.put_content(b"written outside\n").unwrap();
    store
        .add_version(
            "../rewind-outside.txt",
            Some(&hash),
            16,
            "created",
            None,
            None,
            1000,
        )
        .unwrap();
    let report = rewind_folder(&mut store, &root, now_millis());
    assert!(report.is_err());
    assert!(!root.parent().unwrap().join("rewind-outside.txt").exists());
}

#[cfg(unix)]
#[test]
fn restore_replaces_a_symlink_instead_of_writing_through_it() {
    // A tracked file is replaced by a symlink to a file outside the
    // folder. Restoring an old version must put a real file back, not
    // pour the old content through the link into its target.
    let (root, _dir, mut store) = setup("restore-link");
    let file = root.join("notes.txt");
    fs::write(&file, "first\n").unwrap();
    let v1 = captured(&mut store, &root, &file);
    fs::write(&file, "second\n").unwrap();
    captured(&mut store, &root, &file);

    let victim = root.parent().unwrap().join("victim.txt");
    fs::write(&victim, "do not touch\n").unwrap();
    fs::remove_file(&file).unwrap();
    std::os::unix::fs::symlink(&victim, &file).unwrap();

    restore_version(&mut store, v1).unwrap();
    assert_eq!(fs::read_to_string(&victim).unwrap(), "do not touch\n");
    assert!(
        !fs::symlink_metadata(&file)
            .unwrap()
            .file_type()
            .is_symlink(),
        "the restored file is still a symlink"
    );
    assert_eq!(fs::read_to_string(&file).unwrap(), "first\n");
}

#[cfg(unix)]
#[test]
fn restore_refuses_a_path_through_a_symlinked_parent() {
    let (root, _dir, mut store) = setup("restore-parent-link");
    let sub = root.join("sub");
    fs::create_dir_all(&sub).unwrap();
    let file = sub.join("file.txt");
    fs::write(&file, "kept\n").unwrap();
    let v1 = captured(&mut store, &root, &file);

    let outside_dir = root.parent().unwrap().join("outside-dir");
    fs::create_dir_all(&outside_dir).unwrap();
    fs::write(outside_dir.join("file.txt"), "outside original\n").unwrap();
    fs::remove_dir_all(&sub).unwrap();
    std::os::unix::fs::symlink(&outside_dir, &sub).unwrap();

    assert!(restore_version(&mut store, v1).is_err());
    assert_eq!(
        fs::read_to_string(outside_dir.join("file.txt")).unwrap(),
        "outside original\n"
    );
}

#[cfg(unix)]
#[test]
fn capture_does_not_follow_a_symlink_out_of_the_folder() {
    // The tree walk skips symlinks, but the watcher hands event paths
    // straight to capture. A link planted in the folder must not pull
    // its target's contents into the history.
    let (root, _dir, mut store) = setup("capture-link");
    let secret = root.parent().unwrap().join("secret.txt");
    fs::write(&secret, "not folder content\n").unwrap();
    let link = root.join("link.txt");
    std::os::unix::fs::symlink(&secret, &link).unwrap();
    let outcome = capture_path(&mut store, &root, &link).unwrap();
    assert_eq!(outcome, Outcome::Unchanged);
    assert!(store.latest_version("link.txt").unwrap().is_none());
}

// ------------------------------------------------------- crafted index

#[test]
fn a_crafted_chunk_name_cannot_read_files_outside_the_store() {
    // Chunk names come from the index. A name of ../secret.txt
    // resolves outside chunks/ if the path is built naively (the
    // shard directory is part of the climb), and read_content then
    // returns that file's bytes as a "chunk".
    let (_root, store_dir, store) = setup("chunk-read");
    let secret = store_dir.parent().unwrap().join("secret.txt");
    fs::write(&secret, "top secret\n").unwrap();
    {
        let conn = rusqlite::Connection::open(store_dir.join("index.db")).unwrap();
        conn.execute("INSERT INTO contents(hash) VALUES ('craftedcontent')", [])
            .unwrap();
        conn.execute(
            "INSERT INTO content_chunks(content_hash, seq, chunk_hash)
             VALUES ('craftedcontent', 0, '../secret.txt')",
            [],
        )
        .unwrap();
    }
    let read = store.read_content("craftedcontent");
    assert!(
        read.is_err(),
        "a crafted chunk name read outside the store: {read:?}"
    );
}

#[test]
fn a_crafted_chunk_name_cannot_delete_files_outside_the_store() {
    // The same steering, on the delete side: an orphan chunk row
    // whose name climbs out of the store makes prune remove that
    // file while it cleans up.
    let (root, store_dir, mut store) = setup("chunk-prune");
    let file = root.join("data.bin");
    fs::write(&file, vec![7u8; 30_000]).unwrap();
    captured(&mut store, &root, &file);
    let mut changed = vec![7u8; 30_000];
    changed[29_999] = 9;
    fs::write(&file, changed).unwrap();
    captured(&mut store, &root, &file);

    let victim = store_dir.parent().unwrap().join("victim.txt");
    fs::write(&victim, "keep me\n").unwrap();
    {
        let conn = rusqlite::Connection::open(store_dir.join("index.db")).unwrap();
        conn.execute(
            "INSERT INTO chunks(hash, size) VALUES ('../victim.txt', 8)",
            [],
        )
        .unwrap();
    }
    let report = store.prune(Some(now_millis() + 1000), None).unwrap();
    assert!(report.versions_removed >= 1);
    assert!(victim.exists(), "prune deleted a file outside the store");
}

#[test]
fn a_crafted_salt_cannot_panic_the_unlock() {
    // The kdf salt is read out of the index and hex-decoded. "a€" is
    // four bytes; slicing it at byte 2 lands inside the euro sign and
    // panics a decoder that slices the string instead of its bytes.
    let base = tmpdir("salt");
    let store_dir = base.join("store");
    {
        let _s = Store::open_encrypted(&store_dir, true, "correct horse").unwrap();
    }
    {
        let conn = rusqlite::Connection::open(store_dir.join("index.db")).unwrap();
        conn.execute(
            "UPDATE meta SET value = 'a\u{20ac}' WHERE key = 'kdf_salt'",
            [],
        )
        .unwrap();
    }
    let opened = Store::open_encrypted(&store_dir, false, "correct horse");
    assert!(opened.is_err(), "a damaged salt should fail cleanly");
}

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
fn a_crafted_v1_blob_hash_cannot_panic_the_migration() {
    // The v1 migration builds a path from the first two characters of
    // each blob hash in the old table. A one-character hash panics
    // that slice.
    let base = tmpdir("badmig");
    let store_dir = base.join("store");
    fs::create_dir_all(&store_dir).unwrap();
    {
        let conn = rusqlite::Connection::open(store_dir.join("index.db")).unwrap();
        conn.execute_batch(V1_SCHEMA).unwrap();
        conn.execute("INSERT INTO blobs(hash, size) VALUES ('x', 3)", [])
            .unwrap();
    }
    // Migration must stop and keep the old layout rather than drop
    // the blobs table over a row it cannot verify. No panic, and
    // the data that was there is still there.
    let opened = Store::open(&store_dir, false);
    assert!(opened.is_err(), "a damaged blob row should stop migration");
    let conn = rusqlite::Connection::open(store_dir.join("index.db")).unwrap();
    let kept: i64 = conn
        .query_row("SELECT COUNT(*) FROM blobs", [], |r| r.get(0))
        .unwrap();
    assert_eq!(kept, 1, "the old layout was kept");
}

#[test]
fn a_short_crafted_hash_cannot_panic_the_timeline() {
    // The timeline prints the first eight characters of a version's
    // hash. A crafted index can hold a shorter one.
    let (_root, store_dir, mut store) = setup("shorthash");
    store
        .add_version("f.txt", Some("x"), 1, "created", None, None, 1000)
        .unwrap();
    drop(store);
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_undoscope"))
        .args(["timeline", "--store", store_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "timeline failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

// ------------------------------------------------------- checked, safe

#[test]
fn prune_keeps_chunks_a_surviving_version_still_uses() {
    // Two versions share most of their chunks. Pruning the older one
    // must free only what nothing surviving references: a shared
    // chunk deleted here is the surviving version's content gone.
    let (root, _dir, mut store) = setup("prune-shared");
    let file = root.join("big.log");
    let mut first = Vec::new();
    for i in 0..4000 {
        first.extend_from_slice(format!("line {i:06} shared body of text here\n").as_bytes());
    }
    let mut second = first.clone();
    second.extend_from_slice(b"a new tail after an edit\n");
    fs::write(&file, &first).unwrap();
    captured(&mut store, &root, &file);
    fs::write(&file, &second).unwrap();
    captured(&mut store, &root, &file);
    let h2 = store
        .latest_version("big.log")
        .unwrap()
        .unwrap()
        .hash
        .unwrap();
    let report = store.prune(Some(now_millis() + 1000), None).unwrap();
    assert_eq!(report.versions_removed, 1);
    assert_eq!(store.read_content(&h2).unwrap(), second);
}

#[test]
fn names_with_quotes_are_plain_data() {
    // Every query in the store is parameterized; a file name full of
    // quotes and a search text shaped like SQL must behave as data.
    // (This held before the audit; the test pins it.)
    let (root, _dir, mut store) = setup("quotes");
    #[cfg(not(windows))]
    let name = "it's a \"quoted\" name.txt";
    // Windows file names cannot contain a double quote.
    #[cfg(windows)]
    let name = "it's a quoted name.txt";
    let file = root.join(name);
    fs::write(&file, "body\n").unwrap();
    captured(&mut store, &root, &file);
    assert_eq!(store.versions_for(name).unwrap().len(), 1);
    let hits = store
        .search_events(None, Some("' OR '1'='1"), 10)
        .unwrap();
    assert!(hits.is_empty());
    let id = store.latest_version(name).unwrap().unwrap().id;
    restore_version(&mut store, id).unwrap();
    assert_eq!(fs::read_to_string(&file).unwrap(), "body\n");
}
