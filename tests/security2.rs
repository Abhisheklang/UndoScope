// Second security review: the v2.1 surface. Same discipline as
// tests/security.rs. Each test was written against a concrete
// suspicion in the new code (chunk compression, verify, moments,
// pins, the restore preview, compare, the timeline kind filter),
// run against the code as found, and kept because it either caught
// the bug or pinned behaviour that turned out to be safe. The store
// directory is treated as untrusted input throughout.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;

use undoscope::capture::{capture_path, Outcome};
use undoscope::store::{valid_moment_name, Store};
use undoscope::web::{parse_moment, serve_with_token, StoreSpot};

const TOKEN: &str = "test-token-0123456789abcdef0123456789";

fn tmpdir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("undoscope-sec2-{tag}-{}", std::process::id()));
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

fn deflate(bytes: &[u8]) -> Vec<u8> {
    use flate2::write::DeflateEncoder;
    let mut enc = DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(bytes).unwrap();
    enc.finish().unwrap()
}

// Compressible text, several chunks of it.
fn big_text(lines: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for i in 0..lines {
        out.extend_from_slice(
            format!("line {i:06} the quick brown fox jumps over the lazy dog\n").as_bytes(),
        );
    }
    out
}

fn sql(store_dir: &PathBuf) -> rusqlite::Connection {
    rusqlite::Connection::open(store_dir.join("index.db")).unwrap()
}

// ------------------------------------------------------- compression

#[test]
fn a_chunk_cannot_decompress_past_the_chunkers_own_limit() {
    // A chunk this tool writes never holds more than the chunker's
    // maximum (64 KB) of plain bytes. A crafted store can point the
    // reader at a small deflate payload that expands far past that:
    // a few KB on disk becoming megabytes in memory on every read,
    // in show, restore, the web UI and verify alike. The payload
    // below is honestly labelled and honestly hashed, so nothing
    // but a size bound can catch it.
    let (_root, store_dir, store) = setup("bomb");
    let plain = vec![0u8; 4 * 1024 * 1024];
    let payload = deflate(&plain);
    assert!(
        payload.len() < plain.len() / 50,
        "the test payload should be a real bomb: {} bytes for {} plain",
        payload.len(),
        plain.len()
    );
    let hash = blake3::hash(&plain).to_hex().to_string();
    let dir = store_dir.join("chunks").join(&hash[..2]);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(&hash), &payload).unwrap();
    {
        let conn = sql(&store_dir);
        conn.execute(
            "INSERT INTO chunks(hash, size, codec) VALUES (?1, ?2, 1)",
            rusqlite::params![hash, payload.len() as i64],
        )
        .unwrap();
        conn.execute("INSERT INTO contents(hash) VALUES (?1)", rusqlite::params![hash])
            .unwrap();
        conn.execute(
            "INSERT INTO content_chunks(content_hash, seq, chunk_hash) VALUES (?1, 0, ?1)",
            rusqlite::params![hash],
        )
        .unwrap();
    }
    let read = store.read_content(&hash);
    assert!(
        read.is_err(),
        "a 4 MB expansion from one chunk was read without a murmur"
    );
    // Verify must name the chunk as a problem, not bless it: its
    // decoded bytes hash back to its name, so only the bound catches
    // it there too.
    let report = store.verify().unwrap();
    assert!(
        !report.problems.is_empty(),
        "verify blessed an oversized chunk"
    );
}

#[test]
fn an_unknown_codec_marker_is_an_error_not_a_silent_misread() {
    // The reader believes the codec marker in the index. A marker
    // that is neither raw nor deflate must fail loudly; treating it
    // as raw hands the caller the compressed bytes as if they were
    // the content, with no error anywhere.
    let (_root, store_dir, mut store) = setup("codec");
    let data = big_text(2000);
    let hash = store.put_content(&data).unwrap();
    assert_eq!(store.read_content(&hash).unwrap(), data);
    {
        let conn = sql(&store_dir);
        let n = conn
            .execute(
                "UPDATE chunks SET codec = 7 WHERE hash IN
                 (SELECT chunk_hash FROM content_chunks WHERE content_hash = ?1)",
                rusqlite::params![hash],
            )
            .unwrap();
        assert!(n > 0, "the test needs a compressed chunk to flip");
    }
    assert!(
        store.read_content(&hash).is_err(),
        "an unknown codec was silently read as raw bytes"
    );
    let report = store.verify().unwrap();
    assert!(
        !report.problems.is_empty(),
        "verify had nothing to say about an unknown codec"
    );
}

#[test]
fn an_unknown_codec_marker_in_an_encrypted_store_is_an_error() {
    // The encrypted read path unseals, then decodes: the same marker
    // question, one layer down.
    let base = tmpdir("codec-enc");
    let store_dir = base.join("store");
    let mut store = Store::open_encrypted(&store_dir, true, "correct horse").unwrap();
    let data = big_text(2000);
    let hash = store.put_content(&data).unwrap();
    assert_eq!(store.read_content(&hash).unwrap(), data);
    {
        let conn = sql(&store_dir);
        conn.execute(
            "UPDATE chunks SET codec = 9 WHERE hash IN
             (SELECT chunk_hash FROM content_chunks WHERE content_hash = ?1)",
            rusqlite::params![hash],
        )
        .unwrap();
    }
    assert!(
        store.read_content(&hash).is_err(),
        "an unknown codec in an encrypted store was silently misread"
    );
}

#[test]
fn a_repeated_chunk_cannot_inflate_a_content_past_its_recorded_size() {
    // The aggregate of the bomb: no single chunk misbehaves, but a
    // tampered index lists the same chunk hundreds of times under
    // fresh sequence numbers, and the reassembled content grows
    // without any of it being the content the hash names. Probed
    // live before the fix: one 8 KB chunk listed 2000 times read
    // back as 16 MB. The length recorded when the content was
    // stored is the bound the reader holds it to.
    let (_root, store_dir, mut store) = setup("repeat");
    let data = big_text(600); // about 33 KB, several chunks
    let hash = store.put_content(&data).unwrap();
    assert_eq!(store.read_content(&hash).unwrap(), data);
    {
        let conn = sql(&store_dir);
        let chunk_hash: String = conn
            .query_row(
                "SELECT chunk_hash FROM content_chunks WHERE content_hash = ?1 ORDER BY seq LIMIT 1",
                rusqlite::params![hash],
                |r| r.get(0),
            )
            .unwrap();
        let max_seq: i64 = conn
            .query_row(
                "SELECT MAX(seq) FROM content_chunks WHERE content_hash = ?1",
                rusqlite::params![hash],
                |r| r.get(0),
            )
            .unwrap();
        for seq in max_seq + 1..=max_seq + 500 {
            conn.execute(
                "INSERT INTO content_chunks(content_hash, seq, chunk_hash) VALUES (?1, ?2, ?3)",
                rusqlite::params![hash, seq, chunk_hash],
            )
            .unwrap();
        }
    }
    assert!(
        store.read_content(&hash).is_err(),
        "a repeated chunk inflated a content past its recorded size without a murmur"
    );
    let report = store.verify().unwrap();
    assert!(
        !report.problems.is_empty(),
        "verify had nothing to say about an inflated content"
    );
}

#[test]
fn deflate_garbage_under_a_deflate_marker_fails_cleanly() {
    // Bytes that are not a deflate stream at all, under a deflate
    // marker: a clean error, never a panic and never the garbage
    // handed back as content. (This held before the review; the
    // test pins it.)
    let (_root, store_dir, store) = setup("garbage");
    let junk = b"this is not a deflate stream, it is just some words".to_vec();
    let hash = "a".repeat(64);
    let dir = store_dir.join("chunks").join(&hash[..2]);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(&hash), &junk).unwrap();
    {
        let conn = sql(&store_dir);
        conn.execute(
            "INSERT INTO chunks(hash, size, codec) VALUES (?1, ?2, 1)",
            rusqlite::params![hash, junk.len() as i64],
        )
        .unwrap();
        conn.execute("INSERT INTO contents(hash) VALUES (?1)", rusqlite::params![hash])
            .unwrap();
        conn.execute(
            "INSERT INTO content_chunks(content_hash, seq, chunk_hash) VALUES (?1, 0, ?1)",
            rusqlite::params![hash],
        )
        .unwrap();
    }
    assert!(store.read_content(&hash).is_err());
}

// ------------------------------------------------------- verify

#[test]
fn verify_reports_a_crafted_chunk_name_instead_of_acting_on_it() {
    // Round 1 steered chunk names at reads and at prune. Verify is
    // the new reader of the same table: a name that climbs out of
    // the store must come back as a reported problem, and the file
    // it names must be untouched.
    let (_root, store_dir, store) = setup("verify-name");
    let victim = store_dir.parent().unwrap().join("victim2.txt");
    fs::write(&victim, "keep me\n").unwrap();
    {
        let conn = sql(&store_dir);
        conn.execute(
            "INSERT INTO chunks(hash, size, codec) VALUES ('../victim2.txt', 8, 0)",
            [],
        )
        .unwrap();
    }
    let report = store.verify().unwrap();
    assert!(
        !report.problems.is_empty(),
        "verify said nothing about a crafted chunk name"
    );
    assert_eq!(fs::read_to_string(&victim).unwrap(), "keep me\n");
}

// ------------------------------------------------------- moments

#[test]
fn moment_names_cannot_be_mistaken_for_times() {
    // A moment name is resolved as a time first and as a name
    // second, so a name that parses as a time would shadow the
    // moment itself. The validation keeps bare numbers out; these
    // probes cover the shapes around that rule. (They held before
    // the review; the test pins them.)
    assert!(!valid_moment_name("1795996800000"));
    assert!(!valid_moment_name(" 1795996800000"));
    assert!(!valid_moment_name("1795996800000 "));
    assert!(!valid_moment_name(&"é".repeat(65)), "the cap counts characters");
    assert!(valid_moment_name(&"é".repeat(64)));
    // Digits in another script are a fine label and never a time:
    // the parser only reads ASCII digits and the ISO shape.
    let arabic_indic = "\u{661}\u{662}\u{663}\u{664}\u{665}";
    assert!(parse_moment(arabic_indic).is_none());
    // The ISO shape needs its colons, and a name cannot hold one,
    // so the closest a name can get still does not parse.
    assert!(valid_moment_name("2026-11-30T14-25"));
    assert!(parse_moment("2026-11-30T14-25").is_none());
    assert!(parse_moment("2026-11-30 14 25").is_none());
}

// ------------------------------------------------------- web

fn start_server_with_file(tag: &str, port: u16) -> (PathBuf, PathBuf) {
    let base = tmpdir(tag);
    let root = base.join("watched");
    fs::create_dir_all(&root).unwrap();
    let store_dir = base.join("store");
    {
        let mut st = Store::open(&store_dir, true).unwrap();
        st.set_root(&root).unwrap();
        let file = root.join("a.py");
        fs::write(&file, "def greet(name):\n    return 'hello ' + name\n").unwrap();
        captured(&mut st, &root, &file);
        fs::write(&file, "def say_hello(name):\n    return 'hello ' + name\n").unwrap();
        captured(&mut st, &root, &file);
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
fn pin_posts_from_other_origins_are_refused() {
    // The pin and unpin routes are new in this version. They change
    // what a later prune may delete, so they get the same cross-site
    // probe round 1 aimed at pause and restore.
    let (_root, store_dir) = start_server_with_file("pin-csrf", 18201);
    let foreign = http(
        18201,
        "POST /pin HTTP/1.1\r\nHost: 127.0.0.1:18201\r\nOrigin: https://evil.example\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 9\r\n\r\npath=a.py",
    );
    assert!(foreign.contains("403"), "a foreign pin post was not refused: {foreign:.80}");
    let store = Store::open(&store_dir, false).unwrap();
    assert!(!store.is_pinned("a.py").unwrap(), "a cross-site form post pinned a file");

    let body = format!("path=a.py&_t={TOKEN}");
    let own = http(
        18201,
        &format!(
            "POST /pin HTTP/1.1\r\nHost: 127.0.0.1:18201\r\nOrigin: http://127.0.0.1:18201\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ),
    );
    assert!(own.contains("303"), "the UI's own pin post was refused: {own:.80}");
    assert!(store.is_pinned("a.py").unwrap());

    let foreign_unpin = http(
        18201,
        "POST /unpin HTTP/1.1\r\nHost: 127.0.0.1:18201\r\nOrigin: https://evil.example\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 9\r\n\r\npath=a.py",
    );
    assert!(foreign_unpin.contains("403"), "a foreign unpin post was not refused");
    assert!(store.is_pinned("a.py").unwrap(), "a cross-site form post unpinned a file");
}

#[test]
fn crafted_index_text_renders_escaped_on_the_new_pages() {
    // Event kinds and moment names come out of the index, and a
    // crafted store can put markup in both. The timeline filter,
    // the home page's moment table and the rewind form's moment
    // select are new renderings of that data in this version.
    let (_root, store_dir) = start_server_with_file("esc-new", 18202);
    {
        let conn = sql(&store_dir);
        conn.execute(
            "INSERT INTO events(version_id, kind, subject, detail, confidence, detected)
             VALUES (2, '<script>alert(1)</script>', 'x', 'y', NULL, 0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO moments(name, at) VALUES ('<script>alert(2)</script>', 1234)",
            [],
        )
        .unwrap();
    }
    let timeline = http(
        18202,
        "GET /timeline?kind=%3Cscript%3Ealert(1)%3C%2Fscript%3E HTTP/1.1\r\nHost: 127.0.0.1:18202\r\n\r\n",
    );
    assert!(
        !timeline.contains("<script>alert(1)</script>"),
        "a crafted event kind reached the timeline unescaped"
    );
    assert!(timeline.contains("&lt;script&gt;alert(1)"), "the kind should render escaped");
    let home_page = http(18202, "GET / HTTP/1.1\r\nHost: 127.0.0.1:18202\r\n\r\n");
    assert!(
        !home_page.contains("<script>alert(2)</script>"),
        "a crafted moment name reached the home page unescaped"
    );
    assert!(home_page.contains("&lt;script&gt;alert(2)"));
    let rewind = http(18202, "GET /rewind HTTP/1.1\r\nHost: 127.0.0.1:18202\r\n\r\n");
    assert!(
        !rewind.contains("<script>alert(2)</script>"),
        "a crafted moment name reached the rewind form unescaped"
    );
    assert!(rewind.contains("&lt;script&gt;alert(2)"));
}

#[test]
fn compare_and_preview_reject_crafted_ids_cleanly() {
    // The compare and preview pages take version ids from the URL.
    // Overflowing, negative and non-numeric ids must be plain
    // errors, never panics and never the wrong version.
    let (_root, _dir) = start_server_with_file("ids", 18203);
    let huge = http(
        18203,
        "GET /compare?path=a.py&from=99999999999999999999999&to=1 HTTP/1.1\r\nHost: 127.0.0.1:18203\r\n\r\n",
    );
    assert!(huge.contains("400"), "an overflowing id was not a 400: {huge:.80}");
    let negative = http(
        18203,
        "GET /compare?path=a.py&from=-5&to=1 HTTP/1.1\r\nHost: 127.0.0.1:18203\r\n\r\n",
    );
    assert!(negative.contains("400"), "a negative id was not a 400: {negative:.80}");
    let missing = http(
        18203,
        "GET /restore-preview?version=-1 HTTP/1.1\r\nHost: 127.0.0.1:18203\r\n\r\n",
    );
    assert!(missing.contains("404"), "a missing version was not a 404: {missing:.80}");
    let words = http(
        18203,
        "GET /restore-preview?version=abc HTTP/1.1\r\nHost: 127.0.0.1:18203\r\n\r\n",
    );
    assert!(words.contains("400"), "a non-numeric id was not a 400: {words:.80}");
    // And the honest pair still compares.
    let ok = http(
        18203,
        "GET /compare?path=a.py&from=1&to=2 HTTP/1.1\r\nHost: 127.0.0.1:18203\r\n\r\n",
    );
    assert!(ok.contains("200"), "an honest compare failed: {ok:.80}");
}
