use std::fs;
use std::path::PathBuf;

use undoscope::capture::{capture_path, Outcome};
use undoscope::store::Store;

fn tmpdir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("undoscope-search-{tag}-{}", std::process::id()));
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

fn capture(store: &mut Store, root: &PathBuf, file: &PathBuf) -> i64 {
    match capture_path(store, root, file).unwrap() {
        Outcome::Captured(id) => id,
        other => panic!("expected a capture, got {other:?}"),
    }
}

// A small history to search: a rename in a Python file, a heading
// rename in a Markdown file, and content that only exists in an old
// version.
fn build_history(tag: &str) -> (PathBuf, Store) {
    let (root, mut store) = setup(tag);
    let py = root.join("greet.py");
    fs::write(&py, "def greet(name):\n    return f\"hi {name}\"\n").unwrap();
    capture(&mut store, &root, &py);
    fs::write(&py, "def welcome(name):\n    return f\"hi {name}\"\n").unwrap();
    capture(&mut store, &root, &py);

    let md = root.join("guide.md");
    fs::write(&md, "# Guide\n\n## Configuration options\n\nSet the port.\n").unwrap();
    capture(&mut store, &root, &md);
    fs::write(&md, "# Guide\n\n## Configuration settings\n\nSet the port.\n").unwrap();
    capture(&mut store, &root, &md);
    (root, store)
}

#[test]
fn search_by_kind_lists_just_that_kind() {
    let (_root, store) = build_history("kind");
    let hits = store.search_events(Some("function-renamed"), None, 10).unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].path, "greet.py");
    assert_eq!(hits[0].event.subject, "greet");

    let hits = store
        .search_events(Some("heading-renamed"), None, 10)
        .unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].path, "guide.md");
}

#[test]
fn search_by_symbol_finds_the_events_that_name_it() {
    let (_root, store) = build_history("symbol");
    // The old name is the subject, the new name is in the detail; both
    // sides of the rename are findable.
    let hits = store.search_events(None, Some("greet"), 10).unwrap();
    assert!(hits.iter().any(|h| h.event.kind == "function-renamed"));
    let hits = store.search_events(None, Some("welcome"), 10).unwrap();
    assert!(hits.iter().any(|h| h.event.kind == "function-renamed"));
    // Kind and text combine.
    let hits = store
        .search_events(Some("heading-renamed"), Some("greet"), 10)
        .unwrap();
    assert!(hits.is_empty());
}

#[test]
fn search_text_is_literal_not_a_like_pattern() {
    let (_root, store) = build_history("literal");
    // No event subject or detail contains a percent sign or an
    // underscore, so a literal search finds nothing. As raw LIKE
    // patterns, "%" matched every event and "_" any single character.
    assert!(store.search_events(None, Some("%"), 10).unwrap().is_empty());
    assert!(store.search_events(None, Some("_"), 10).unwrap().is_empty());
    assert!(store.search_events(None, Some("\\"), 10).unwrap().is_empty());
    // Ordinary text still matches, so the escaping did not blunt the
    // search itself.
    assert!(!store.search_events(None, Some("greet"), 10).unwrap().is_empty());
}

#[test]
fn content_search_reaches_old_versions() {
    let (root, mut store) = setup("content");
    let file = root.join("notes.txt");
    fs::write(&file, "The launch checklist is ready.\n").unwrap();
    let v1 = capture(&mut store, &root, &file);
    fs::write(&file, "The launch checklist moved to the wiki.\n").unwrap();
    capture(&mut store, &root, &file);

    let hits = store.search_content("ready", 10).unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].version_id, v1);
    assert!(hits[0].snippet.contains("ready"));

    // Case does not matter, and a text that was never there finds
    // nothing.
    assert_eq!(store.search_content("READY", 10).unwrap().len(), 1);
    assert!(store.search_content("banana", 10).unwrap().is_empty());
}
