use std::fs;
use std::path::PathBuf;

use undoscope::capture::{capture_path, Outcome};
use undoscope::store::Store;

fn tmpdir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("undoscope-prose-{tag}-{}", std::process::id()));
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

fn kinds(store: &Store, version: i64) -> Vec<String> {
    store
        .events_for_version(version)
        .unwrap()
        .iter()
        .map(|e| e.kind.clone())
        .collect()
}

#[test]
fn heading_rename_is_stored_on_the_new_version() {
    let (root, mut store) = setup("heading");
    let file = root.join("guide.md");
    fs::write(
        &file,
        "# Guide\n\n## Configuration options\n\nSet the port before you start.\n",
    )
    .unwrap();
    capture(&mut store, &root, &file);
    fs::write(
        &file,
        "# Guide\n\n## Configuration settings\n\nSet the port before you start.\n",
    )
    .unwrap();
    let v2 = capture(&mut store, &root, &file);

    let events = store.events_for_version(v2).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, "heading-renamed");
    assert_eq!(events[0].subject, "Configuration options");
    assert!(events[0].detail.contains("Configuration settings"));
    assert!(events[0].detected);
}

#[test]
fn section_move_is_one_event_not_one_per_paragraph() {
    let (root, mut store) = setup("section");
    let file = root.join("doc.md");
    let before = "# Doc\n\n## Alpha\n\nFirst section text lives here now.\n\n## Beta\n\nSecond section text.\n\nMore beta text.\n";
    let after = "# Doc\n\n## Beta\n\nSecond section text.\n\nMore beta text.\n\n## Alpha\n\nFirst section text lives here now.\n";
    fs::write(&file, before).unwrap();
    capture(&mut store, &root, &file);
    fs::write(&file, after).unwrap();
    let v2 = capture(&mut store, &root, &file);

    let events = store.events_for_version(v2).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, "section-moved");
    assert_eq!(events[0].subject, "Alpha");
}

#[test]
fn text_files_get_paragraph_events() {
    let (root, mut store) = setup("text");
    let file = root.join("notes.txt");
    fs::write(
        &file,
        "The meeting moved to Thursday because the room was double booked.\n\nBring the printed figures.\n",
    )
    .unwrap();
    capture(&mut store, &root, &file);
    fs::write(
        &file,
        "The meeting moved to Friday because the room was double booked.\n\nBring the printed figures.\n",
    )
    .unwrap();
    let v2 = capture(&mut store, &root, &file);

    assert_eq!(kinds(&store, v2), vec!["paragraph-edited"]);
    // The line counts are still recorded alongside the events.
    let versions = store.versions_for("notes.txt").unwrap();
    assert_eq!(versions[0].lines_added, Some(1));
    assert_eq!(versions[0].lines_removed, Some(1));
}

#[test]
fn code_block_inside_markdown_gets_no_event() {
    let (root, mut store) = setup("codeblock");
    let file = root.join("run.md");
    fs::write(&file, "# Run\n\n```sh\nrun --fast\n```\n\nThen check the output.\n").unwrap();
    capture(&mut store, &root, &file);
    fs::write(&file, "# Run\n\n```sh\nrun --slow\n```\n\nThen check the output.\n").unwrap();
    let v2 = capture(&mut store, &root, &file);

    // The change is real and the line counts show it; there is just no
    // prose event for the inside of a code block.
    assert!(store.events_for_version(v2).unwrap().is_empty());
    let versions = store.versions_for("run.md").unwrap();
    assert_eq!(versions[0].lines_added, Some(1));
    assert_eq!(versions[0].lines_removed, Some(1));
}
