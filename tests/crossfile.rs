use std::fs;
use std::path::PathBuf;

use undoscope::capture::{capture_path, cross_file_moves, Outcome};
use undoscope::store::Store;

fn tmpdir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("undoscope-xf-{tag}-{}", std::process::id()));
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
        Outcome::Captured(id) | Outcome::Deleted(id) => id,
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

const GREET: &str = "def greet(name):\n    return f\"hi {name}\"\n";

#[test]
fn function_moved_between_files_in_one_batch() {
    let (root, mut store) = setup("move");
    let a = root.join("a.py");
    let b = root.join("b.py");
    fs::write(&a, format!("{GREET}\ndef main():\n    print(greet(\"x\"))\n")).unwrap();
    fs::write(&b, "def helper():\n    return 1\n").unwrap();
    capture(&mut store, &root, &a);
    capture(&mut store, &root, &b);

    // greet leaves a.py and lands in b.py, captured as one batch.
    // main is left calling it: its body does not change, so the move
    // is the only event on either side.
    fs::write(&a, "def main():\n    print(greet(\"x\"))\n").unwrap();
    fs::write(&b, format!("def helper():\n    return 1\n\n{GREET}")).unwrap();
    let va = capture(&mut store, &root, &a);
    let vb = capture(&mut store, &root, &b);
    let made = cross_file_moves(&store, &[va, vb]).unwrap();
    assert_eq!(made, 1);

    // Neither side keeps its plain removal / addition event.
    let ea = store.events_for_version(va).unwrap();
    assert_eq!(ea.len(), 1);
    assert_eq!(ea[0].kind, "block-moved-across-files");
    assert_eq!(ea[0].subject, "greet");
    assert!(ea[0].detail.contains("b.py"), "detail was {}", ea[0].detail);
    assert!(ea[0].detected);

    let eb = store.events_for_version(vb).unwrap();
    assert_eq!(eb.len(), 1);
    assert_eq!(eb[0].kind, "block-moved-across-files");
    assert_eq!(eb[0].subject, "greet");
    assert!(eb[0].detail.contains("a.py"), "detail was {}", eb[0].detail);
}

#[test]
fn function_moved_and_edited_still_pairs() {
    let (root, mut store) = setup("moveedit");
    let a = root.join("a.py");
    let b = root.join("b.py");
    fs::write(&a, GREET).unwrap();
    fs::write(&b, "def helper():\n    return 1\n").unwrap();
    capture(&mut store, &root, &a);
    capture(&mut store, &root, &b);

    fs::remove_file(&a).unwrap();
    fs::write(
        &b,
        "def helper():\n    return 1\n\ndef greet(name):\n    msg = f\"hi {name}\"\n    return msg.upper()\n",
    )
    .unwrap();
    let va = capture(&mut store, &root, &a);
    let vb = capture(&mut store, &root, &b);
    let made = cross_file_moves(&store, &[va, vb]).unwrap();
    assert_eq!(made, 1);
    assert!(kinds(&store, vb).contains(&"block-moved-across-files".to_string()));
}

#[test]
fn similar_but_distinct_functions_do_not_pair() {
    let (root, mut store) = setup("friend");
    let a = root.join("a.py");
    let b = root.join("b.py");
    fs::write(
        &a,
        "import hashlib\n\ndef display_id(key):\n    return hashlib.sha256(key.encode()).hexdigest()[:16]\n",
    )
    .unwrap();
    fs::write(&b, "def helper():\n    return 1\n").unwrap();
    capture(&mut store, &root, &a);
    capture(&mut store, &root, &b);

    // display_id goes away; a different function with a passing
    // resemblance (a string in, a string out) appears in b.py.
    fs::write(&a, "import hashlib\n").unwrap();
    fs::write(
        &b,
        "def helper():\n    return 1\n\ndef room_label(code):\n    return f\"room {code}\"\n",
    )
    .unwrap();
    let va = capture(&mut store, &root, &a);
    let vb = capture(&mut store, &root, &b);
    let made = cross_file_moves(&store, &[va, vb]).unwrap();
    assert_eq!(made, 0);
    assert!(kinds(&store, va).contains(&"function-removed".to_string()));
    assert!(kinds(&store, vb).contains(&"function-added".to_string()));
}

#[test]
fn separate_batches_do_not_pair() {
    let (root, mut store) = setup("window");
    let a = root.join("a.py");
    let b = root.join("b.py");
    fs::write(&a, format!("{GREET}\ndef main():\n    print(greet(\"x\"))\n")).unwrap();
    fs::write(&b, "def helper():\n    return 1\n").unwrap();
    capture(&mut store, &root, &a);
    capture(&mut store, &root, &b);

    fs::write(&a, "def main():\n    print(\"x\")\n").unwrap();
    let va = capture(&mut store, &root, &a);
    // The removal is checked on its own: nothing to pair with yet.
    assert_eq!(cross_file_moves(&store, &[va]).unwrap(), 0);

    fs::write(&b, format!("def helper():\n    return 1\n\n{GREET}")).unwrap();
    let vb = capture(&mut store, &root, &b);
    // And the addition, arriving in a later batch, stays an addition.
    assert_eq!(cross_file_moves(&store, &[vb]).unwrap(), 0);
    assert!(kinds(&store, va).contains(&"function-removed".to_string()));
    assert!(kinds(&store, vb).contains(&"function-added".to_string()));
}

#[test]
fn move_into_a_new_file_pairs() {
    let (root, mut store) = setup("newfile");
    let a = root.join("a.py");
    let c = root.join("c.py");
    fs::write(&a, format!("{GREET}\ndef main():\n    print(greet(\"x\"))\n")).unwrap();
    capture(&mut store, &root, &a);

    fs::write(&a, "def main():\n    print(\"x\")\n").unwrap();
    fs::write(&c, GREET).unwrap();
    let va = capture(&mut store, &root, &a);
    let vc = capture(&mut store, &root, &c);
    let made = cross_file_moves(&store, &[va, vc]).unwrap();
    assert_eq!(made, 1);
    let ec = store.events_for_version(vc).unwrap();
    assert!(ec
        .iter()
        .any(|e| e.kind == "block-moved-across-files" && e.detail.contains("a.py")));
}
