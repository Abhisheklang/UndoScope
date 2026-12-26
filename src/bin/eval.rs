// The gate, run as a report, not a test: it walks the labelled corpus
// in eval/cases, runs the engines over every case, and writes the
// numbers to eval/results.md raw, good or bad.
//
// Three corpora, scored separately:
// - code: before/after pairs of one file, run through the tree-sitter
//   engine (the v0.5 gate, unchanged).
// - prose: before/after pairs of a Markdown or text file, run through
//   the prose engine (v1.1).
// - cross-file: two files before and after, captured into a real store
//   as one batch and checked for block-moved-across-files events
//   (v1.1). Only the move events are scored there; the removal and
//   addition they replace are the within-file engine's business.
//
// Usage: cargo run --release --bin eval
// The difftastic comparison section needs a difft binary: set
// UNDOSCOPE_DIFFT to its path, or have it on PATH, or at
// ~/workspace/tools/difft/difft. Without one that section records
// that it was skipped.

use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use undoscope::capture::{self, Outcome};
use undoscope::prose;
use undoscope::semantic;
use undoscope::store::Store;

#[derive(Deserialize, Clone)]
struct Truth {
    language: String,
    #[serde(default)]
    group: Option<String>,
    #[serde(default)]
    from_name: Option<String>,
    #[serde(default)]
    to_name: Option<String>,
    expected: Vec<Expected>,
}

#[derive(Deserialize, Clone)]
struct Expected {
    kind: String,
    subject: String,
    #[serde(default)]
    to: Option<String>,
    #[serde(default)]
    side: Option<String>,
}

struct CaseResult {
    name: String,
    category: String,
    language: String,
    group: Option<String>,
    expected: Vec<Expected>,
    reported: Vec<semantic::SemEvent>,
    correct: usize,
    correct_kinds: Vec<String>,
    missed: Vec<String>,
    extra: Vec<String>,
    difftastic_lines: Option<usize>,
}

// The qualitative read of the difftastic outputs, written after reading
// them, not from memory. It is a constant here so a re-run of the eval
// keeps it attached to the numbers it describes.
const QUALITATIVE: &str = r#"### Rename: ts-rename-fn

Difftastic shows four hunks: the definition line changed from
`linkBase` to `resolveLinkBase`, and each call site shows as a changed
line, in a comment and in two function bodies. Nothing in the output
says "renamed"; the reader has to notice the same name changing in four
places and infer it. The event engine reports one line: renamed
`linkBase` to `resolveLinkBase` (detected, 1.00 confidence), and says
nothing about the callers, because their bodies only changed through
the rename.

### Rename plus edit: py-rename-edit-2 and rs-rename-edit-2

In py-rename-edit-2 difftastic shows the definition line changing from
`deliver` to `send`, one genuinely new line (`if not message: return`),
and two call sites changing. The rename and the edit sit in the same
hunk, so a reader can see both, but still has to connect them. The
engine reports one event: renamed `Subscription::deliver` to
`Subscription::send` (detected, 0.97 confidence). The added line is
absorbed into the rename, not reported as a separate body change.

In rs-rename-edit-2 the picture is rougher for the diff: difftastic
renders the whole function as removed and re-added under the new name
`count_lines`, about forty lines, plus the two test functions that call
it as changed. Read cold, that looks like a delete plus an add. The
engine reports one event: renamed `line_counts` to `count_lines`
(detected, 0.97 confidence). This is the case the hash-based approach
fails: a rename in the same save as a body edit reads as delete and
add. The similarity score sees past the edit.

### Move: ts-move-fn

Difftastic shows `normalizeUrl` in full twice: once as removed from its
old position, once as added at its new one. A reader has to compare the
two hunks line by line to be sure nothing changed. The engine reports
one event: `normalizeUrl` moved within the file (detected, 0.90
confidence).

### Plain add: ts-add-fn

Here difftastic is the better view: the new function appears once, clean,
with no noise around it. The engine reports one line, `isAbsoluteUrl`
added, which says the same thing in fewer words but shows no code.
For a single change the diff is the thing to read; the event is the
thing to scan across a month of changes.
"#;

fn matches(expected: &Expected, ev: &semantic::SemEvent, side: Option<&str>) -> bool {
    if ev.kind != expected.kind || ev.subject != expected.subject {
        return false;
    }
    if let Some(want) = &expected.side {
        if side != Some(want.as_str()) {
            return false;
        }
    }
    match &expected.to {
        Some(to) => ev.detail.contains(to),
        None => true,
    }
}

// Greedy one-to-one matching of expected against reported, the same
// accounting for every corpus.
fn score(
    name: String,
    category: &str,
    language: String,
    group: Option<String>,
    expected: Vec<Expected>,
    reported: Vec<semantic::SemEvent>,
    sides: &[Option<String>],
    difftastic_lines: Option<usize>,
) -> CaseResult {
    let mut used = vec![false; reported.len()];
    let mut correct = 0;
    let mut correct_kinds = Vec::new();
    let mut missed = Vec::new();
    for exp in &expected {
        let hit = reported.iter().enumerate().find(|(i, ev)| {
            !used[*i] && matches(exp, ev, sides.get(*i).and_then(|s| s.as_deref()))
        });
        match hit {
            Some((i, _)) => {
                used[i] = true;
                correct += 1;
                correct_kinds.push(exp.kind.clone());
            }
            None => {
                let side = exp
                    .side
                    .as_ref()
                    .map(|s| format!(" ({s} side)"))
                    .unwrap_or_default();
                missed.push(format!("{} {}{}", exp.kind, exp.subject, side));
            }
        }
    }
    let extra: Vec<String> = reported
        .iter()
        .enumerate()
        .filter(|(i, _)| !used[*i])
        .map(|(_, ev)| format!("{} {}", ev.kind, ev.subject))
        .collect();
    CaseResult {
        name,
        category: category.to_string(),
        language,
        group,
        expected,
        reported,
        correct,
        correct_kinds,
        missed,
        extra,
        difftastic_lines,
    }
}

fn ext_for(language: &str) -> &'static str {
    match language {
        "rust" => "rs",
        "typescript" => "ts",
        "javascript" => "js",
        "tsx" => "tsx",
        "python" => "py",
        "markdown" => "md",
        "text" => "txt",
        other => panic!("unknown language {other}"),
    }
}

fn capture_one(store: &mut Store, root: &Path, file: &Path) -> i64 {
    match capture::capture_path(store, root, file).unwrap() {
        Outcome::Captured(id) | Outcome::Deleted(id) => id,
        Outcome::Unchanged => panic!("{} did not capture", file.display()),
    }
}

// A cross-file case runs the real capture path: both files are
// captured, edited, captured again as one batch, and the move check
// runs over the batch, exactly as the watcher would do it.
fn run_cross_file(
    name: &str,
    dir: &Path,
    truth: &Truth,
) -> (Vec<semantic::SemEvent>, Vec<Option<String>>) {
    let ext = ext_for(&truth.language);
    let from_name = truth.from_name.as_deref().unwrap_or("from");
    let to_name = truth.to_name.as_deref().unwrap_or("to");
    // Unique per run, not a predictable name another process could
    // pre-plant as a symlink for the remove_dir_all below.
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let base = std::env::temp_dir().join(format!(
        "undoscope-eval-{name}-{}-{unique}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let root = base.join("watched");
    let store_dir = base.join("store");
    fs::create_dir_all(&root).unwrap();
    let mut store = Store::open(&store_dir, true).unwrap();
    store.set_root(&root).unwrap();
    let from_path = root.join(from_name);
    let to_path = root.join(to_name);

    fs::write(
        &from_path,
        fs::read(dir.join(format!("from-before.{ext}"))).unwrap(),
    )
    .unwrap();
    capture_one(&mut store, &root, &from_path);
    let to_before = dir.join(format!("to-before.{ext}"));
    if to_before.exists() {
        fs::write(&to_path, fs::read(&to_before).unwrap()).unwrap();
        capture_one(&mut store, &root, &to_path);
    }

    fs::write(
        &from_path,
        fs::read(dir.join(format!("from-after.{ext}"))).unwrap(),
    )
    .unwrap();
    fs::write(
        &to_path,
        fs::read(dir.join(format!("to-after.{ext}"))).unwrap(),
    )
    .unwrap();
    let va = capture_one(&mut store, &root, &from_path);
    let vb = capture_one(&mut store, &root, &to_path);
    capture::cross_file_moves(&store, &[va, vb]).unwrap();

    let mut reported = Vec::new();
    let mut sides = Vec::new();
    for (version, side) in [(va, "from"), (vb, "to")] {
        for ev in store.events_for_version(version).unwrap() {
            if ev.kind == "block-moved-across-files" {
                reported.push(ev);
                sides.push(Some(side.to_string()));
            }
        }
    }
    let _ = fs::remove_dir_all(&base);
    (reported, sides)
}

// Where difftastic lives, if it is installed at all: an explicit
// UNDOSCOPE_DIFFT path first, then the usual install spots, then
// PATH. None means the comparison section is skipped.
fn difft_path() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("UNDOSCOPE_DIFFT") {
        let p = PathBuf::from(p);
        if p.exists() {
            return Some(p);
        }
    }
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(home) = std::env::var("HOME") {
        candidates.push(
            PathBuf::from(home)
                .join("workspace")
                .join("tools")
                .join("difft")
                .join("difft"),
        );
    }
    candidates.push(PathBuf::from("/usr/local/bin/difft"));
    candidates.push(PathBuf::from("/usr/bin/difft"));
    if let Ok(path) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path) {
            candidates.push(dir.join("difft"));
        }
    }
    candidates.into_iter().find(|p| p.exists())
}

fn main() -> std::process::ExitCode {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let cases_dir = root.join("eval").join("cases");
    let difftastic_dir = root.join("eval").join("difftastic");
    let _ = fs::create_dir_all(&difftastic_dir);
    let difft = difft_path();
    let difft_available = difft.is_some();
    let difft = difft.unwrap_or_else(|| PathBuf::from("difft"));

    let mut names: Vec<String> = fs::read_dir(&cases_dir)
        .expect("eval/cases missing; run eval/gen_cases.py first")
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    names.sort();

    let mut results: Vec<CaseResult> = Vec::new();
    for name in names {
        let dir = cases_dir.join(&name);
        let truth: Truth =
            serde_json::from_str(&fs::read_to_string(dir.join("truth.json")).unwrap()).unwrap();
        let ext = ext_for(&truth.language);
        let category = if truth.group.as_deref() == Some("cross-file") {
            "cross-file"
        } else if matches!(truth.language.as_str(), "markdown" | "text") {
            "prose"
        } else {
            "code"
        };

        if category == "cross-file" {
            let (reported, sides) = run_cross_file(&name, &dir, &truth);
            results.push(score(
                name,
                category,
                truth.language.clone(),
                truth.group.clone(),
                truth.expected.clone(),
                reported,
                &sides,
                None,
            ));
            continue;
        }

        let before = fs::read(dir.join(format!("before.{ext}"))).unwrap();
        let after = fs::read(dir.join(format!("after.{ext}"))).unwrap();
        let reported = if category == "prose" {
            prose::analyze_prose(&format!("case.{ext}"), &before, &after)
        } else {
            semantic::analyze(&format!("case.{ext}"), &before, &after)
        };

        let difftastic_lines = if category == "code" && difft_available {
            // Relative paths from the repo root, so the saved output
            // headers name the case files, not this machine's home
            // directory.
            let out = Command::new(&difft)
                .current_dir(&root)
                .args(["--display", "inline", "--color", "never"])
                .arg(format!("eval/cases/{name}/before.{ext}"))
                .arg(format!("eval/cases/{name}/after.{ext}"))
                .output();
            match out {
                Ok(o) => {
                    let text = String::from_utf8_lossy(&o.stdout).to_string();
                    fs::write(difftastic_dir.join(format!("{name}.txt")), &text).unwrap();
                    Some(text.lines().count())
                }
                Err(_) => None,
            }
        } else {
            None
        };

        results.push(score(
            name,
            category,
            truth.language.clone(),
            truth.group.clone(),
            truth.expected.clone(),
            reported,
            &[],
            difftastic_lines,
        ));
    }

    let mut md = String::new();
    md.push_str("# Eval gate results\n\n");
    let count_in = |cat: &str| results.iter().filter(|r| r.category == cat).count();
    md.push_str(&format!(
        "Corpus: {} cases in three parts, scored separately: {} code cases, \
         {} prose cases and {} cross-file cases. Ground truth is known by construction: \
         each case is one scripted edit to a real file, or, for the plain text cases, to a small \
         hand-written notes fixture. Generated by `cargo run --release --bin eval`.\n\n",
        results.len(),
        count_in("code"),
        count_in("prose"),
        count_in("cross-file")
    ));

    for (cat, title) in [
        ("code", "Code corpus"),
        ("prose", "Prose corpus"),
        ("cross-file", "Cross-file corpus"),
    ] {
        let cases: Vec<&CaseResult> = results.iter().filter(|r| r.category == cat).collect();
        if cases.is_empty() {
            continue;
        }
        let total_expected: usize = cases.iter().map(|r| r.expected.len()).sum();
        let total_reported: usize = cases.iter().map(|r| r.reported.len()).sum();
        let total_correct: usize = cases.iter().map(|r| r.correct).sum();
        md.push_str(&format!("## {title}\n\n"));
        // Plain counts, in context: how many of the reported events
        // matched the labelled truth, and how many of the labelled
        // changes were found. No percentage headline.
        md.push_str(&format!(
            "- Events reported: {}\n- Correct: {}\n- Reported events that matched the labelled truth: {} of {}\n- Labelled changes found: {} of {}\n- Missed labelled changes: {}\n- Extra events reported: {}\n\n",
            total_reported,
            total_correct,
            total_correct,
            total_reported,
            total_correct,
            total_expected,
            total_expected - total_correct,
            total_reported - total_correct,
        ));

        if cat == "code" {
            let rename_edit: Vec<&&CaseResult> = cases
                .iter()
                .filter(|r| r.group.as_deref() == Some("rename-plus-edit"))
                .collect();
            let re_correct: usize = rename_edit.iter().map(|r| r.correct).sum();
            let re_expected: usize = rename_edit.iter().map(|r| r.expected.len()).sum();
            md.push_str("### Rename plus edit (the Mnemosyne weakness)\n\n");
            md.push_str(&format!(
                "A rename in the same save as a body edit must still read as a rename, \
                 not a delete plus an add. {} of {} such cases were reported as renames.\n\n",
                re_correct, re_expected
            ));
            for r in &rename_edit {
                md.push_str(&format!(
                    "- {}: {} of {} expected events correct{}\n",
                    r.name,
                    r.correct,
                    r.expected.len(),
                    if r.missed.is_empty() {
                        String::new()
                    } else {
                        format!("; missed {}", r.missed.join(", "))
                    }
                ));
            }
            md.push_str("\n");
        }
        if cat == "cross-file" {
            md.push_str(
                "Only block-moved-across-files events are scored here: two per move, \
                 one on each file's new version. The false-friend case labels no events \
                 and passes only if no move is reported.\n\n",
            );
        }

        // Per-kind counts within this corpus.
        let mut kinds: BTreeMap<String, (usize, usize)> = BTreeMap::new();
        let mut kind_correct: BTreeMap<String, usize> = BTreeMap::new();
        for r in &cases {
            for exp in &r.expected {
                kinds.entry(exp.kind.clone()).or_default().0 += 1;
            }
            for ev in &r.reported {
                kinds.entry(ev.kind.clone()).or_default().1 += 1;
            }
            for k in &r.correct_kinds {
                *kind_correct.entry(k.clone()).or_default() += 1;
            }
        }
        md.push_str("### Per kind\n\n");
        md.push_str("| kind | expected | reported | correct | missed |\n");
        md.push_str("| --- | --- | --- | --- | --- |\n");
        for (kind, (expected, reported)) in &kinds {
            let correct = kind_correct.get(kind).copied().unwrap_or(0);
            md.push_str(&format!(
                "| {} | {} | {} | {} | {} |\n",
                kind,
                expected,
                reported,
                correct,
                expected - correct
            ));
        }
        md.push_str("\n### Per case\n\n");
        md.push_str("| case | language | expected | correct | missed | extra |\n");
        md.push_str("| --- | --- | --- | --- | --- | --- |\n");
        for r in &cases {
            md.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} |\n",
                r.name,
                r.language,
                r.expected.len(),
                r.correct,
                if r.missed.is_empty() {
                    "-".to_string()
                } else {
                    r.missed.join("; ")
                },
                if r.extra.is_empty() {
                    "-".to_string()
                } else {
                    r.extra.join("; ")
                }
            ));
        }
        md.push_str("\n");
    }

    md.push_str("## Difftastic comparison\n\n");
    if difft_available {
        md.push_str(
            "Difftastic 0.72.0 ran on every code pair with `--display inline`. \
             Its raw output for each case is saved under eval/difftastic/. \
             What follows is what it shows next to what the event engine reports, \
             read from those outputs, not from memory.\n\n",
        );
        md.push_str(QUALITATIVE);
        md.push_str("\n");
        md.push_str("## What each side is for\n\n");
        md.push_str(
            "This is not a contest and difftastic does not lose it. For a plain \
             add, remove or body change it shows the exact lines, syntax aware, \
             and that is the better view for reviewing one change. The event \
             engine earns its place in two spots: it names a rename or a move \
             in one line instead of leaving the reader to connect a delete hunk \
             to an add hunk, and it folds call-site noise into the rename instead \
             of reporting every caller as changed. A timeline of named events is \
             the readable form over weeks of history; the diff is the readable \
             form for one change. UndoScope keeps both: events in the timeline, \
             the line diff as the fallback for anything the engine cannot name.\n\n",
        );
        md.push_str("| case | difftastic output lines | what it shows |\n");
        md.push_str("| --- | --- | --- |\n");
        for r in results.iter().filter(|r| r.category == "code") {
            md.push_str(&format!(
                "| {} | {} | see eval/difftastic/{}.txt |\n",
                r.name,
                r.difftastic_lines
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                r.name
            ));
        }
    } else {
        md.push_str("Difftastic was not available when this report was generated, so no comparison ran.\n");
    }

    fs::write(root.join("eval").join("results.md"), &md).unwrap();
    println!("{md}");
    println!("wrote eval/results.md");
    // The gate is a gate: any missed or extra event fails the run,
    // so CI cannot stay green through a semantic regression while
    // the numbers quietly worsen in results.md.
    let missed: usize = results.iter().map(|r| r.missed.len()).sum();
    let extra: usize = results.iter().map(|r| r.extra.len()).sum();
    if missed + extra > 0 {
        eprintln!("eval gate failed: {missed} missed, {extra} extra");
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}
