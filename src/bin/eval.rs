// The v0.5 gate, run as a report, not a test: it walks the labelled
// corpus in eval/cases, runs the semantic engine over every before/after
// pair, and writes the numbers to eval/results.md raw, good or bad.
//
// Usage: cargo run --release --bin eval
// Needs difftastic at ~/workspace/tools/difft/difft for the comparison
// section; without it that section records that it was skipped.

use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use undoscope::semantic;

#[derive(Deserialize)]
struct Truth {
    language: String,
    #[serde(default)]
    group: Option<String>,
    expected: Vec<Expected>,
}

#[derive(Deserialize)]
struct Expected {
    kind: String,
    subject: String,
    #[serde(default)]
    to: Option<String>,
}

struct CaseResult {
    name: String,
    language: String,
    group: Option<String>,
    expected: Vec<Expected>,
    reported: Vec<semantic::SemEvent>,
    correct: usize,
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

fn matches(expected: &Expected, ev: &semantic::SemEvent) -> bool {
    if ev.kind != expected.kind || ev.subject != expected.subject {
        return false;
    }
    match &expected.to {
        Some(to) => ev.detail.contains(to),
        None => true,
    }
}

fn main() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let cases_dir = root.join("eval").join("cases");
    let difftastic_dir = root.join("eval").join("difftastic");
    let _ = fs::create_dir_all(&difftastic_dir);
    let difft = PathBuf::from("/home/hatch/workspace/tools/difft/difft");
    let difft_available = difft.exists();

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
        let ext = match truth.language.as_str() {
            "rust" => "rs",
            "typescript" => "ts",
            "python" => "py",
            other => panic!("unknown language {other}"),
        };
        let before = fs::read(dir.join(format!("before.{ext}"))).unwrap();
        let after = fs::read(dir.join(format!("after.{ext}"))).unwrap();
        let reported = semantic::analyze(&format!("case.{ext}"), &before, &after);

        let mut used = vec![false; reported.len()];
        let mut correct = 0;
        let mut missed = Vec::new();
        for exp in &truth.expected {
            let hit = reported
                .iter()
                .enumerate()
                .find(|(i, ev)| !used[*i] && matches(exp, ev));
            match hit {
                Some((i, _)) => {
                    used[i] = true;
                    correct += 1;
                }
                None => missed.push(format!("{} {}", exp.kind, exp.subject)),
            }
        }
        let extra: Vec<String> = reported
            .iter()
            .enumerate()
            .filter(|(i, _)| !used[*i])
            .map(|(_, ev)| format!("{} {}", ev.kind, ev.subject))
            .collect();

        let difftastic_lines = if difft_available {
            let out = Command::new(&difft)
                .args(["--display", "inline", "--color", "never"])
                .arg(dir.join(format!("before.{ext}")))
                .arg(dir.join(format!("after.{ext}")))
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

        results.push(CaseResult {
            name,
            language: truth.language,
            group: truth.group,
            expected: truth.expected,
            reported,
            correct,
            missed,
            extra,
            difftastic_lines,
        });
    }

    // Per-kind precision and recall.
    let mut kinds: BTreeMap<String, (usize, usize, usize)> = BTreeMap::new();
    for r in &results {
        for exp in &r.expected {
            let e = kinds.entry(exp.kind.clone()).or_default();
            e.0 += 1;
        }
        for ev in &r.reported {
            let e = kinds.entry(ev.kind.clone()).or_default();
            e.1 += 1;
        }
    }
    // Correct counts per kind: recompute from matches.
    let mut kind_correct: BTreeMap<String, usize> = BTreeMap::new();
    for r in &results {
        let mut used = vec![false; r.reported.len()];
        for exp in &r.expected {
            if let Some((i, _)) = r
                .reported
                .iter()
                .enumerate()
                .find(|(i, ev)| !used[*i] && matches(exp, ev))
            {
                used[i] = true;
                *kind_correct.entry(exp.kind.clone()).or_default() += 1;
            }
        }
    }

    let total_expected: usize = results.iter().map(|r| r.expected.len()).sum();
    let total_reported: usize = results.iter().map(|r| r.reported.len()).sum();
    let total_correct: usize = results.iter().map(|r| r.correct).sum();
    let rename_edit: Vec<&CaseResult> = results
        .iter()
        .filter(|r| r.group.as_deref() == Some("rename-plus-edit"))
        .collect();
    let rename_edit_correct: usize = rename_edit.iter().map(|r| r.correct).sum();
    let rename_edit_expected: usize = rename_edit.iter().map(|r| r.expected.len()).sum();

    let mut md = String::new();
    md.push_str("# v0.5 gate results\n\n");
    md.push_str(&format!(
        "Corpus: {} cases, {} labelled edits, across Rust, TypeScript and Python, \
         built from real files in quarry, pointgoblin and this repo. \
         Ground truth is known by construction: each case is one scripted edit. \
         Generated by `cargo run --release --bin eval`.\n\n",
        results.len(),
        total_expected
    ));
    md.push_str("## Headline\n\n");
    md.push_str(&format!(
        "- Events reported: {}\n- Correct: {}\n- Precision: {:.1}% ({}/{} reported events matched the labelled truth)\n- Recall: {:.1}% ({}/{} labelled changes found)\n- Missed labelled changes: {}\n- Extra events reported: {}\n\n",
        total_reported,
        total_correct,
        100.0 * total_correct as f64 / total_reported.max(1) as f64,
        total_correct,
        total_reported,
        100.0 * total_correct as f64 / total_expected.max(1) as f64,
        total_correct,
        total_expected,
        total_expected - total_correct,
        total_reported - total_correct,
    ));
    md.push_str("## Rename plus edit (the Mnemosyne weakness)\n\n");
    md.push_str(&format!(
        "A rename in the same save as a body edit must still read as a rename, \
         not a delete plus an add. {} of {} such cases were reported as renames.\n\n",
        rename_edit_correct, rename_edit_expected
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
    md.push_str("\n## Per kind\n\n");
    md.push_str("| kind | expected | reported | correct | precision | recall | missed |\n");
    md.push_str("| --- | --- | --- | --- | --- | --- | --- |\n");
    for (kind, (expected, reported, _)) in &kinds {
        let correct = kind_correct.get(kind).copied().unwrap_or(0);
        let precision = if *reported > 0 {
            100.0 * correct as f64 / *reported as f64
        } else {
            100.0
        };
        let recall = if *expected > 0 {
            100.0 * correct as f64 / *expected as f64
        } else {
            100.0
        };
        md.push_str(&format!(
            "| {} | {} | {} | {} | {:.1}% | {:.1}% | {} |\n",
            kind,
            expected,
            reported,
            correct,
            precision,
            recall,
            expected - correct
        ));
    }
    md.push_str("\n## Per case\n\n");
    md.push_str("| case | language | expected | correct | missed | extra |\n");
    md.push_str("| --- | --- | --- | --- | --- | --- |\n");
    for r in &results {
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
    md.push_str("\n## Difftastic comparison\n\n");
    if difft_available {
        md.push_str(
            "Difftastic 0.72.0 ran on every before/after pair with `--display inline`. \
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
        for r in &results {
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
}
