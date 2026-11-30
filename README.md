# UndoScope

UndoScope keeps a local history of a folder: every version of every file,
stored by content hash on your own machine. It covers the space git and
backup tools leave open. Git only knows what you committed, backup only
knows whole snapshots, and neither can tell you what a file looked like
twenty minutes ago or what changed in it.

This is v0.5, the semantic core. It watches, stores, lists and restores,
and for Rust, TypeScript/JavaScript and Python files the timeline names
what changed in the code instead of only counting lines: a function
renamed, a parameter added, a block moved. Files in other languages, or
code that fails to parse, still get the plain line diff.

## What works today

- `watch` follows one folder in the foreground and captures every change,
  with a short debounce so an editor saving a file five times in a burst
  produces one version, not five half-written ones.
- Content-addressed storage: each unique file content is stored once, by
  its BLAKE3 hash, no matter how many files or versions share it.
- Ignore rules in .gitignore syntax are respected, with or without a git
  repo present. The .git folder itself is never captured.
- `timeline` lists versions with timestamps and line-change counts, and
  for code files the semantic events for that version underneath:
  `renamed `greet` to `hello` (detected, 1.00 confidence)`. Renames and
  moves are similarity-based guesses, so they are labelled detected and
  carry a confidence; plain additions, removals and signature or body
  changes are not guesses and are stated flatly.
- `restore` puts a file back to any recorded version. The current state is
  captured as a snapshot first, so a restore can itself be undone by
  restoring to that snapshot.
- `show` prints any recorded version to stdout. `stats` reports file and
  version counts, raw bytes versus stored bytes, and the dedup ratio.
- Deleted files are recorded too, and restoring an earlier version brings
  them back.

## Usage

```
cargo build --release

undoscope watch ~/work/notes --store ~/work/.undoscope-store
undoscope timeline shopping-list.txt --store ~/work/.undoscope-store
undoscope restore shopping-list.txt --version 4 --store ~/work/.undoscope-store
undoscope stats --store ~/work/.undoscope-store
```

If `--store` is omitted for `watch`, the store goes to
`~/.undoscope/<hash of the folder path>`. For the other commands, pass
`--store` or set `UNDOSCOPE_STORE`. Paths are relative to the watched
folder unless absolute. Times are UTC.

## How it stores things

A store is a plain directory: `blobs/` holds one file per unique content,
named by hash, and `index.db` is a SQLite database with the file list and
version history. Nothing is uploaded anywhere. There are no accounts and
no telemetry.

## Gate results

### v0.1 (2026-11-30)

- Burst capture: 10,000 files created in a watched folder, then 2,000 of
  them modified. The index ended with exactly 10,000 files and 12,000
  versions, every file carrying the version count it should, and the
  stored contents of 200 sampled files matched byte for byte. Zero missed
  versions.
- Dedup on a real repo: with the quarry repository in the watched folder,
  the initial scan recorded 33 files, 7,681,410 raw bytes in 7,648,445
  stored bytes. After editing 17 files and duplicating the source and docs
  trees, the store held 22,797,256 raw bytes in 15,211,005 stored bytes:
  a 1.50x dedup ratio, 33.3% saved.
- Restore round-trip: the test suite covers capture, restore, undoing a
  restore, deletion and recovery, and store level dedup.

### v0.5 (2026-11-30)

The gate is a labelled corpus in `eval/cases`: 36 before/after pairs,
40 labelled edits, built from real files in quarry, pointgoblin and this
repo, with the ground truth known by construction. Run it with
`cargo run --release --bin eval`; the numbers land in `eval/results.md`.

- Precision 100.0% (40 of 40 reported events matched the labelled truth),
  recall 100.0% (40 of 40 labelled changes found), 0 missed, 0 extra.
  Per kind: function-added 6/6, function-removed 4/4, function-renamed
  9/9, signature-changed 3/3, body-changed 3/3, type-added 3/3,
  type-removed 3/3, import-changed 6/6, block-moved 3/3.
- Rename plus edit, the case a hash-based approach fails on: 6 of 6
  reported as renames, not delete plus add.
- The first run of the same corpus scored 66.1% precision: 16 of the
  extra events were rename echoes, callers whose bodies changed only
  because a callee was renamed, and one move case blamed the wrong
  function of an adjacent swap. The engine was fixed, not the report:
  a rename-echo filter drops a body-changed event when the old body,
  with the renames applied, equals the new one, and a move tie-break
  blames the function whose byte position travelled further.
- Difftastic 0.72.0 ran on the same pairs; its raw output is under
  `eval/difftastic/` and the qualitative comparison is in
  `eval/results.md`. Short version: difftastic renders the diff, the
  engine names it. For a plain add the diff is the better view. For a
  rename or a move the engine says in one line what the diff leaves the
  reader to infer from a delete hunk and an add hunk.
- Read the numbers with the caveat they carry: 40 single-edit cases,
  built by the same person who built the engine. 100% on this corpus is
  a gate pass, not proof the engine is right on real, messy, multi-edit
  saves. Real history will have cases this corpus does not cover.
- v0.1 gates re-run against the v0.5 binary: the burst gate passed
  again (10,000 files, 12,000 versions, 200 sampled files byte for
  byte), and the full test suite passes: 13 unit, 5 round-trip
  integration, 4 semantic integration, including a migration test that
  opens a v0.1-schema store and confirms it takes events.

## Honest limits

- Semantic events cover Rust, TypeScript/JavaScript and Python only.
  Other languages, unparsable code and files over 8 MB get the plain
  line diff, honestly labelled.
- Renames and moves are similarity guesses with a confidence, and they
  will sometimes be wrong. A renamed type reads as a removal plus an
  addition, not a rename.
- One folder per watch process, and the process has to be running for
  changes to be captured live. A fresh scan on startup picks up anything
  that changed while it was off.
- Linux is the only platform this has run on so far. Windows and macOS
  are untested.
- Binary files are versioned like everything else but never diffed.
- This is history, not backup. If the disk dies, the store dies with it,
  unless you point `--store` at another disk yourself.

## Development

```
cargo test
cargo run --release --bin eval
```

The code is a small library (store, capture, diff, watch, semantic)
with a thin CLI on top, so the capture engine can be tested without
the watcher.
