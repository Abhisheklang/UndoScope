# UndoScope

UndoScope keeps a local history of a folder: every version of every file,
stored by content hash on your own machine. It covers the space git and
backup tools leave open. Git only knows what you committed, backup only
knows whole snapshots, and neither can tell you what a file looked like
twenty minutes ago or what changed in it.

This is v0.1, the proof build. It watches, stores, lists and restores. The
explaining part, a timeline of named structural events instead of diffs,
is the next stage and is not in this build yet.

## What works today

- `watch` follows one folder in the foreground and captures every change,
  with a short debounce so an editor saving a file five times in a burst
  produces one version, not five half-written ones.
- Content-addressed storage: each unique file content is stored once, by
  its BLAKE3 hash, no matter how many files or versions share it.
- Ignore rules in .gitignore syntax are respected, with or without a git
  repo present. The .git folder itself is never captured.
- `timeline` lists versions with timestamps and line-change counts.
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

## Gate results for this build

v0.1 had three pass-or-stop gates. All three ran against the release
binary on 2026-11-30:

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
- Restore round-trip: the test suite (3 unit, 5 integration) covers
  capture, restore, undoing a restore, deletion and recovery, and store
  level dedup. All 8 pass.

## Honest limits

- The timeline shows line counts, not explanations. The semantic layer is
  v0.5 work and this build does not pretend otherwise.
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
```

The code is a small library (store, capture, diff, watch) with a thin CLI
on top, so the capture engine can be tested without the watcher.
