# UndoScope

UndoScope keeps a local history of a folder: the versions of its files
that the watcher sees, stored by content hash on your own machine. That
includes versions between git commits and between backup snapshots, so
you can see what a file looked like twenty minutes ago and what changed
in it. Ignored paths and the built-in skip list below are not
captured. A symlink standing on its own is not captured either, and
symlinks are never followed; a recorded file replaced by a symlink is
recorded as a symlink version. Empty directories are not recorded.
Permission bits are recorded so a restore can put the executable bit
back; ownership, extended attributes and modification times are not.

The timeline does not stop at line counts. For Rust, TypeScript,
JavaScript and Python files (by lowercase extension, up to 8 MB, when
the file parses) it names what changed in later versions: a function
renamed, a signature changed, a block moved. That includes `.tsx` and
`.jsx` files with JSX in them. Markdown and plain text files get the
same treatment in prose terms: a heading renamed, a paragraph edited,
a section moved. A function that moves to another file is reported as
one move, on both files, not as a deletion and an unrelated addition.
Anything it cannot name keeps its line counts in the timeline, and the
version page shows a folded line diff for text files up to 8 MB.

![A short recording of the UndoScope web UI](screenshots/undoscope-demo.gif)


![The timeline, with changes named as events](screenshots/timeline-light.png)

![The home page, file list and store stats](screenshots/home-light.png)

![A version page with its diff and content](screenshots/version-light.png)

![Search across the recorded history](screenshots/search-light.png)

![The timeline in the dark theme](screenshots/timeline-dark.png)

The store dedups at chunk level, so a small edit to a large file stores
only the chunks that changed. Chunks of 1 KB or more are stored
compressed when that makes them smaller; smaller chunks are stored
raw. One process can watch several folders at once, each with its own
store, with the web UI switching between them. And a store can be
created encrypted, its contents protected by a passphrase.

## How it behaves

- Capture: the watcher records creations, edits and deletions as
  they happen, with a short debounce, so a burst of saves produces
  one version and intermediate states inside the burst are not kept.
  A periodic sweep re-walks the tree to catch what the filesystem
  events missed. A same-size edit that also sets the modification
  time backwards can evade that sweep.
- Dedup: files are stored as content-defined chunks, so editing a
  small part of a large file stores only the chunks that changed.
  On small-file histories the gain over storing whole files is
  small; on large, lightly edited files it is where the store earns
  its keep.
- Event naming: the semantic engine names structural events in code
  and prose, with line counts kept as the fallback. Semantic events
  measured on labelled corpora for code, prose and cross-file moves.
  The labelled cases are single edits built by the same person who
  built the engine, so treat the naming as a helpful guess, not
  proof. The eval binary described further down re-runs those cases
  and fails if any labelled change is missed or any extra event is
  reported.
- Storage: a store is the chunks plus a SQLite index.

## Against ZFileTimeMachine

[ZFileTimeMachine](https://github.com/TheHolyOneZ/ZFileTimeMachine)
is the closest existing tool this project compares itself against,
from its own README as read on 2026-12-26. A same-corpus storage run
against it was not possible in the environment UndoScope was built
in: it is a Tauri desktop app and needs system webview libraries and
a desktop session that a headless VM does not have, so no storage
numbers for it are claimed here. What can be compared is the design:

- Both tools use a content-addressed store with a SQLite index.
  ZFileTimeMachine dedups at file level and hashes with SHA-256;
  UndoScope hashes with BLAKE3 and dedups at chunk level, so on
  large, lightly edited files chunk dedup should store fewer chunk
  bytes. Total store size also includes the SQLite index, which has
  not been compared.
- ZFileTimeMachine offers optional zstd compression of its blobs.
  UndoScope compresses at chunk level instead, with DEFLATE: a chunk
  of 1 KB or more is stored compressed when that makes it smaller
  and raw when it would not, and the index records which, per chunk.
  On content that is already compressed (a video, a photo) neither
  tool gains anything.
- Its history shows line added and removed counts per version.
  UndoScope's timeline names structural events for code and prose,
  with the line counts kept as the fallback.
- It is a desktop app. UndoScope is a CLI plus a localhost web page.

## What works today

This list describes version 2.1.2, in the source and in the v2.1.2
release binaries.

- `watch` follows one folder in the foreground and captures changes
  as they happen, with a short debounce so an editor saving a file
  five times in a burst produces one version, not five half-written
  ones. Every 30 seconds it also sweeps the tree and records
  whatever the filesystem events missed, deletions included: a
  dropped event means a version that arrives up to half a minute
  late. The watcher prints a line for every capture it makes, the
  sweep's included. Pausing stops capture while paused, and changes
  made while paused are not captured on resume: the tree as it stands
  at resume becomes the baseline. Files over 64 MB are not captured
  by default; the timeline records a too-large marker naming the size
  instead, and `UNDOSCOPE_MAX_FILE_MB` changes the limit (0 removes
  it).
- `serve` opens a web UI on localhost only (127.0.0.1, port 7878 by
  default): the file list with the recorded moments, the timeline
  with a filter by event kind, a search
  page over the recorded history, a page per version with a folded
  line diff and the content, a compare view for any two versions of
  a file, restore through a preview page, a folder rewind form that
  offers the saved moments as targets, retention controls, pin
  buttons, and a pause button. Restore, rewind and prune in the web
  UI all go through a preview or confirmation step before anything
  changes. The startup line prints the address to open, including a
  per-run access token; opening it sets a cookie for the run and the
  pages and actions require that token, so another local process or
  a random web page cannot drive the UI. Serve only reads the
  store and runs actions on it; it captures nothing by itself. Keep `watch` running in another
  terminal to keep capturing, or use `machine`, which watches and
  serves in one process.
- Content-addressed storage: each unique content is stored once, by
  its BLAKE3 hash, no matter how many files or versions share it.
  Contents are cut into chunks first (content-defined chunking,
  boundaries set by the bytes themselves, averaging about 10 KB),
  and the sharing happens per chunk: two versions of a large file
  that differ in one paragraph share every chunk but that
  paragraph's. The chunking rule resyncs after an insert: one byte
  inserted near the front of a large file leaves most chunks shared
  with the previous version, a property the test suite guards.
  Chunks of 1 KB or more are stored DEFLATE-compressed when that
  makes them smaller and raw when it would not, with the choice
  recorded in the index per chunk, so a store written before
  compression existed reads back unchanged: its chunks are simply
  all marked raw.
- `machine` watches several folders in one process, listed one per
  line in a config file. Each folder keeps its own store, the same
  store a plain `watch` of it would use, so one folder's history
  can be pruned, paused or deleted without touching the others,
  and a damaged store costs one folder's history, not the
  machine's. Relative paths in the config resolve against the folder
  holding the config file, a leading `~/` expands to your home
  folder, a trailing comment after a space and `#` is ignored, and
  listing the same folder twice watches it once. The web UI lists
  every watched folder in a switcher row and serves each store's
  pages. On top of .gitignore, a built-in skip list keeps
  machine-generated directories out of every history:
  node_modules, target, __pycache__, .cache, .venv and venv, .next,
  .turbo, .gradle, .pytest_cache, .mypy_cache.
- Encrypted stores: `watch --encrypt` (or `machine --encrypt`)
  creates a store whose chunk contents are encrypted at rest with
  XChaCha20-Poly1305, the key derived from your passphrase with
  Argon2id. Encryption is chosen when a store is created; an
  existing plain store cannot be converted, the passphrase cannot
  be changed, an empty passphrase is refused, and a lost passphrase
  means the contents are unrecoverable. With `machine --encrypt`
  one passphrase covers every store, and the start fails if any
  existing store is plain. Compression happens before encryption;
  each encrypted chunk also carries 40 bytes of nonce and tag, so
  an encrypted store is a little larger than a plain one with the
  same history. Capture, restore and the web UI work as usual once
  the store is unlocked at startup; a wrong passphrase fails
  cleanly with "the passphrase did not unlock this store". The
  index is not encrypted, so paths, times, sizes, content hashes
  and event metadata stay readable. Only the contents are
  protected.
- Ignore rules in .gitignore syntax are respected in scans, sweeps
  and the live event path, with or without a git repo present,
  including nested .gitignore files and directory patterns. The
  live matcher is rebuilt when a .gitignore file changes. Global
  gitignore rules and `.git/info/exclude` are not read. The .git folder
  itself is never captured.
- `timeline` lists versions with timestamps (UTC) and line-change
  counts, and for code and prose files the named changes for
  that version underneath: `renamed `greet` to `hello` (detected,
  1.00 similarity)`. Renames and moves are similarity-based
  guesses, so they are labelled detected and carry a similarity
  score between the two versions, not a calibrated probability.
  Move events carry a fixed 0.90 similarity; the number marks them
  as detected. Plain additions, removals and signature or body changes are stated flatly, for
  example `changed the signature of `greet``. Import changes are
  also stated flatly, and a renamed file reads `renamed from
  `old.txt` (detected)` with no similarity number. The first
  version of a file gets no structural events, only its creation.
  The web UI's timeline can be filtered to the versions carrying
  one kind of event, picked from the kinds the store actually
  holds, and shows the newest 100 versions, saying so when more
  exist.
- Prose events for Markdown and plain text files, in the same
  timeline and the same words: `renamed the heading `Setup` to
  `Setup steps` (detected, 0.50 similarity)`, `edited the
  paragraph ... (detected, ... similarity)`, `moved the section
  `Roadmap` (detected, 0.90 similarity)`. A paragraph rewritten
  beyond recognition is reported as a removal plus an addition,
  not as an edit.
- Cross-file moves: when a function leaves one file and a highly
  similar one arrives in another file in the same capture window
  (one scan, or one burst of saves), both versions say so: `moved
  `greet` to `b.py` (detected, 1.00 similarity)` and `moved
  `greet` from `a.py` (detected, 1.00 similarity)`. The window is
  the evidence; changes that land in separate bursts are never
  paired after the fact.
- `search` looks across the recorded history: a text finds
  versions whose text content (up to 8 MB, case-insensitive)
  contains it, including versions that no longer exist on disk,
  and events that mention it. Binary, non-UTF-8 and over-8 MB
  contents are skipped. `--kind` lists events of one kind, newest
  first, up to `--limit` (30 by default); the limit caps the total
  results printed across both. Binary and oversized contents are
  skipped by content search and counted in its output. The web UI has
  the same search on its own page, showing the newest 100 results
  and saying so when more exist.
- `restore` puts a file back to any recorded version. The current
  state is captured as a snapshot first when it differs from the
  target, so a restore can itself be undone by restoring to that
  snapshot. Permission bits are restored with the content;
  ownership, extended attributes and modification times are not.
  `restore --dry-run` shows what the restore would change, the line diff and the
  named events, and writes nothing to the watched folder; the web
  UI does the same through a preview page with a confirm button,
  and only the confirmation restores. The same applies to the
  other `--dry-run` options: they report what would happen and
  change nothing in the watched folder.
- `diff` compares any two versions of a file: the line diff
  between them and, for code and prose, the events the engines
  name between the two contents. The file's page in the web UI
  has the same comparison behind two version pickers. A reversed
  or mismatched pair fails with a plain message saying what is
  wrong with it.
- `rewind` puts a whole folder back to a point in time. Every
  recorded file's current state is snapshotted first when it
  differs, the state the rewind leaves behind is recorded, and
  the command prints the moment to rewind to if you want the
  rewind itself undone. `rewind --dry-run` previews the same
  plan and changes nothing, and a rewind that would remove every
  recorded file needs `--yes`. Files that were never recorded are
  left alone, and empty directories are neither removed nor
  restored; permission bits are restored with file contents.
  Points in time can be named: `moment <name>` labels the current time, and naming a moment that already
  exists moves it to now; `moments` lists the labels, and
  `rewind --at <name>` goes back to one. The web UI lists moments
  on its home page and offers them on the rewind form, with a
  confirmation step before the rewind runs.
- `prune` applies the retention rules: drop versions older than a
  number of days, or drop the oldest versions until the stored
  chunks fit a size cap (the SQLite index is not counted, so the
  store directory can stay over the cap), or both. The latest
  version of a file is never removed. A file can also be
  protected outright: `pin <path>` keeps its whole history
  through every prune, `unpin` lifts that, and the prune output
  says how many versions pins kept, when any were kept. The same
  rules are on the web UI's home page, behind a confirmation
  step, and the pin shows in its file list.
- `verify` checks the index against the chunk files it knows:
  every indexed chunk is present, the size the index claims, and
  decodes to bytes that hash back to its name; every content
  reassembles to its own hash; every version names a content that
  exists; chunk files on disk that the index does not know are
  reported too. Problems are reported with the files they touch,
  and the command exits non-zero when it finds any.
- `show` prints any recorded version to stdout. `stats` reports
  file and version counts, raw bytes versus stored chunk bytes,
  and the dedup ratio. On a small or encrypted store that ratio
  can sit at or below 1.00x; the ratio is an index estimate, and
  the index itself and orphan chunk files are not counted in
  stored bytes.
- Deleted files are recorded too, and restoring an earlier
  version brings them back.

## Install

Version 2.1.2 is the current release, in the source and in the
release binaries.

- Release binaries: v2.1.2 is published on the
  [releases page](https://github.com/Abhisheklang/UndoScope/releases)
  with one binary per platform: `undoscope-linux-x86_64`,
  `undoscope-windows-x86_64.exe`, `undoscope-macos-arm64` and
  `undoscope-macos-x86_64`, plus `LICENSE`,
  `THIRD-PARTY-NOTICES.txt` and `SHA256SUMS`. Download the binary
  for your machine and `SHA256SUMS` into the same folder, then
  check the binary against its line in `SHA256SUMS` before running
  it. `SHA256SUMS` covers every download in the release, so
  checking the whole file only passes when all of them are in the
  folder; check just your binary's line instead, for example on
  Linux `grep undoscope-linux-x86_64 SHA256SUMS | sha256sum -c -`,
  and on macOS the same line through `shasum -a 256 -c -`. On
  Windows compare `certutil -hashfile
  undoscope-windows-x86_64.exe SHA256` with the matching line in
  `SHA256SUMS`. Make the binary executable
  where your system asks for that (`chmod +x` on Linux and macOS)
  and run it from a terminal. The binaries are unsigned: macOS
  wants a right-click and Open the first time, and Windows may
  show its SmartScreen prompt. They are built on GitHub's current
  hosted runners, so very old Linux or macOS versions are not
  promised to run them.
- From source with cargo: `cargo install --locked --git
  https://github.com/Abhisheklang/UndoScope --bin undoscope`, or
  clone the repo and `cargo build --release --locked --bin
  undoscope`. Source builds need a current stable Rust and a C
  compiler (some dependencies build C code). `--locked` keeps the
  build on the dependency versions in `Cargo.lock`, the same ones
  CI and the release build use. From a clone, the binary is
  `./target/release/undoscope`; the commands below use the
  installed name.
- What is verified where, as of 2026-12-26: Linux is the
  development platform and is verified end to end by hand, and
  its CI job is green on the current code. Windows and macOS are
  checked by CI on real runners (GitHub Actions windows-latest
  and macos-latest): the release build, the test suite and the
  semantic eval run there on pushes to main and pull requests,
  and the eval step runs even if the test step fails, so one
  failure does not hide the other. On this release's code the
  Ubuntu, Windows and macOS arm64 jobs all completed green,
  test suite and eval included. The
  macOS x86_64 binary is cross-built on an arm64 runner and
  build-checked in CI; it is not test-run there. None of this is
  the same as a long soak on a physical machine.

## Usage

Installed binary commands, as-is:

```
undoscope watch ~/work/notes --store ~/work/.undoscope-store
undoscope watch ~/work/notes --encrypt
undoscope machine ~/work/machine.txt
undoscope machine ~/work/machine.txt --port 7879
undoscope serve --store ~/work/.undoscope-store
undoscope serve --store ~/work/.undoscope-store --port 7879
undoscope timeline shopping-list.txt --store ~/work/.undoscope-store
undoscope timeline --limit 10 --store ~/work/.undoscope-store
undoscope search greet --store ~/work/.undoscope-store
undoscope search greet --limit 10 --store ~/work/.undoscope-store
undoscope search --kind function-renamed --store ~/work/.undoscope-store
undoscope show shopping-list.txt --version 4 --store ~/work/.undoscope-store
undoscope restore shopping-list.txt --version 4 --store ~/work/.undoscope-store
undoscope restore shopping-list.txt --version 4 --dry-run --store ~/work/.undoscope-store
undoscope diff shopping-list.txt --from 2 --to 4 --store ~/work/.undoscope-store
undoscope moment before the big edit --store ~/work/.undoscope-store
undoscope moments --store ~/work/.undoscope-store
undoscope rewind --at "before the big edit" --store ~/work/.undoscope-store
undoscope rewind --at 2026-11-30T14:25 --store ~/work/.undoscope-store
undoscope rewind --at 2026-11-30T14:25 --dry-run --store ~/work/.undoscope-store
undoscope pin shopping-list.txt --store ~/work/.undoscope-store
undoscope unpin shopping-list.txt --store ~/work/.undoscope-store
undoscope prune --older-than-days 90 --max-mb 500 --store ~/work/.undoscope-store
undoscope prune --older-than-days 90 --dry-run --store ~/work/.undoscope-store
undoscope verify --store ~/work/.undoscope-store
undoscope stats --store ~/work/.undoscope-store
```

From a clone, after `cargo build --release --locked --bin
undoscope`, the same commands run as `./target/release/undoscope
...`.

If `--store` is omitted for `watch`, the store goes under the
platform data directory, keyed by a hash of the folder's canonical
path: `~/.local/share/undoscope/<first 32 hex characters of the
hash>` on Linux (or `$XDG_DATA_HOME/undoscope/...` when that is set
to an absolute path), `~/Library/Application Support/undoscope/...`
on macOS, and `%LOCALAPPDATA%\undoscope\...` on Windows. A store
left by an earlier release at `~/.undoscope/<first 12 hex
characters of the hash>` is reused when it exists, so upgrading
does not orphan existing history. `machine` gives each folder the
same default store a plain `watch` of it would use. For the other
commands, pass `--store` or set `UNDOSCOPE_STORE`. Paths are
relative to the watched folder unless absolute. Times are UTC, and
timeline and search output shows them as UTC. `serve` and
`machine` take `--port` if 7878 is taken. `search` takes `--limit`
for how many results to print in total (30 by default).
`timeline <path>` lists that file's recorded versions; `timeline`
without a path lists recent versions up to `--limit`.

For an encrypted store, the passphrase comes from the
`UNDOSCOPE_PASSPHRASE` environment variable when it is set, which
is the route for scripts and services. When it is not set,
UndoScope prompts for the passphrase in the terminal. The typed
passphrase is not echoed back to the screen on Linux, macOS or
Windows, and creating a store prompts twice. Opening an encrypted
store asks the same way, whichever command opens it.

## How it stores things

A store is a plain directory: `chunks/` holds one file per unique
chunk of content under a two-character shard directory,
`chunks/<first two hex characters>/<hash>`, each holding the chunk
compressed when that is smaller and raw when it is not, and
`index.db` is a SQLite database with the file list, the version
history, the events, the list of chunks each content is
made of, which encoding each chunk uses, the named moments, the
pins, and store metadata such as the watched root and the pause
flag. SQLite may also keep `index.db-wal` and `index.db-shm` side
files next to it. A version names a whole content by its BLAKE3
hash; reading it reassembles the chunks in order. Opening a store
written by an earlier release migrates it in place the first time
the current build opens it, including from read-only commands and
previews, and removes the old layout; there is no downgrade path,
so back the store up first if you may need the old build. Nothing
is uploaded anywhere. There are no accounts and no telemetry.

An encrypted store has the same shape with two differences: each
chunk file holds a nonce and ciphertext instead of the chunk's
(possibly compressed) bytes, and chunk files are named by a keyed
hash of the chunk hash, so the directory listing does not reveal
which chunks are inside. The index is unchanged and unencrypted.

## Design

The web UI follows the notes in DESIGN.md: system type, hairline
borders, one cyan accent, light and dark themes, no gradients. The
brief was to take the direction from Dribbble; Dribbble could not
be read from the build machine (its pages return an empty body
behind a bot check), so the system is grounded in Vercel's Geist
documentation and GitHub's Primer principles, both read live, and
DESIGN.md says exactly that.

## Checking the numbers

```
cargo test --locked
cargo run --release --locked --bin eval
```

The test suite covers capture round-trips,
restore and rewind undo, retention, chunking (bounds, reassembly,
the repetitive-content case, the one-byte-insert resync property),
the store migrations, multi-folder mode, the encrypted round-trip
with a wrong-passphrase rejection, the sweep recovering an edit
and a deletion that the event path never saw, a security suite for
the web UI's defences and the store's escape hatches, and the
newer machinery: compression round-trips with a store written in
the uncompressed format, verify naming a corrupt chunk and a
dangling version, moments, restore previews, version comparisons,
and pins surviving a prune. The eval binary scores the semantic
engine against the labelled corpora in `eval/cases` (code, prose
and cross-file cases, including JavaScript and `.tsx` cases) and
writes the results to `eval/results.md`. It exits non-zero when a
labelled change is missed or an extra event is reported, and it
runs in CI on Linux, Windows and macOS on pushes to main and pull
requests, as a gate. Regenerating the original corpus with
`eval/gen_cases.py` needs the author's quarry and pointgoblin
checkouts next to this repo; the committed cases are what the
eval scores.

## Development

The code is a small library (store, chunk, capture, diff, watch,
machine, semantic, prose, web, timefmt) with a thin CLI on top, so
the capture engine can be tested without the watcher. The web UI
is rendered by the binary itself: no frontend build step, no
assets on disk.

## Contact

AbhishekAI0202@gmail.com
