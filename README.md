# UndoScope

UndoScope keeps a local history of a folder: every version of every file,
stored by content hash on your own machine. That includes the versions
between git commits and between backup snapshots, so you can see what a
file looked like twenty minutes ago and what changed in it.

The timeline does not stop at line counts. For Rust, TypeScript/
JavaScript and Python files it names what changed in the code: a function
renamed, a parameter added, a block moved. Markdown and plain text files
get the same treatment in prose terms: a heading renamed, a paragraph
edited, a section moved. A function that moves to another file is
reported as one move, on both files, not as a deletion and an unrelated
addition. Anything it cannot name gets a line diff instead, labelled as
a line diff.

![The timeline, with changes named as events](screenshots/timeline-light.png)


The store dedups at chunk level, so a small edit to a large file stores
only the chunks that changed, and chunks are stored compressed whenever
that makes them smaller. One process can watch a whole machine's
worth of folders at once, each with its own store, with the web UI
switching between them. And a store can be created encrypted, its
contents protected by a passphrase.

## The measured numbers

Everything below was measured on the machine that built this, a small
Linux VM. The checks behind the numbers are described further down, so
they can be re-run.

- Capture reliability: in the burst check, 10,000 files were created in
  a watched folder and 2,000 of them then modified. The index ended
  with exactly 10,000 files and 12,000 versions, and the stored
  contents of 200 sampled files matched byte for byte. Zero missed
  versions. The check passes in both layouts: files spread over 100
  directories, and all 10,000 in one flat directory.
- Sweep cost: every 30 seconds the watcher re-walks the tree and
  records whatever the filesystem events missed. One sweep of a
  settled 10,000-file tree takes about 58 ms and reads no file
  contents; on a 150-file tree it takes about 1 ms. At the 30 second
  interval that is about 0.2% of one core on the big tree.
- Dedup, small files: watching the quarry repository, then editing 17
  files and duplicating its source and docs trees, produced 48 files
  and 65 versions holding 15,362,891 raw bytes. A file-level store
  would hold that history in 7,776,653 bytes, the sum of its distinct
  whole contents. The chunk store holds it in 7,533,845 bytes (733
  chunks). The gain over file level is small, because quarry's files
  are small and most are a chunk or two, and compression adds little
  here: most of the bytes are a demo video, a gif and screenshots,
  which do not compress. The index for this store is 438,272 bytes.
- Dedup, large files: a log file of 25,165,855 bytes edited in 50
  small places, one version per edit, 51 versions in all. Storing
  every version whole is 1,283,458,605 bytes. The chunk store holds
  the same history in 1,281,361 bytes (2,308 chunks). Chunking alone
  accounts for most of that: the same chunks stored uncompressed
  take 25,895,193 bytes. Compression takes the rest, because a chunk
  of numbered log lines squeezes to a small fraction of its size.
- Event accuracy: on a labelled corpus of 36 real code edits producing 40 labelled events, the
  semantic engine scored 100% precision and 100% recall, including 6
  of 6 rename-plus-edit cases, the case a hash-based approach reads
  as a delete plus an add. On 15 labelled prose cases it scored 18 of
  18 events, and on 7 cross-file cases 12 of 12, with a false-friend
  pair (a function removed here, a different but similar one added
  there) correctly left unpaired. Read the caveat before quoting any
  of this: the cases are single edits, built by the same person who
  built the engine. A perfect score on this corpus is a check passed,
  not proof the engine is right on real, messy, multi-edit saves.
- Storage overhead: a store is the chunks plus a SQLite index. The
  dedup numbers above count content bytes; the index for the burst
  corpus (10,000 files, 12,000 versions) measured 10,203,136 bytes
  on disk.

## Against ZFileTimeMachine

ZFileTimeMachine is the closest existing tool and the benchmark this
project measures itself against. A same-corpus storage run against it
was not possible in the environment UndoScope was built in: it is a
Tauri desktop app and needs system webview libraries and a desktop
session that a headless VM does not have, so no storage numbers for it
are claimed here. What can be compared is the design, from its own
README:

- Both tools use a content-addressed store with a SQLite index.
  ZFileTimeMachine dedups at file level and hashes with SHA-256;
  UndoScope hashes with BLAKE3 and dedups at chunk level, so on
  histories with large, lightly edited files UndoScope should hold
  the same history in fewer bytes. On small-file histories the two
  land in about the same place.
- ZFileTimeMachine offers optional zstd compression of its blobs.
  UndoScope compresses at chunk level instead, with DEFLATE: a chunk
  is stored compressed when that makes it smaller and raw when it
  would not, and the index records which, per chunk. On the log
  workload above, compression is what takes the store from
  25,895,193 bytes of chunks to 1,281,361. On content that is
  already compressed (a video, a photo) neither tool gains anything.
- Its history shows line added and removed counts per version.
  UndoScope's timeline names structural events for code and prose,
  with the line counts kept as the fallback.
- It is a desktop app. UndoScope is a CLI plus a localhost web page.

## What works today

- `watch` follows one folder in the foreground and captures every
  change, with a short debounce so an editor saving a file five times
  in a burst produces one version, not five half-written ones. Every
  30 seconds it also sweeps the tree and records whatever the
  filesystem events missed, deletions included: a dropped event used
  to mean a lost version, and now it means a version that arrives up
  to half a minute late. The watcher prints a line for every capture
  it makes, the sweep's included, so its output shows what was
  recorded, not only that it is running.
- `serve` opens a web UI on http://127.0.0.1:7878 (localhost only):
  the file list with the recorded moments, the timeline with its
  semantic events and a filter by event kind, a search page over the
  whole history, a page per version with a folded line diff and the
  content, a compare view for any two versions of a file, restore
  through a preview page, a folder rewind form that offers the saved
  moments as targets, retention controls, pin buttons, and a pause
  button that stops capture without stopping the watcher.

![The home page, file list and store stats](screenshots/home-light.png)

- Content-addressed storage: each unique content is stored once, by
  its BLAKE3 hash, no matter how many files or versions share it.
  Contents are cut into chunks first (content-defined chunking,
  boundaries set by the bytes themselves, averaging about 10 KB),
  and the sharing happens per chunk: two versions of a large file
  that differ in one paragraph share every chunk but that
  paragraph's. The chunking rule resyncs after an insert: one byte
  inserted into a file leaves 17 of its 18 chunks shared with the
  previous version, a property the test suite guards. Each chunk is
  stored DEFLATE-compressed when that makes it smaller and raw when
  it would not, with the choice recorded in the index per chunk, so
  a store written before compression existed reads back unchanged:
  its chunks are simply all marked raw.
- `machine` watches several folders in one process, listed one per
  line in a config file. Each folder keeps its own store, the same
  store a plain `watch` of it would use, so one folder's history can
  be pruned, paused or deleted without touching the others, and a
  damaged store costs one folder's history, not the machine's. The
  web UI lists every watched folder in a switcher row and serves
  each store's pages. On top of .gitignore, a built-in skip list
  keeps machine-generated directories out of every history:
  node_modules, target, __pycache__, .cache, .venv and venv, .next,
  .turbo, .gradle, .pytest_cache, .mypy_cache.
- Encrypted stores: `watch --encrypt` (or `machine --encrypt`)
  creates a store whose chunk contents are encrypted at rest with
  XChaCha20-Poly1305, the key derived from your passphrase with
  Argon2id. Compression happens before encryption, so an encrypted
  store compresses exactly like a plain one. Capture, restore and
  the web UI work as usual once the store is unlocked at startup; a
  wrong passphrase fails cleanly with "the passphrase did not unlock
  this store". Read the threat model in the limits section before
  relying on it: the index is not encrypted, so paths, times, sizes,
  content hashes and event metadata stay readable. Only the contents
  are protected.
- Ignore rules in .gitignore syntax are respected, with or without a
  git repo present. The .git folder itself is never captured.
- `timeline` lists versions with timestamps and line-change counts,
  and for code files the semantic events for that version underneath:
  `renamed `greet` to `hello` (detected, 1.00 confidence)`. Renames
  and moves are similarity-based guesses, so they are labelled
  detected and carry a confidence; plain additions, removals and
  signature or body changes are not guesses and are stated flatly.
  The web UI's timeline can be filtered to the versions carrying one
  kind of event, picked from the kinds the store actually holds.

![A version page with its diff and content](screenshots/version-light.png)

- Prose events for Markdown and plain text files, in the same
  timeline and the same words: `renamed the heading `Setup` to
  `Setup steps``, `edited the paragraph ...`, `moved the section
  `Roadmap``. A paragraph rewritten beyond recognition is reported
  as a removal plus an addition, not as an edit.
- Cross-file moves: when a function leaves one file and a highly
  similar one arrives in another file in the same capture window
  (one scan, or one burst of saves), both versions say so: `moved
  `greet` to `b.py` (detected, 1.00 confidence)` and `moved `greet`
  from `a.py``. The window is the evidence; changes that land in
  separate bursts are never paired after the fact.
- `search` looks across the whole history: a text finds versions
  whose content contains it (including versions that no longer exist
  on disk) and events that mention it, and `--kind` lists every
  event of one kind, so "show every rename in this folder" is one
  command. The web UI has the same search on its own page.

![Search across the whole history](screenshots/search-light.png)

- `restore` puts a file back to any recorded version. The current
  state is captured as a snapshot first, so a restore can itself be
  undone by restoring to that snapshot. `restore --dry-run` shows
  what the restore would change, the line diff and the named events,
  and writes nothing; the web UI does the same through a preview
  page with a confirm button, and only the confirmation restores.
- `diff` compares any two versions of a file: the line diff between
  them and, for code and prose, the events the engines name between
  the two contents. The file's page in the web UI has the same
  comparison behind two version pickers. A reversed or mismatched
  pair fails with a plain message saying what is wrong with it.
- `rewind` puts a whole folder back to a point in time. Every
  file's current state is snapshotted first, the state the rewind
  leaves behind is recorded, and the command prints the moment to
  rewind to if you want the rewind itself undone. Points in time
  can be named: `moment <name>` labels the current time, `moments`
  lists the labels, and `rewind --at <name>` goes back to one. The
  web UI lists moments on its home page and offers them on the
  rewind form.
- `prune` applies the retention rules: drop versions older than a
  number of days, or drop the oldest versions until the store fits
  a size cap, or both. The latest version of a file is never
  removed. A file can also be protected outright: `pin <path>`
  keeps its whole history through every prune, `unpin` lifts that,
  and the prune output says how many versions pins kept. The same
  rules are on the web UI's home page, and the pin shows in its
  file list.
- `verify` re-reads the whole store and checks it against itself:
  every chunk file is present, the size the index claims, and
  decodes to bytes that hash back to its name; every content
  reassembles to its own hash; every version names a content that
  exists. Problems are reported with the files they touch, and the
  command exits non-zero when it finds any.
- `show` prints any recorded version to stdout. `stats` reports file
  and version counts, raw bytes versus stored bytes, and the dedup
  ratio.
- Deleted files are recorded too, and restoring an earlier version
  brings them back.

## Install

- From source with cargo: `cargo install --git
  https://github.com/Abhisheklang/UndoScope --bin undoscope`, or
  clone the repo and `cargo build --release`. This is the route
  that works today.
- Release binaries: a workflow builds one binary per platform
  (Linux x86_64, Windows x86_64, macOS arm64 and macOS x86_64) on
  every version tag and attaches them to a GitHub release. No
  release has been published yet: GitHub's macOS runners keep
  cancelling queued jobs before a runner is ever assigned, and the
  publish step waits for all four binaries. The Linux and Windows
  binaries from those runs are on the workflow run pages as
  artifacts. When a release is published, note the binaries are
  unsigned: macOS wants a right-click and Open the first time, and
  Windows may show its SmartScreen prompt.
- What is verified where: Linux is the development platform and is
  verified end to end by hand, and its CI job is green on the
  current code. Windows and macOS are checked by CI on real runners
  (GitHub Actions windows-latest and macos-latest): the release
  build, the full test suite and the semantic eval are set to run
  there on every push. On the current code the Windows job's
  test-suite step fails (the release build passes, and the failure
  predates the current code), so the eval step is skipped there.
  The macOS job completed green on the latest run of this code,
  after an earlier run of it was cancelled in GitHub's queue
  before running. That is not the same as a long soak on a
  physical machine, and the limits below say so.

## Usage

```
cargo build --release

undoscope watch ~/work/notes --store ~/work/.undoscope-store
undoscope watch ~/work/notes --encrypt
undoscope machine ~/work/machine.txt
undoscope serve --store ~/work/.undoscope-store
undoscope timeline shopping-list.txt --store ~/work/.undoscope-store
undoscope search greet --store ~/work/.undoscope-store
undoscope search --kind function-renamed --store ~/work/.undoscope-store
undoscope restore shopping-list.txt --version 4 --store ~/work/.undoscope-store
undoscope restore shopping-list.txt --version 4 --dry-run --store ~/work/.undoscope-store
undoscope diff shopping-list.txt --from 2 --to 4 --store ~/work/.undoscope-store
undoscope moment before the big edit --store ~/work/.undoscope-store
undoscope moments --store ~/work/.undoscope-store
undoscope rewind --at "before the big edit" --store ~/work/.undoscope-store
undoscope rewind --at 2026-11-30T14:25 --store ~/work/.undoscope-store
undoscope pin shopping-list.txt --store ~/work/.undoscope-store
undoscope prune --older-than-days 90 --max-mb 500 --store ~/work/.undoscope-store
undoscope verify --store ~/work/.undoscope-store
undoscope stats --store ~/work/.undoscope-store
```

If `--store` is omitted for `watch`, the store goes to
`~/.undoscope/<hash of the folder path>`. For the other commands,
pass `--store` or set `UNDOSCOPE_STORE`. Paths are relative to the
watched folder unless absolute. Times are UTC. `serve` takes
`--port` if 7878 is taken.

## How it stores things

A store is a plain directory: `chunks/` holds one file per unique
chunk of content, named by its hash, each holding the chunk
compressed when that is smaller and raw when it is not, and
`index.db` is a SQLite database with the file list, the version
history, the semantic events, the list of chunks each content is
made of, which encoding each chunk uses, the named moments and the
pins. A version names a whole content by its BLAKE3 hash; reading
it reassembles the chunks in order. A store written by an earlier
release is migrated in place the first time the current build
opens it, and no version is rewritten, because a content hash was
always the BLAKE3 of the whole content. Nothing is uploaded
anywhere. There are no accounts and no telemetry.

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

![The timeline in the dark theme](screenshots/timeline-dark.png)


## Checking the numbers

```
cargo test
cargo run --release --bin eval
```

The test suite is 105 tests, all passing: capture round-trips,
restore and rewind undo, retention, chunking (bounds, reassembly,
the repetitive-content case, the one-byte-insert resync property),
the store migrations, multi-folder mode, the encrypted round-trip
with a wrong-passphrase rejection, the sweep recovering an edit
and a deletion that the event path never saw, a security suite for
the web UI's defences and the store's escape hatches, and the
newer machinery: compression round-trips with a store written in
the uncompressed format, verify naming a corrupt chunk and a
dangling version, moments, restore previews that write nothing,
version comparisons, and pins surviving a prune. The eval binary
scores the semantic engine against the labelled corpora in
`eval/cases` and writes the results to `eval/results.md`; it runs
in CI on Linux, Windows and macOS on every push, with the same
scores on every platform where the job runs.

## Limits

- Semantic events cover Rust, TypeScript/JavaScript and Python for
  code, and Markdown and plain text for prose. Other languages,
  unparsable code and files over 8 MB get the plain line diff,
  labelled as a line diff.
- Renames and moves are similarity guesses with a confidence, and
  they will sometimes be wrong. A renamed type reads as a removal
  plus an addition, not a rename.
- Cross-file moves are only detected inside one capture window:
  one scan, or one burst of saves the watcher debounces together.
  Move a function, wait a minute, then save the other file, and
  history will show a removal and an addition, because the pairing
  evidence is gone. The confidence is the rename score, and a
  similar-but-distinct function arriving in the same window can in
  principle be paired by mistake; the corpus has one such
  false-friend case and it stays unpaired, but one case is not a
  proof.
- When two neighbouring sections swap places, order alone cannot
  say which one was cut and pasted. The prose engine blames the
  smaller of the two and labels it detected, like every other
  guess.
- Inside a Markdown file, code blocks are matched as whole blocks
  or not at all: editing the inside of a code block produces no
  prose event, only the line counts. A heading that changes level
  reads as a removal plus an addition. Setext headings (underlined
  with === or ---) are not recognised; ATX headings (starting with
  #) are.
- Compression is per chunk, and it has edges. Content that is
  already compressed (a video, a photo, an archive) gains nothing
  and is stored raw, and chunks under a kilobyte are stored raw
  whatever they hold, because a compressed block's framing costs
  more than it saves at that size. A history of small or already
  compressed files is barely smaller than the same history
  uncompressed; the quarry numbers above are that case, measured.
- Chunk boundaries are content-defined, with one known blind spot:
  content that is perfectly periodic with a short period (the same
  sentence repeated verbatim for megabytes) can run to the 64 KB
  maximum between cuts, because its hash window takes only a
  handful of distinct values. Repetitive files with counters,
  timestamps or varying line lengths cut normally. The cost is
  coarser dedup on those pathological files, never lost history.
- The encrypted store protects contents, and only contents. The
  index (index.db) is not encrypted: file paths, version times and
  sizes, content hashes, chunk hashes and the semantic events stay
  readable to anyone who can read the store directory, and the
  content hashes mean someone who already has a file can confirm
  that its exact content is in the history. What encryption does
  protect is the contents themselves if the disk, or a copy of the
  store, is taken. It does not protect a running machine: while
  the watcher or the web UI is up, the key is in that process's
  memory and the contents are readable through it, like any
  unlocked encrypted volume. Encryption also costs 40 bytes per
  chunk (a 24 byte nonce and a 16 byte tag), which is nothing on a
  10 KB chunk and more than the content itself on a tiny file: one
  33 byte file occupies 73 bytes stored. And a lost passphrase is
  a lost history: there is no recovery path, by design.
- `watch` follows one folder per process; `machine` follows the
  folders in its config file in one process, always with the
  default per-folder stores (there is no --store in machine mode).
  Either way the process has to be running for changes to be
  captured live. A fresh scan on startup picks up anything that
  changed while it was off, but states that came and went in
  between are gone.
- The web UI binds to localhost and has no authentication, because
  it is meant for the machine the folder is on. It only answers
  requests addressed to loopback host names, and it refuses posts
  that arrive from another site's pages, so a page you happen to
  visit can neither drive it nor read it through a domain name
  pointed at your machine. Do not expose it.
- Windows and macOS are checked by CI on GitHub's runners
  (release build, full test suite, eval), not by a long soak on
  physical machines: on the current code the Windows test-suite
  step fails there, and the macOS job, green on its latest run,
  was cancelled in the queue on an earlier one, so platform
  coverage rests on single CI runs either way. Watcher behaviour
  over weeks of real use on
  those platforms is still unproven, and the macOS x86_64 binary
  is a cross build from an arm64 runner.
- The sweep's quick check trusts size and mtime. A tool that
  copies a file in while preserving an old mtime (cp -p, tar) can
  make a changed file look unchanged to the sweep until its next
  real edit. The check only ever skips a read: the event path is
  unaffected, and a full scan still reads everything.
- Binary files are versioned like everything else but never
  diffed.
- This is history, not backup. If the disk dies, the store dies
  with it, unless you point `--store` at another disk yourself.

## Development

The code is a small library (store, chunk, capture, diff, watch,
machine, semantic, prose, web) with a thin CLI on top, so the
capture engine can be tested without the watcher. The web UI is
rendered by the binary itself: no frontend build step, no assets
on disk.
