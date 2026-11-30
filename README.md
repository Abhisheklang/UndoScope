# UndoScope

UndoScope keeps a local history of a folder: every version of every file,
stored by content hash on your own machine. It covers the space git and
backup tools leave open. Git only knows what you committed, backup only
knows whole snapshots, and neither can tell you what a file looked like
twenty minutes ago or what changed in it.

The timeline does not stop at line counts. For Rust, TypeScript/
JavaScript and Python files it names what changed in the code: a function
renamed, a parameter added, a block moved. Markdown and plain text files
get the same treatment in prose terms: a heading renamed, a paragraph
edited, a section moved. A function that moves to another file is
reported as one move, on both files, not as a deletion and an unrelated
addition. Anything it cannot name gets an honestly labelled line diff
instead.

This is v2.0: the watcher and store from v0.1, the semantic core from
v0.5, the local web UI, folder rewind and retention rules from v1.0,
prose events, cross-file move detection and history search from v1.1,
the periodic watcher sweep and verified Windows and macOS builds from
v1.2, and on top of those three things. The store now dedups at chunk
level, so a small edit to a large file stores only the chunks that
changed. One process can watch a whole machine's worth of folders at
once, each with its own store, with the web UI switching between
them. And a store can be created encrypted, its contents protected
by a passphrase. The v2.0 gate notes below carry the measurements,
including the ones that cut against the headline.

## The measured numbers

Everything below was measured on the machine that built this, a small
Linux VM, and the gates that produced the numbers are described further
down so they can be re-run.

- Capture reliability: in the burst gate, 10,000 files were created in a
  watched folder and 2,000 of them then modified. The index ended with
  exactly 10,000 files and 12,000 versions, and the stored contents of
  200 sampled files matched byte for byte. Zero missed versions. The
  gate now passes in the flat layout too (all 10,000 files in one
  directory), and the watcher's 30 second sweep recovers changes whose
  events were lost, proven in the v1.2 gate notes below.
- Sweep cost: one sweep of a settled 10,000-file tree takes about
  58 ms and reads no file contents; on a 150-file tree it takes about
  1 ms. At the 30 second interval that is about 0.2% of one core on
  the big tree and nothing worth measuring on the small one.
- Dedup: watching the quarry repository and then editing 17 files and
  duplicating its source and docs trees left the store holding
  22,613,873 raw bytes in 14,994,683 stored bytes: a 1.51x dedup ratio,
  33.7% saved. The initial scan alone recorded 7,681,410 raw bytes in
  7,648,445 stored.
- Chunk-level dedup (v2.0), measured two ways, in the v2.0 gate notes
  below. On the quarry scenario re-run against the chunk store, the
  same history that a file-level store would hold in 7,767,589 bytes
  (the sum of its distinct whole contents, computed from the same
  index) is held in 7,694,606 bytes of chunks: a small gain, because
  quarry's files are small and most are a chunk or two. On the
  workload chunking exists for, a 24 MiB log file edited in 50 small
  places, one version per edit, the file-level figure is 1,258,292,750
  bytes (51 whole copies) and the chunk store holds 25,975,311 bytes:
  one copy of the file plus about 800 KB of changed chunks.
- Event accuracy: on a labelled corpus of 40 real edits, the semantic
  engine scored 100% precision and 100% recall, including 6 of 6
  rename-plus-edit cases, the case a hash-based approach reads as a
  delete plus an add. Read the caveat in the v0.5 gate notes below
  before quoting that number: 40 single-edit cases, built by the same
  person who built the engine.
- Prose and cross-file accuracy (v1.1): on 15 labelled prose cases
  (heading renames, paragraph edits and moves, a section move, list
  changes, in a real README and a small notes file) the prose engine
  scored 100% precision and 100% recall, 18 of 18 events. On 7
  cross-file cases (moves between files, a move with an edit, a move
  into a new file, a move with a rename, and a false-friend pair that
  must not match) cross-file detection scored 100% and 100%, 12 of 12
  events, with the false friend correctly left unpaired. Same caveat
  as the code corpus: single-edit cases, built by the engine's author.
- Storage overhead: a store is the blobs plus a SQLite index. The
  dedup numbers above count content bytes in blobs; the index for the
  burst corpus (10,000 files, 12,000 versions) measured 4,149,248
  bytes on disk.

## Against ZFileTimeMachine

ZFileTimeMachine is the closest existing tool and the benchmark this
project measures itself against. A same-corpus storage run against it
was not possible in the environment this release was built in: it is a
Tauri desktop app and needs system webview libraries and a desktop
session that this headless VM does not have, so no storage numbers for
it are claimed here. What can be compared honestly is the design, from
its own README:

- Both tools use a content-addressed store with a SQLite index.
  ZFileTimeMachine dedups at file level and hashes with SHA-256;
  UndoScope hashes with BLAKE3 and, since v2.0, dedups at chunk level,
  so on histories with large, lightly edited files UndoScope should
  hold the same history in fewer bytes. On small-file histories the
  two land in about the same place.
- ZFileTimeMachine offers optional zstd compression of blobs.
  UndoScope stores chunks uncompressed, so on compressible text a
  compressed ZFileTimeMachine store would be smaller. That gap is
  real and known.
- Its history shows line added and removed counts per version.
  UndoScope's timeline names structural events for code, with the line
  counts kept as the fallback.
- It is a desktop app covering Linux, Windows and macOS. UndoScope is a
  CLI plus a localhost web page; as of v1.2 its release build, test
  suite and semantic eval run green on all three platforms in CI (see
  the v1.2 gate notes).

## What works today

- `watch` follows one folder in the foreground and captures every
  change, with a short debounce so an editor saving a file five times
  in a burst produces one version, not five half-written ones. Every
  30 seconds it also sweeps the tree and records whatever the
  filesystem events missed, deletions included: a dropped event used
  to mean a lost version, and now it means a version that arrives up
  to half a minute late.
- `serve` opens a web UI on http://127.0.0.1:7878 (localhost only): the
  file list, the timeline with its semantic events, a search page over
  the whole history, a page per version with a folded line diff and
  the content, restore buttons, a folder rewind form, retention
  controls, and a pause button that stops capture without stopping
  the watcher.
- Content-addressed storage: each unique file content is stored once,
  by its BLAKE3 hash, no matter how many files or versions share it.
  Since v2.0 the content is cut into chunks first (content-defined
  chunking, boundaries set by the bytes themselves, averaging about
  10 KB), and the sharing happens per chunk: two versions of a large
  file that differ in one paragraph share every chunk but that
  paragraph's. A v1 store is migrated in place the first time v2.0
  opens it: the old whole-content blobs are re-stored as chunks and
  the old layout is dropped. Content hashes do not change, so no
  version is rewritten.
- `machine` watches several folders in one process, listed one per
  line in a config file. Each folder keeps its own store, the same
  store a plain `watch` of it would use, so one folder's history can
  be pruned, paused or deleted without touching the others, and a
  damaged store costs one folder's history, not the machine's. The
  web UI lists every watched folder in a switcher row and serves each
  store's pages. On top of .gitignore, a built-in skip list keeps
  machine-generated directories out of every history: node_modules,
  target, __pycache__, .cache, .venv and venv, .next, .turbo,
  .gradle, .pytest_cache, .mypy_cache.
- Encrypted stores: `watch --encrypt` (or `machine --encrypt`)
  creates a store whose chunk contents are encrypted at rest with
  XChaCha20-Poly1305, the key derived from your passphrase with
  Argon2id. Capture, restore and the web UI work as usual once the
  store is unlocked at startup; a wrong passphrase fails cleanly with
  "the passphrase did not unlock this store". Read the threat model
  in the honest limits before relying on it: the index is not
  encrypted, so paths, times, sizes, content hashes and event
  metadata stay readable. Only the contents are protected.
- Ignore rules in .gitignore syntax are respected, with or without a
  git repo present. The .git folder itself is never captured.
- `timeline` lists versions with timestamps and line-change counts, and
  for code files the semantic events for that version underneath:
  `renamed `greet` to `hello` (detected, 1.00 confidence)`. Renames and
  moves are similarity-based guesses, so they are labelled detected and
  carry a confidence; plain additions, removals and signature or body
  changes are not guesses and are stated flatly.
- Prose events for Markdown and plain text files, in the same timeline
  and the same words: `renamed the heading `Setup` to `Setup steps``,
  `edited the paragraph ...`, `moved the section `Roadmap``. A
  paragraph rewritten beyond recognition is reported honestly as a
  removal plus an addition, not dressed up as an edit.
- Cross-file moves: when a function leaves one file and a highly
  similar one arrives in another file in the same capture window (one
  scan, or one burst of saves), both versions say so: `moved `greet`
  to `b.py` (detected, 1.00 confidence)` and `moved `greet` from
  `a.py``. The window is the evidence; changes that land in separate
  bursts are never paired after the fact.
- `search` looks across the whole history: a text finds versions whose
  content contains it (including versions that no longer exist on
  disk) and events that mention it, and `--kind` lists every event of
  one kind, so "show every rename in this folder" is one command. The
  web UI has the same search on its own page.
- `restore` puts a file back to any recorded version. The current state
  is captured as a snapshot first, so a restore can itself be undone by
  restoring to that snapshot.
- `rewind` puts a whole folder back to a moment in time. Every file's
  current state is snapshotted first, the state the rewind leaves
  behind is recorded, and the command prints the moment to rewind to
  if you want the rewind itself undone.
- `prune` applies the retention rules: drop versions older than a
  number of days, or drop the oldest versions until the store fits a
  size cap, or both. The latest version of a file is never removed.
  The same rules are on the web UI's home page.
- `show` prints any recorded version to stdout. `stats` reports file
  and version counts, raw bytes versus stored bytes, and the dedup
  ratio.
- Deleted files are recorded too, and restoring an earlier version
  brings them back.

## Install

Three ways, in the order most people will want them:

- From source with cargo: `cargo install --git
  https://github.com/Abhisheklang/UndoScope --bin undoscope`, or
  clone the repo and `cargo build --release`. This is the route
  that works today.
- Release binaries: a workflow builds one binary per platform
  (Linux x86_64, Windows x86_64, macOS arm64 and macOS x86_64) on
  every version tag and attaches them to a GitHub release. No tag
  has produced a published release yet, the v2.0.0 tag included:
  GitHub's macOS runners keep cancelling queued jobs before a
  runner is ever assigned, and the publish step waits for all four
  binaries. The Linux and Windows binaries from those runs are on
  the workflow run pages as artifacts, and the full story is in the
  v1.2 and v2.0 gate notes below. When a release is published, note
  the binaries are unsigned: macOS wants a right-click and Open the
  first time, and Windows may show its SmartScreen prompt.
- What is verified where: Linux is the development platform and is
  verified end to end by hand. Windows and macOS are verified by CI
  on real runners (GitHub Actions windows-latest and macos-latest):
  the release build, the full test suite and the semantic eval run
  there on every push. Windows was green for v2.0; the v2.0 macOS
  job never got a runner (the v2.0 gate notes have the run ids), so
  macOS verification currently stands on the v1.2 runs of mostly the
  same platform code. That is not the same as a long soak on a
  physical machine, and the honest limits below say so.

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
undoscope rewind --at 2026-11-30T14:25 --store ~/work/.undoscope-store
undoscope prune --older-than-days 90 --max-mb 500 --store ~/work/.undoscope-store
undoscope stats --store ~/work/.undoscope-store
```

If `--store` is omitted for `watch`, the store goes to
`~/.undoscope/<hash of the folder path>`. For the other commands, pass
`--store` or set `UNDOSCOPE_STORE`. Paths are relative to the watched
folder unless absolute. Times are UTC. `serve` takes `--port` if 7878
is taken.

## How it stores things

A store is a plain directory: `chunks/` holds one file per unique
chunk of content, named by its hash, and `index.db` is a SQLite
database with the file list, the version history, the semantic
events, and the list of chunks each content is made of. A version
names a whole content by its BLAKE3 hash; reading it reassembles the
chunks in order. Nothing is uploaded anywhere. There are no accounts
and no telemetry.

An encrypted store has the same shape with two differences: each
chunk file holds a nonce and ciphertext instead of the chunk's
bytes, and chunk files are named by a keyed hash of the chunk hash,
so the directory listing does not reveal which chunks are inside.
The index is unchanged and unencrypted.

## Design

The web UI follows the notes in DESIGN.md: system type, hairline
borders, one cyan accent, light and dark themes, no gradients. The
brief was to take the direction from Dribbble; Dribbble could not be
read from the build machine (its pages return an empty body behind a
bot check), so the system is grounded in Vercel's Geist documentation
and GitHub's Primer principles, both read live, and DESIGN.md says
exactly that.

## Gate results

### v2.0 (2026-11-30)

- Chunk-level dedup. Contents are cut with content-defined chunking
  (a gear hash; the cut reads the hash's top bits and uses a strict
  mask below an 8 KB target and a loose one above it; chunks run
  2 KB to 64 KB, averaging about 10 KB). Two details of that design
  were settled by measuring, and the losing variants are worth
  recording: reading the hash's low bits starves on repetitive
  content, whose last few bytes cycle (numbered log lines came out
  as a handful of near-maximum chunks), and a buzhash-style rotation
  cuts repetitive content well but never forgets, so one inserted
  byte desynchronised every chunk after it (0 of 21 chunks survived
  a one-byte insert in the test that now guards this; the shipped
  rule keeps 17 of 18 on the same test, the eighteenth being the
  chunk the byte landed in and its neighbour).
- The store format decision: a v1 store is migrated in place on
  first open. The old blobs are re-stored as chunks, the blobs table
  and directory are dropped, and no version row changes, because a
  content hash was always the BLAKE3 of the whole content. A test
  builds a v1 store by hand, blob file and all, and reads it back
  through the v2 code.
- Storage measurement, the quarry scenario re-run against the chunk
  store. The initial scan matched v1's published run byte for byte
  (33 files, 7,681,410 raw bytes). After editing 17 files and
  duplicating the source and docs trees: 48 files, 65 versions,
  15,386,970 raw bytes. (The raw total differs from v1's published
  run because the scenario was re-created, not replayed; the
  original run's exact edit set was not recorded. The comparison
  that matters is inside this one index.) A file-level store would
  hold this history in 7,767,589 bytes, the sum of its distinct
  whole contents. The chunk store holds it in 7,694,606 bytes
  (732 chunks): 73 KB less, a small gain, because quarry's files are
  small. The index for this store is 430,080 bytes.
- Storage measurement, the workload chunking is for: a log file of
  25,165,855 bytes (24 MiB of numbered lines) edited in 50 small
  places, one version per edit, 51 versions in all. File-level
  storage of that history is 1,258,292,750 bytes, 51 whole copies.
  The chunk store holds it in 25,975,311 bytes (2,071 chunks): the
  file once, plus about 810 KB of changed chunks. 48.44x against
  the raw total.
- Whole-machine mode, proven live: one `machine` process watching
  two folders from a config file; the web UI listed both folders in
  its switcher, served each folder's pages, and edits made in both
  folders while it ran were captured into their own stores.
- Encrypted store, proven live and in tests: a file's secret string
  is absent from every byte of the encrypted store's directory
  (grep finds nothing) and present in a plain store of the same
  file. A wrong passphrase fails with "the passphrase did not unlock
  this store" and nothing is read. The overhead is visible on small
  files: one 33 byte file occupies 73 bytes stored (24 nonce, 16
  authentication tag), so an encrypted store of many small files is
  bigger than the content it holds.
- Test suite: 64 tests, all passing: 28 unit (including 4 chunking
  tests: bounds and reassembly, the repetitive-content regression,
  the one-byte-insert resync property) and 36 integration, 7 of them
  new for v2.0 (chunk reassembly through the store, an edit sharing
  most chunks, prune freeing a pruned content's chunks, the v1
  migration, two roots keeping two stores, config parsing, and the
  encrypted round-trip with a wrong-passphrase rejection).
- Burst gates re-run against the v2.0 binary, both layouts, zero
  missed versions: nested (100 folders of 100 files) reached 10,000
  versions in 20 s and 12,000 in 6 s; flat (10,000 files in one
  directory) reached 10,000 in 20 s and 12,000 in 4 s. Per-file
  version counts were exact and 200 sampled files matched byte for
  byte in each run.
- Semantic eval unchanged: code 40 of 40, prose 18 of 18, cross-file
  12 of 12, 100% precision and recall, re-run against the v2.0 code.
- Platforms: CI for the v2.0 code (run 46426035969) went green on
  Ubuntu and Windows with every step executed (release build, the
  64 tests, the eval). The macOS job in that run was cancelled by
  GitHub in the queue with zero steps executed: no macOS runner was
  ever assigned, the same capacity problem described under v1.2
  below. The watcher and sweep carried over from the v1.2 code that
  did go green on macOS, with small changes (the store path helper
  moved, the skip check made root-aware), but that is an argument,
  not a result: for the v2.0 code itself, macOS CI did not run.
- Release: the v2.0.0 tag is cut and its workflow ran (run
  46426609807). The Linux and Windows binaries built; the macOS
  build job sat in the queue unassigned, and because the workflow
  publishes only when all four binaries exist, no release has been
  published. The workflow stays armed: the next tag cut once GitHub
  assigns macOS runners again publishes the release with no further
  changes here.

### v1.2 (2026-11-30)

- The watcher gained a periodic sweep, aimed at the one soft spot the
  v1.1 work had exposed: in a flat folder (10,000 files in a single
  directory) a burst could stall per-path capture, because a path
  whose one capture attempt failed at the wrong moment was never
  looked at again. Every 30 seconds the watcher now re-walks the
  tree, records edits and creations the events missed, and records
  deletions of files whose delete event never arrived. Unchanged
  files are settled by stat alone (size matches, and an mtime no
  newer than the latest version's capture time) and are never read;
  only a file that fails that check is hashed and decided for sure.
- Sweep recovery, proven deterministically: with capture paused (the
  state in which the watcher drains and drops every event), a file
  was edited, a file deleted and a file created. None of it was
  recorded while paused. After unpausing, the sweep recorded all
  three, and the watcher logged the pickup.
- Burst gates, both layouts, against the v1.2 binary: the flat gate
  (10,000 files in one directory, then 2,000 modified) ended at
  exactly 10,000 files and 12,000 versions with 200 sampled files
  byte for byte, and the original nested gate (100 directories of
  100) passed unchanged. In the flat run the event path happened to
  drop nothing, so the gate alone does not prove recovery; the
  paused run above does.
- Sweep idle cost, measured on this machine with a timing harness
  against the release build: a sweep of a settled 10,000-file tree
  takes about 58 ms and reads no file contents, where a full rescan
  of the same tree takes about 242 ms. On a 150-file tree a sweep
  takes about 1 ms. At a 30 second interval, the 10,000-file figure
  is about 0.2% of one core.
- Platforms: CI now runs on every push on ubuntu-latest,
  windows-latest and macos-latest, and each job builds the release
  binary, runs the full test suite and runs the semantic eval. All
  three were green on the v1.2 code with no platform-specific fixes
  needed: run 46404496574, jobs 141799178423 (Ubuntu), 141799177945
  (Windows) and 141799178759 (macOS). The eval numbers are the same
  on every platform: code 40 of 40, prose 18 of 18, cross-file 12 of
  12. A .gitattributes file pins LF line endings on checkout so the
  corpus is scored on the same bytes everywhere.
- Test suite: 53 tests, all passing: the 50 from v1.1 plus 3 sweep
  tests (a missed edit and a missed delete recovered, an unchanged
  tree recording nothing, a same-size edit still read and caught).
- Release: tags v1.2.0, v1.2.1, v1.2.2 and v1.2.3 were cut, and the
  release workflow builds the four platform binaries and publishes
  them as a GitHub release. No release has been published yet. The
  Linux and Windows builds succeeded in every release run, and the
  macOS x86_64 build succeeded in the first one; every later macOS
  job was cancelled in GitHub's queue with the annotation "The job
  was not acquired by Runner of type hosted even after multiple
  attempts", next to a notice about macOS arm64 capacity
  constraints, and the publish step, which needs all four binaries,
  never ran. The re-cuts were plumbing, not code: v1.2.1 because
  this repo's API token cannot re-run a workflow run (403 on the
  re-run and dispatch endpoints), v1.2.2 and v1.2.3 while the macOS
  builds were reshaped from two jobs into one (one attempt used the
  macos-14 label, which is not a supported configuration here; that
  was my mistake and it is fixed). The workflow is armed: the next
  tag cut once macOS runners are being assigned again publishes the
  release with no further changes. The same cancellations hit the
  CI macOS job on the later commits, so the macOS green above is
  from the runs on the v1.2 code itself; Ubuntu and Windows have
  been green on every commit.

### v1.1 (2026-11-30)

The labelled corpus grew two more parts next to the code corpus, all
run by `cargo run --release --bin eval` and reported in
`eval/results.md`, each scored separately:

- Prose: 15 cases, 18 labelled events, built from scripted edits to
  this repo's neighbour README (quarry's) plus a small hand-written
  notes file. Precision 100% (18 of 18), recall 100% (18 of 18).
  Per kind: heading-added 1/1, heading-removed 1/1, heading-renamed
  2/2, section-moved 1/1, paragraph-added 4/4, paragraph-removed 4/4,
  paragraph-edited 3/3, paragraph-moved 2/2. One case was redesigned
  while building the corpus, and the reason is worth more than the
  number: moving a section one place down, past a smaller neighbour,
  is ambiguous from order alone (either section could have been the
  one cut), and the engine blames the smaller of the two. The shipped
  case moves a section a long way, where the answer is not ambiguous.
- Cross-file: 7 cases, 12 labelled events, run through the real
  capture path into a real store. Precision 100% (12 of 12), recall
  100% (12 of 12): a move between two Python files, the same move with
  a body edit on the way, a move into a file that did not exist yet, a
  Rust move, a TypeScript move, a TypeScript move with a rename on the
  way, and a false-friend pair (a function removed here, a different
  function with a passing resemblance added there) that was correctly
  left unpaired.
- The code corpus is unchanged: 100% precision, 100% recall, 40 of
  40, re-run against the v1.1 engine.
- Test suite: 50 tests, all passing: 24 unit, 5 capture round-trip, 4
  semantic integration, 5 retention and rewind, 4 prose integration,
  5 cross-file integration, 3 search integration.
- The v0.1 burst gate re-ran against the v1.1 binary and passed:
  10,000 files, 12,000 versions, 200 sampled files byte for byte,
  zero missed versions.
- A live end-to-end run against a real watcher: a function moved from
  one Python file to another inside one save burst and appeared in
  the CLI timeline and the web UI as a move on both files at 1.00
  confidence, a Markdown heading rename and paragraph move appeared
  alongside it, and CLI and UI searches (by text and by event kind)
  found all of them.

### v1.0 (2026-11-30)

- Test suite: 29 tests, all passing: 15 unit, 5 capture round-trip, 4
  semantic integration, 5 retention and rewind, including a migration
  test that opens a v0.1-schema store and a rewind round-trip that
  rewinds a folder and then undoes the rewind.
- The v0.1 burst gate re-ran against the v1.0 binary and passed:
  10,000 files, 12,000 versions, 200 sampled files byte for byte. One
  procedural note: the create burst has to settle before the edits
  land. A watcher can only record states it observes, so a file edited
  before its first capture records the edited state as its first
  version.
- A live end-to-end run drove the real UI over HTTP: edits producing a
  rename and a move appeared as events in the web timeline, a restore
  through the UI brought the original file back, a folder rewind and
  its undo both landed on the right contents, and after pruning
  everything older than the present moment, the current versions and
  their blobs were still intact.
- That end-to-end run caught a real bug before this release: a rewind
  that removed a file and a later rewind that brought it back left an
  absence snapshot as the file's newest version, so a prune treated
  the live content as an old version and deleted its blob. The rewind
  now records the state it leaves behind, and a regression test covers
  the exact sequence.

### v0.5 (2026-11-30)

The gate is a labelled corpus in `eval/cases`: 36 before/after pairs,
40 labelled edits, built from real files in quarry, pointgoblin and
this repo, with the ground truth known by construction. Run it with
`cargo run --release --bin eval`; the numbers land in `eval/results.md`.

- Precision 100.0% (40 of 40 reported events matched the labelled
  truth), recall 100.0% (40 of 40 labelled changes found), 0 missed,
  0 extra. Per kind: function-added 6/6, function-removed 4/4,
  function-renamed 9/9, signature-changed 3/3, body-changed 3/3,
  type-added 3/3, type-removed 3/3, import-changed 6/6, block-moved
  3/3.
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
  rename or a move the engine says in one line what the diff leaves
  the reader to infer from a delete hunk and an add hunk.
- Read the numbers with the caveat they carry: 40 single-edit cases,
  built by the same person who built the engine. 100% on this corpus
  is a gate pass, not proof the engine is right on real, messy,
  multi-edit saves. Real history will have cases this corpus does not
  cover.

### v0.1 (2026-11-30)

- Burst capture: 10,000 files created in a watched folder, then 2,000
  of them modified. The index ended with exactly 10,000 files and
  12,000 versions, every file carrying the version count it should,
  and the stored contents of 200 sampled files matched byte for byte.
  Zero missed versions.
- Dedup on a real repo: with the quarry repository in the watched
  folder, the initial scan recorded 33 files, 7,681,410 raw bytes in
  7,648,445 stored bytes. After editing 17 files and duplicating the
  source and docs trees, the store held 22,797,256 raw bytes in
  15,211,005 stored bytes: a 1.50x dedup ratio, 33.3% saved. (The
  v1.0 re-measurement of the same scenario is at the top of this
  file: 1.51x.)
- Restore round-trip: the test suite covers capture, restore, undoing
  a restore, deletion and recovery, and store level dedup.

## Honest limits

- Semantic events cover Rust, TypeScript/JavaScript and Python for
  code, and Markdown and plain text for prose. Other languages,
  unparsable code and files over 8 MB get the plain line diff,
  honestly labelled.
- Renames and moves are similarity guesses with a confidence, and they
  will sometimes be wrong. A renamed type reads as a removal plus an
  addition, not a rename.
- Cross-file moves are only detected inside one capture window: one
  scan, or one burst of saves the watcher debounces together. Move a
  function, wait a minute, then save the other file, and history will
  show a removal and an addition, because the pairing evidence is
  gone. The confidence is the rename score, and a similar-but-distinct
  function arriving in the same window can in principle be paired by
  mistake; the corpus has one such false-friend case and it stays
  unpaired, but one case is not a proof.
- When two neighbouring sections swap places, order alone cannot say
  which one was cut and pasted. The prose engine blames the smaller
  of the two and labels it detected, like every other guess.
- Inside a Markdown file, code blocks are matched as whole blocks or
  not at all: editing the inside of a code block produces no prose
  event, only the line counts. A heading that changes level reads as
  a removal plus an addition. Setext headings (underlined with === or
  ---) are not recognised; ATX headings (starting with #) are.
- Chunks are stored uncompressed. On text-heavy histories a compressing
  tool keeps the same history in fewer bytes.
- Chunk boundaries are content-defined, with one known blind spot:
  content that is perfectly periodic with a short period (the same
  sentence repeated verbatim for megabytes) can run to the 64 KB
  maximum between cuts, because its hash window takes only a handful
  of distinct values. Repetitive files with counters, timestamps or
  varying line lengths cut normally. The cost is coarser dedup on
  those pathological files, never lost history.
- The encrypted store protects contents, and only contents. The
  index (index.db) is not encrypted: file paths, version times and
  sizes, content hashes, chunk hashes and the semantic events stay
  readable to anyone who can read the store directory, and the
  content hashes mean someone who already has a file can confirm
  that its exact content is in the history. What encryption does
  protect is the contents themselves if the disk, or a copy of the
  store, is taken. It does not protect a running machine: while the
  watcher or the web UI is up, the key is in that process's memory
  and the contents are readable through it, like any unlocked
  encrypted volume. Encryption also costs 40 bytes per chunk (a
  24 byte nonce and a 16 byte tag), which is nothing on a 10 KB
  chunk and more than the content itself on a tiny file. And a lost
  passphrase is a lost history: there is no recovery path, by
  design.
- `watch` follows one folder per process; `machine` follows the
  folders in its config file in one process, always with the default
  per-folder stores (there is no --store in machine mode). Either
  way the process has to be running for changes to be captured live.
  A fresh scan on startup picks up anything that changed while it
  was off, but states that came and went in between are gone.
- The web UI binds to localhost and has no authentication, because it
  is meant for the machine the folder is on. Do not expose it.
- Windows and macOS are verified by CI on GitHub's runners (release
  build, full test suite, eval), not by a long soak on physical
  machines. Watcher behaviour over weeks of real use on those
  platforms is still unproven, and the macOS x86_64 binary is a
  cross build from an arm64 runner.
- The sweep's quick check trusts size and mtime. A tool that copies
  a file in while preserving an old mtime (cp -p, tar) can make a
  changed file look unchanged to the sweep until its next real edit.
  The check only ever skips a read: the event path is unaffected,
  and a full scan still reads everything.
- Binary files are versioned like everything else but never diffed.
- This is history, not backup. If the disk dies, the store dies with
  it, unless you point `--store` at another disk yourself.

## Development

```
cargo test
cargo run --release --bin eval
```

The code is a small library (store, chunk, capture, diff, watch,
machine, semantic, prose, web) with a thin CLI on top, so the capture
engine can be tested without the watcher. The web UI is rendered by
the binary itself: no frontend build step, no assets on disk.
