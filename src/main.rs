use std::env;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use undoscope::capture;
use undoscope::semantic;
use undoscope::store::Store;
use undoscope::timefmt::{fmt_ts, human_bytes};
use undoscope::watch;

const USAGE: &str = "\
undoscope: local file history

usage:
  undoscope watch <folder> [--store <dir>] [--encrypt]
  undoscope machine <config> [--port <n>] [--encrypt]
  undoscope serve [--store <dir>] [--port <n>]
  undoscope timeline [<path>] [--store <dir>] [--limit <n>]
  undoscope search [<text>] [--kind <kind>] [--store <dir>] [--limit <n>]
  undoscope restore <path> --version <id> [--dry-run] [--store <dir>]
  undoscope show <path> --version <id> [--store <dir>]
  undoscope diff <path> --from <id> --to <id> [--store <dir>]
  undoscope rewind --at <time-or-moment> [--dry-run] [--yes] [--store <dir>]
  undoscope moment <name> [--store <dir>]
  undoscope moments [--store <dir>]
  undoscope pin <path> [--store <dir>]
  undoscope unpin <path> [--store <dir>]
  undoscope prune [--older-than-days <n>] [--max-mb <n>] [--dry-run] [--store <dir>]
  undoscope verify [--store <dir>]
  undoscope stats [--store <dir>]
  undoscope --version

serve opens the web UI on http://127.0.0.1:<port> (default 7878),
localhost only. machine watches every folder listed in the config
file (one folder per line, # starts a comment, ~/ expands to your
home folder, relative paths resolve against the config file's
folder) in one process, each with its own store, and serves the web
UI across all of them. --encrypt on watch or machine creates
passphrase-protected stores: chunk contents are encrypted at rest,
the index is not, so paths, times, sizes and event subjects stay
readable in index.db. Encryption is chosen when a store is created;
an existing plain store cannot be converted, there is no passphrase
change, and a lost passphrase means the contents are unrecoverable.
The passphrase is read from the UNDOSCOPE_PASSPHRASE environment
variable when it is set, and prompted for otherwise, twice when a
store is being created. An empty passphrase is refused. The prompt
does not echo on Linux, macOS or Windows terminals.

Files over 64 MB are not captured by default; the timeline records
a too-large marker naming the size instead. UNDOSCOPE_MAX_FILE_MB
changes the limit, and 0 removes it. Symlinks are never followed:
a symlink standing on its own is not captured, and a recorded file
replaced by a symlink is recorded as a symlink version. Pausing
capture in the web UI stops recording, and changes made while paused are not captured on
resume. Restore and rewind put back file contents and permission
bits; ownership, extended attributes and modification times are
not recorded. A rewind leaves unrecorded and ignored files and
empty folders in place.

rewind takes a unix time in milliseconds, a UTC time like
2026-11-30T14:25, or the name of a moment: moment <name> labels the
current time, moments lists the labels, and rewind --at <name>
goes back to one. rewind --dry-run and prune --dry-run report what
would happen and change nothing. A rewind that would remove every
recorded file needs --yes. restore --dry-run shows what a restore
would change and writes nothing. diff compares any two versions of
a file, in the order they happened. pin protects a file's whole
history from prune; unpin lifts the protection. prune removes old
versions by age, by store size, or both; the latest version of a
file is always kept, and a pinned file keeps every version.
verify re-reads every chunk in the store, checks the index against
the chunk files it knows, and reports chunk files on disk that the
index does not know. search finds versions whose content contains
the text, and events whose subject or detail mentions it; --kind
lists events of one kind (function-renamed, heading-renamed,
paragraph-edited, and the rest), with or without a text. --limit
caps the total results printed. Binary and oversized contents are
skipped by content search and counted in its output. Detected
events carry a similarity score between the two versions, not a
calibrated probability.

Paths are taken relative to the watched folder unless absolute.
Times are UTC.";

struct Args {
    store: Option<PathBuf>,
    encrypt: bool,
    dry_run: bool,
    kind: Option<String>,
    version: Option<i64>,
    from: Option<i64>,
    to: Option<i64>,
    limit: i64,
    port: u16,
    at: Option<String>,
    older_than_days: Option<i64>,
    max_mb: Option<i64>,
    yes: bool,
    positional: Vec<String>,
}

// Which options each command actually honours. An option a command
// does not use is rejected, never silently ignored: prune --dry-run
// and rewind --dry-run used to run for real, which is a footgun
// pointed at the two irreversible commands.
fn allowed_options(cmd: &str) -> &'static [&'static str] {
    match cmd {
        "watch" => &["--store", "--encrypt"],
        "machine" => &["--port", "--encrypt"],
        "serve" => &["--store", "--port"],
        "timeline" => &["--store", "--limit"],
        "search" => &["--kind", "--store", "--limit"],
        "restore" => &["--version", "--dry-run", "--store"],
        "show" => &["--version", "--store"],
        "diff" => &["--from", "--to", "--store"],
        "rewind" => &["--at", "--dry-run", "--yes", "--store"],
        "moment" | "moments" | "pin" | "unpin" | "verify" | "stats" => &["--store"],
        "prune" => &["--older-than-days", "--max-mb", "--dry-run", "--store"],
        _ => &[],
    }
}

// How many positional arguments each command takes: (min, max).
fn positional_range(cmd: &str) -> (usize, usize) {
    match cmd {
        "watch" | "machine" | "restore" | "show" | "diff" | "pin" | "unpin" => (1, 1),
        "timeline" | "search" => (0, 1),
        "moment" => (1, usize::MAX),
        _ => (0, 0),
    }
}

fn parse_args(cmd: &str, rest: &[String]) -> Result<Args, String> {
    let mut args = Args {
        store: None,
        encrypt: false,
        dry_run: false,
        kind: None,
        version: None,
        from: None,
        to: None,
        limit: 30,
        port: 7878,
        at: None,
        older_than_days: None,
        max_mb: None,
        yes: false,
        positional: Vec::new(),
    };
    let allowed = allowed_options(cmd);
    let mut seen: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < rest.len() {
        let opt = rest[i].as_str();
        if opt.starts_with("--") {
            if !allowed.contains(&opt) {
                return Err(format!(
                    "option '{opt}' does not apply to {cmd}; it would have been ignored, so it is refused instead"
                ));
            }
            if seen.contains(&opt) {
                return Err(format!("option '{opt}' was given more than once"));
            }
            seen.push(opt);
        }
        match rest[i].as_str() {
            "--yes" => {
                args.yes = true;
            }
            "--encrypt" => {
                args.encrypt = true;
            }
            "--dry-run" => {
                args.dry_run = true;
            }
            "--from" => {
                i += 1;
                args.from = Some(
                    rest.get(i)
                        .and_then(|v| v.parse::<i64>().ok())
                        .ok_or("--from needs a version id number")?,
                );
            }
            "--to" => {
                i += 1;
                args.to = Some(
                    rest.get(i)
                        .and_then(|v| v.parse::<i64>().ok())
                        .ok_or("--to needs a version id number")?,
                );
            }
            "--store" => {
                i += 1;
                args.store = Some(
                    rest.get(i)
                        .map(PathBuf::from)
                        .ok_or("--store needs a directory")?,
                );
            }
            "--kind" => {
                i += 1;
                args.kind = Some(rest.get(i).cloned().ok_or("--kind needs a kind")?);
            }
            "--version" => {
                i += 1;
                args.version = Some(
                    rest.get(i)
                        .and_then(|v| v.parse::<i64>().ok())
                        .ok_or("--version needs a version id number")?,
                );
            }
            "--limit" => {
                i += 1;
                args.limit = rest
                    .get(i)
                    .and_then(|v| v.parse::<i64>().ok())
                    .ok_or("--limit needs a number")?;
            }
            "--port" => {
                i += 1;
                args.port = rest
                    .get(i)
                    .and_then(|v| v.parse::<u16>().ok())
                    .ok_or("--port needs a port number")?;
            }
            "--at" => {
                i += 1;
                args.at = Some(
                    rest.get(i)
                        .cloned()
                        .ok_or("--at needs a time or a moment name")?,
                );
            }
            "--older-than-days" => {
                i += 1;
                args.older_than_days = Some(
                    rest.get(i)
                        .and_then(|v| v.parse::<i64>().ok())
                        .ok_or("--older-than-days needs a number")?,
                );
            }
            "--max-mb" => {
                i += 1;
                args.max_mb = Some(
                    rest.get(i)
                        .and_then(|v| v.parse::<i64>().ok())
                        .ok_or("--max-mb needs a number")?,
                );
            }
            // Anything else starting with -- is a mistyped option, not
            // a path: taking it as a path made `timeline --bogus` print
            // "no versions recorded" for a folder that has versions.
            other if other.starts_with("--") => {
                return Err(format!("unknown option '{other}'"));
            }
            other => args.positional.push(other.to_string()),
        }
        i += 1;
    }
    // Negative values for these are never what was meant: a negative
    // age puts the prune cutoff in the future and removes nearly
    // every removable version, and a negative limit means "no limit"
    // to SQLite, not a small limit. A limit of 0 is rejected too:
    // it printed "no versions recorded" for a store full of versions.
    if args.limit < 1 {
        return Err("--limit needs a number, 1 or more".to_string());
    }
    if args.older_than_days.is_some_and(|d| d < 0) {
        return Err("--older-than-days needs a number of days, 0 or more".to_string());
    }
    if args.max_mb.is_some_and(|m| m < 0) {
        return Err("--max-mb needs a size in MB, 0 or more".to_string());
    }
    let (min, max) = positional_range(cmd);
    if args.positional.len() < min {
        return Err(format!("{cmd} needs an argument; see usage"));
    }
    if args.positional.len() > max {
        return Err(format!(
            "{cmd} takes at most {max} argument(s) here, got {}; extra arguments are refused instead of ignored (quote a search text with spaces)",
            args.positional.len()
        ));
    }
    Ok(args)
}

// The passphrase for an encrypted store comes from the environment
// when it is set there (scripts, services), and from a prompt
// otherwise. On a Linux or macOS terminal the prompt turns echo
// off while the passphrase is typed, so it does not stay on the
// screen; a piped stdin is read as a plain line, as before.
fn passphrase() -> io::Result<String> {
    if let Ok(p) = env::var("UNDOSCOPE_PASSPHRASE") {
        if p.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "UNDOSCOPE_PASSPHRASE is set but empty; an empty passphrase does not protect a store",
            ));
        }
        return Ok(p);
    }
    prompt_passphrase("passphrase for the encrypted store: ")
}

// A new store's passphrase is asked twice. A typo at creation is
// unrecoverable, because there is no reset: the store is keyed by
// whatever was typed.
fn passphrase_new() -> io::Result<String> {
    if env::var_os("UNDOSCOPE_PASSPHRASE").is_some() {
        return passphrase();
    }
    let first = prompt_passphrase("choose a passphrase for the new encrypted store: ")?;
    let second = prompt_passphrase("type it again to confirm: ")?;
    if first != second {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the passphrases did not match; no store was created",
        ));
    }
    Ok(first)
}

fn prompt_passphrase(prompt: &str) -> io::Result<String> {
    eprint!("{prompt}");
    io::stderr().flush()?;
    let mut line = String::new();
    let echo_off = echo::disable();
    let read = io::stdin().read_line(&mut line);
    if echo_off {
        echo::restore();
        // The Enter that ended the line was not echoed either.
        eprintln!();
    }
    let read = read?;
    if read == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "no passphrase was given (end of input); an empty passphrase does not protect a store",
        ));
    }
    let passphrase = line.trim_end_matches(['\n', '\r']).to_string();
    if passphrase.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "an empty passphrase does not protect a store; choose a passphrase",
        ));
    }
    Ok(passphrase)
}

// Turning terminal echo off without a new dependency: tcgetattr and
// tcsetattr from the system C library, which every Rust binary
// already links on Linux and macOS. The termios struct is treated
// as an opaque buffer; only the c_lflag field is touched, to clear
// its ECHO bit. Its offset and width differ by platform (four
// 32-bit flags on Linux, four 64-bit flags on macOS), and ECHO is
// 0x8 on both. Any failure leaves echo as it was and the prompt
// still works, just visibly. On other platforms, and when stdin is
// not a terminal, this is a no-op.
mod echo {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    mod imp {
        use std::io::IsTerminal;
        use std::sync::Mutex;

        // The saved terminal settings, restored after the prompt.
        // A 256-byte buffer holds either platform's termios (about
        // 60 bytes on Linux, about 72 on macOS) with room to spare.
        static SAVED: Mutex<Option<[u64; 32]>> = Mutex::new(None);

        extern "C" {
            fn tcgetattr(fd: i32, termios: *mut u64) -> i32;
            fn tcsetattr(fd: i32, action: i32, termios: *const u64) -> i32;
        }

        const STDIN: i32 = 0;
        const TCSANOW: i32 = 0;
        const ECHO: u64 = 0x8;
        #[cfg(target_os = "linux")]
        const LFLAG_OFFSET: usize = 12; // after c_iflag, c_oflag, c_cflag
        #[cfg(target_os = "macos")]
        const LFLAG_OFFSET: usize = 24; // the same four flags, 64-bit

        fn clear_echo(buf: &mut [u64; 32]) {
            let p = (buf.as_mut_ptr() as *mut u8).wrapping_add(LFLAG_OFFSET);
            #[cfg(target_os = "linux")]
            unsafe {
                let v = (p as *const u32).read_unaligned();
                (p as *mut u32).write_unaligned(v & !(ECHO as u32));
            }
            #[cfg(target_os = "macos")]
            unsafe {
                let v = (p as *const u64).read_unaligned();
                (p as *mut u64).write_unaligned(v & !ECHO);
            }
        }

        // Ctrl-C during the prompt must not leave the terminal
        // with echo off. The handler restores the saved settings
        // with async-signal-safe calls only, then exits as an
        // interrupted process should.
        static mut RAW_SAVED: [u64; 32] = [0; 32];
        static HAS_RAW: std::sync::atomic::AtomicBool =
            std::sync::atomic::AtomicBool::new(false);

        extern "C" {
            fn signal(signum: i32, handler: usize) -> usize;
            fn _exit(status: i32) -> !;
        }

        extern "C" fn on_sigint(_signum: i32) {
            if HAS_RAW.load(std::sync::atomic::Ordering::SeqCst) {
                unsafe {
                    let buf = std::ptr::addr_of!(RAW_SAVED);
                    tcsetattr(STDIN, TCSANOW, buf as *const u64);
                }
            }
            unsafe { _exit(130) }
        }

        pub fn disable() -> bool {
            if !std::io::stdin().is_terminal() {
                return false;
            }
            let mut buf = [0u64; 32];
            if unsafe { tcgetattr(STDIN, buf.as_mut_ptr()) } != 0 {
                return false;
            }
            let mut saved = match SAVED.lock() {
                Ok(g) => g,
                Err(_) => return false,
            };
            *saved = Some(buf);
            unsafe {
                std::ptr::addr_of_mut!(RAW_SAVED).write(buf);
            }
            HAS_RAW.store(true, std::sync::atomic::Ordering::SeqCst);
            unsafe {
                signal(2, on_sigint as *const () as usize);
            }
            clear_echo(&mut buf);
            if unsafe { tcsetattr(STDIN, TCSANOW, buf.as_ptr()) } != 0 {
                *saved = None;
                return false;
            }
            true
        }

        pub fn restore() {
            HAS_RAW.store(false, std::sync::atomic::Ordering::SeqCst);
            if let Ok(mut saved) = SAVED.lock() {
                if let Some(buf) = saved.take() {
                    unsafe { tcsetattr(STDIN, TCSANOW, buf.as_ptr()) };
                }
            }
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub use imp::{disable, restore};

    #[cfg(windows)]
    mod win {
        use std::io::IsTerminal;
        use std::sync::Mutex;

        type Handle = *mut std::ffi::c_void;
        extern "system" {
            fn GetStdHandle(which: i32) -> Handle;
            fn GetConsoleMode(handle: Handle, mode: *mut u32) -> i32;
            fn SetConsoleMode(handle: Handle, mode: u32) -> i32;
        }
        const STD_INPUT_HANDLE: i32 = -10;
        const ENABLE_ECHO_INPUT: u32 = 0x0004;
        static SAVED: Mutex<Option<u32>> = Mutex::new(None);

        pub fn disable() -> bool {
            if !std::io::stdin().is_terminal() {
                return false;
            }
            unsafe {
                let handle = GetStdHandle(STD_INPUT_HANDLE);
                if handle.is_null() {
                    return false;
                }
                let mut mode = 0u32;
                if GetConsoleMode(handle, &mut mode) == 0 {
                    return false;
                }
                if let Ok(mut saved) = SAVED.lock() {
                    *saved = Some(mode);
                }
                SetConsoleMode(handle, mode & !ENABLE_ECHO_INPUT) != 0
            }
        }

        pub fn restore() {
            if let Ok(mut saved) = SAVED.lock() {
                if let Some(mode) = saved.take() {
                    unsafe {
                        let handle = GetStdHandle(STD_INPUT_HANDLE);
                        if !handle.is_null() {
                            SetConsoleMode(handle, mode);
                        }
                    }
                }
            }
        }
    }

    #[cfg(windows)]
    pub use win::{disable, restore};

    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    pub fn disable() -> bool {
        false
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    pub fn restore() {}
}

// Every command opens its store through here, so the encryption
// behaviour is the same everywhere: --encrypt creates a protected
// store (asking twice), and a store that is already protected asks
// for its passphrase instead of failing with a format error.
// Read-only commands open read-only: they create nothing, migrate
// nothing, and write nothing.
fn open_store(dir: &Path, create: bool, encrypt: bool) -> io::Result<Store> {
    open_store_mode(dir, create, encrypt, false)
}

fn open_store_readonly(dir: &Path) -> io::Result<Store> {
    open_store_mode(dir, false, false, true)
}

fn open_store_mode(dir: &Path, create: bool, encrypt: bool, read_only: bool) -> io::Result<Store> {
    if encrypt {
        if Store::exists(dir) {
            return Store::open_encrypted(dir, true, &passphrase()?);
        }
        return Store::open_encrypted(dir, true, &passphrase_new()?);
    }
    if Store::is_encrypted(dir) {
        if read_only {
            return Store::open_encrypted_readonly(dir, &passphrase()?);
        }
        return Store::open_encrypted(dir, create, &passphrase()?);
    }
    if read_only {
        return Store::open_readonly(dir);
    }
    Store::open(dir, create)
}

fn store_arg(args: &Args) -> Result<PathBuf, String> {
    args.store
        .clone()
        .or_else(|| env::var_os("UNDOSCOPE_STORE").map(PathBuf::from))
        .ok_or_else(|| "pass --store <dir> (or set UNDOSCOPE_STORE)".to_string())
}

// Text on its way to the terminal. File names, snippets, event
// subjects, and diff lines are data someone else may have planted;
// control characters in them must not forge output lines or drive
// the terminal. `show` is the one command that prints raw content,
// because that is its job.
fn clean(text: &str) -> String {
    watch::printable(text)
}

// A path argument becomes the stored relative path. Ordinary
// spellings all name the same file: ./src/a.rs, src//a.rs,
// src/sub/../a.rs, and an absolute path through a symlinked root
// are normalised before lookup instead of failing with a message
// saying the version belongs to a different file.
fn rel_of(store: &Store, given: &str) -> String {
    let p = Path::new(given);
    if p.is_absolute() {
        if let Ok(root) = store.root() {
            let canonical_root = root.canonicalize().unwrap_or_else(|_| root.clone());
            let canonical_given = p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
            for (candidate, base) in [(canonical_given.as_path(), canonical_root.as_path()), (p, root.as_path())] {
                if let Ok(rel) = candidate.strip_prefix(base) {
                    if let Some(text) = rel.to_str() {
                        return normalize_rel(text);
                    }
                }
            }
        }
    }
    normalize_rel(given)
}

fn normalize_rel(given: &str) -> String {
    #[cfg(windows)]
    let unified = given.replace('\\', "/");
    #[cfg(not(windows))]
    let unified = given.to_string();
    let mut parts: Vec<&str> = Vec::new();
    for part in unified.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if parts.last().map(|p| *p != "..").unwrap_or(false) {
                    parts.pop();
                } else {
                    parts.push("..");
                }
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

fn cmd_watch(args: Args) -> io::Result<()> {
    let folder = args
        .positional
        .first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "watch needs a folder"))?;
    let root = PathBuf::from(folder);
    if !root.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("{} is not a folder", root.display()),
        ));
    }
    let canonical = root.canonicalize()?;
    let store_dir = match &args.store {
        Some(d) => d.clone(),
        None => watch::default_store_for(&canonical)?,
    };
    let mut store = open_store(&store_dir, true, args.encrypt)?;
    watch::watch(&canonical, &mut store)
}

fn cmd_machine(args: Args) -> io::Result<()> {
    let config = args.positional.first().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "machine needs a config file")
    })?;
    let roots = undoscope::machine::read_config(Path::new(config))?;
    // Validate and dedupe every root before opening or spawning
    // anything: the same folder listed twice, or through a symlink
    // or .., used to spawn two watchers racing on one store, and a
    // bad root late in the list aborted after earlier threads had
    // already started.
    let mut canonical_roots: Vec<PathBuf> = Vec::new();
    for root in &roots {
        if !root.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{} is not a folder", clean(&root.display().to_string())),
            ));
        }
        let canonical = root.canonicalize()?;
        if canonical_roots.contains(&canonical) {
            eprintln!(
                "undoscope: {} is listed more than once; watching it once",
                clean(&canonical.display().to_string())
            );
            continue;
        }
        canonical_roots.push(canonical);
    }
    let mut spots = Vec::new();
    let mut watchers: Vec<(PathBuf, Store)> = Vec::new();
    for canonical in &canonical_roots {
        let store_dir = watch::default_store_for(canonical)?;
        if spots
            .iter()
            .any(|spot: &undoscope::web::StoreSpot| spot.dir == store_dir)
        {
            continue;
        }
        let store = open_store(&store_dir, true, args.encrypt)?;
        spots.push(undoscope::web::StoreSpot {
            dir: store_dir,
            key: store.key(),
            label: canonical.display().to_string(),
        });
        watchers.push((canonical.clone(), store));
    }
    for (thread_root, mut store) in watchers {
        std::thread::spawn(move || {
            if let Err(e) = watch::watch(&thread_root, &mut store) {
                // A dead watcher serving a stale store in the UI is
                // worse than no process: say so and exit, rather
                // than looking healthy while recording nothing.
                eprintln!(
                    "undoscope: watching {} failed: {e}; exiting rather than serving a stale store",
                    clean(&thread_root.display().to_string())
                );
                std::process::exit(1);
            }
        });
    }
    undoscope::web::serve(spots, args.port)
}

fn cmd_timeline(args: Args) -> io::Result<()> {
    let store_dir = store_arg(&args).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let store = open_store_readonly(&store_dir)?;
    let versions = match args.positional.first() {
        Some(given) => {
            let rel = rel_of(&store, given);
            let own = store.versions_for_limit(&rel, args.limit)?;
            if !own.is_empty() {
                own
            } else {
                store.recent_versions(Some(&rel), args.limit)?
            }
        }
        None => store.recent_versions(None, args.limit)?,
    };
    if versions.is_empty() {
        // Name the path when one was given: the bare message reads as
        // "the store is empty" when the path is simply wrong.
        match args.positional.first() {
            Some(given) => println!("no versions recorded for {}", clean(given)),
            None => println!("no versions recorded"),
        }
        return Ok(());
    }
    for v in versions {
        let counts = match (v.lines_added, v.lines_removed) {
            (Some(a), Some(r)) => format!("  +{a} -{r}"),
            _ => String::new(),
        };
        // The first eight characters of the hash, or the whole of a
        // shorter one: a crafted index can hold a hash of any length,
        // and slicing past its end would panic the listing.
        // A version with no hash is not always a deletion: a
        // too-large marker stored no content, and a snapshot can
        // record an absence. Name the state the kind already says
        // instead of calling every hashless version deleted.
        let hash = match v.hash.as_deref() {
            Some(h) => h.get(..8).unwrap_or(h),
            None if v.kind == "too-large" => "not stored",
            None if v.kind == "snapshot" => "absent",
            None => "deleted",
        };
        println!(
            "#{:<5} {}  {:<9} {:<40} {:>9}  {}{}",
            v.id,
            fmt_ts(v.captured_at),
            clean(&v.kind),
            clean(&v.path),
            human_bytes(v.size),
            clean(hash),
            counts
        );
        // Semantic events explain the version in words. A file-created
        // or file-deleted event adds nothing the kind column does not
        // already say, so those two stay in the index only.
        let events = store.events_for_version(v.id)?;
        for ev in events {
            if ev.kind == "file-created" || ev.kind == "file-deleted" {
                continue;
            }
            println!("       {}", clean(&semantic::sentence(&ev)));
        }
    }
    Ok(())
}

fn cmd_search(args: Args) -> io::Result<()> {
    let store_dir = store_arg(&args).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let store = open_store_readonly(&store_dir)?;
    let text = args.positional.first().map(|s| s.as_str());
    if text.is_none() && args.kind.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "search needs a text, a --kind, or both",
        ));
    }
    if let Some(kind) = &args.kind {
        let known = store.event_kinds()?;
        if !semantic::EVENT_KINDS.contains(&kind.as_str()) && !known.contains(kind) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "unknown event kind '{kind}'; kinds this store holds: {}",
                    if known.is_empty() {
                        "none yet".to_string()
                    } else {
                        known.join(", ")
                    }
                ),
            ));
        }
    }
    // --limit caps the total printed, not each section separately.
    let events = store.search_events(args.kind.as_deref(), text, args.limit)?;
    let remaining = args.limit - events.len() as i64;
    let content = match text {
        Some(t) if remaining > 0 => store.search_content_report(t, remaining)?,
        _ => Default::default(),
    };
    if events.is_empty() && content.hits.is_empty() {
        println!("no matches");
    }
    if !events.is_empty() {
        println!("events:");
        for hit in &events {
            println!(
                "  {}  {:<40} #{:<5} {}",
                fmt_ts(hit.captured_at),
                clean(&hit.path),
                hit.version_id,
                clean(&semantic::sentence(&hit.event))
            );
        }
    }
    if !content.hits.is_empty() {
        println!("content:");
        for hit in &content.hits {
            println!(
                "  {}  {:<40} #{:<5} {}",
                fmt_ts(hit.captured_at),
                clean(&hit.path),
                hit.version_id,
                clean(&hit.snippet)
            );
        }
    }
    let skipped = content.skipped_binary + content.skipped_oversized + content.skipped_unreadable;
    if skipped > 0 {
        println!(
            "content search skipped {skipped} content(s): {} binary, {} oversized, {} unreadable",
            content.skipped_binary, content.skipped_oversized, content.skipped_unreadable
        );
    }
    if remaining <= 0 && text.is_some() {
        println!("the --limit was reached by events, so content was not searched; raise --limit to see both");
    }
    Ok(())
}

// A line diff for the terminal: the folded shape the web UI uses,
// printed flat. Nothing at all when either side is not plausible
// text, with a line saying so instead of a wall of bytes.
fn print_diff(old: &[u8], new: &[u8]) {
    use undoscope::diff::DiffLine;
    match undoscope::diff::unified(old, new) {
        Some(lines) => {
            for line in lines {
                match line {
                    DiffLine::Added(t) => println!("+ {}", clean(&t)),
                    DiffLine::Removed(t) => println!("- {}", clean(&t)),
                    DiffLine::Context(t) => println!("  {}", clean(&t)),
                    DiffLine::Fold => println!("  ..."),
                }
            }
        }
        None => println!("(no line diff: the content is binary or too large)"),
    }
}

// Events in the timeline's words, minus the two that only restate a
// version's kind.
fn print_events(events: &[semantic::SemEvent]) {
    for ev in events {
        if ev.kind == "file-created" || ev.kind == "file-deleted" {
            continue;
        }
        println!("  {}", clean(&semantic::sentence(ev)));
    }
}

fn cmd_restore(args: Args) -> io::Result<()> {
    let store_dir = store_arg(&args).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let mut store = if args.dry_run {
        open_store_readonly(&store_dir)?
    } else {
        open_store(&store_dir, false, false)?
    };
    let given = args
        .positional
        .first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "restore needs a path"))?;
    let version_id = args
        .version
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "restore needs --version <id>"))?;
    let target = store
        .version_by_id(version_id)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such version"))?;
    let rel = rel_of(&store, given);
    if target.path != rel {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("version {version_id} belongs to {}, not {}", clean(&target.path), clean(&rel)),
        ));
    }
    if args.dry_run {
        let preview = capture::restore_preview(&store, version_id)?;
        println!(
            "restore preview: {} to version {} ({}, {})",
            clean(&preview.version.path),
            preview.version.id,
            clean(&preview.version.kind),
            fmt_ts(preview.version.captured_at)
        );
        if let Some(link) = &preview.current_symlink {
            println!(
                "the path is a symlink to {} now; restoring records the link as a snapshot, then replaces it",
                clean(link)
            );
        }
        match (&preview.current, &preview.target) {
            (Some(cur), Some(tgt)) if cur == tgt => {
                println!("the file already holds this version's content; nothing would change");
            }
            (Some(cur), Some(tgt)) => {
                print_events(&capture::events_between(&preview.version.path, cur, tgt));
                print_diff(cur, tgt);
            }
            (None, Some(tgt)) => {
                println!(
                    "the file is not on disk now; restoring creates it with {}",
                    human_bytes(tgt.len() as i64)
                );
                print_events(&capture::events_between(&preview.version.path, &[], tgt));
            }
            (Some(_), None) => {
                println!("this version records a deletion; restoring removes the file");
            }
            (None, None) => {
                println!("the file is already absent, as this version records; nothing would change");
            }
        }
        println!("nothing was written. Run restore without --dry-run to apply it");
        return Ok(());
    }
    let path = capture::restore_version(&mut store, version_id)?;
    println!("restored {} to version {version_id}", clean(&path));
    println!("the state before this restore was captured as a snapshot version, and the restored state is now the newest version");
    Ok(())
}

fn cmd_diff(args: Args) -> io::Result<()> {
    let store_dir = store_arg(&args).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let store = open_store_readonly(&store_dir)?;
    let given = args
        .positional
        .first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "diff needs a path"))?;
    let from = args
        .from
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "diff needs --from <id>"))?;
    let to = args
        .to
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "diff needs --to <id>"))?;
    let rel = rel_of(&store, given);
    let cmp = capture::compare_versions(&store, &rel, from, to)?;
    println!(
        "{}: version {} ({}) to version {} ({})",
        clean(&rel),
        cmp.from.id,
        fmt_ts(cmp.from.captured_at),
        cmp.to.id,
        fmt_ts(cmp.to.captured_at)
    );
    if cmp.old.is_none() {
        if cmp.from.kind == "too-large" {
            println!("version {} was recorded as too large to capture: no content was stored", cmp.from.id);
        } else {
            println!("version {} records a deletion: the file did not exist then", cmp.from.id);
        }
    }
    if cmp.new.is_none() {
        if cmp.to.kind == "too-large" {
            println!("version {} was recorded as too large to capture: no content was stored", cmp.to.id);
        } else {
            println!("version {} records a deletion: the file did not exist then", cmp.to.id);
        }
    }
    print_events(&cmp.events);
    print_diff(
        cmp.old.as_deref().unwrap_or(&[]),
        cmp.new.as_deref().unwrap_or(&[]),
    );
    Ok(())
}

fn cmd_show(args: Args) -> io::Result<()> {
    let store_dir = store_arg(&args).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let store = open_store_readonly(&store_dir)?;
    // The path is part of the command, as it is for restore: without
    // this check a mistyped path printed another file's content with
    // no sign anything was wrong.
    let given = args
        .positional
        .first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "show needs a path"))?;
    let version_id = args
        .version
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "show needs --version <id>"))?;
    let target = store
        .version_by_id(version_id)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such version"))?;
    let rel = rel_of(&store, given);
    if target.path != rel {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("version {version_id} belongs to {}, not {}", clean(&target.path), clean(&rel)),
        ));
    }
    if target.kind == "too-large" {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "that version was recorded as too large to capture, so there is no content to show",
        ));
    }
    match &target.hash {
        Some(hash) => {
            let bytes = store.read_content(hash)?;
            io::stdout().write_all(&bytes)?;
            Ok(())
        }
        None => Err(io::Error::new(
            io::ErrorKind::NotFound,
            "that version is a deletion, there is no content",
        )),
    }
}

fn cmd_serve(args: Args) -> io::Result<()> {
    let store_dir = store_arg(&args).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    // Unlock once here; the server keeps the key in memory and opens
    // the store per request with it, so an encrypted store's UI works
    // without asking for the passphrase on every page.
    let store = open_store(&store_dir, false, false)?;
    let label = store
        .root()
        .map(|r| r.display().to_string())
        .unwrap_or_else(|_| store_dir.display().to_string());
    let spot = undoscope::web::StoreSpot {
        dir: store_dir,
        key: store.key(),
        label,
    };
    undoscope::web::serve(vec![spot], args.port)
}

fn cmd_moment(args: Args) -> io::Result<()> {
    let store_dir = store_arg(&args).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let mut store = open_store(&store_dir, false, false)?;
    // The name is everything after the command, joined, so an
    // unquoted multi-word label still lands as one name.
    let name = args.positional.join(" ");
    let name = name.trim();
    if !undoscope::store::valid_moment_name(name) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a moment name is words, digits, spaces, - _ or ., up to 64 characters, not just a number, and not a date",
        ));
    }
    let at = undoscope::store::now_millis();
    let replaced = store.add_moment(name, at)?;
    if replaced {
        println!(
            "moment '{}' already existed; it now points at {} instead of its old time",
            clean(name),
            fmt_ts(at)
        );
    } else {
        println!("moment '{}' recorded for {}", clean(name), fmt_ts(at));
    }
    println!("rewind to it with: undoscope rewind --at \"{}\"", clean(name));
    Ok(())
}

fn cmd_moments(args: Args) -> io::Result<()> {
    let store_dir = store_arg(&args).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let store = open_store_readonly(&store_dir)?;
    let moments = store.moments()?;
    if moments.is_empty() {
        println!("no moments recorded");
        return Ok(());
    }
    for (name, at) in moments {
        println!("{:<24} {}", clean(&name), fmt_ts(at));
    }
    Ok(())
}

fn cmd_pin(args: Args, pinned: bool) -> io::Result<()> {
    let store_dir = store_arg(&args).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let mut store = open_store(&store_dir, false, false)?;
    let given = args.positional.first().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            if pinned { "pin needs a path" } else { "unpin needs a path" },
        )
    })?;
    let rel = rel_of(&store, given);
    if store.latest_version(&rel)?.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no recorded file at {}", clean(&rel)),
        ));
    }
    store.set_pinned(&rel, pinned)?;
    if pinned {
        println!("pinned {}: prune will keep its whole history", clean(&rel));
    } else {
        println!("unpinned {}: prune may remove its old versions again", clean(&rel));
    }
    Ok(())
}

fn cmd_verify(args: Args) -> io::Result<()> {
    let store_dir = store_arg(&args).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let store = open_store_readonly(&store_dir)?;
    let report = store.verify()?;
    println!("chunks checked:   {}", report.chunks_checked);
    println!("contents checked: {}", report.contents_checked);
    if report.problems.is_empty() {
        println!("problems:         none");
        return Ok(());
    }
    println!("problems:         {}", report.problems.len());
    for problem in &report.problems {
        println!("  - {}", clean(problem));
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        format!("verify found {} problem(s)", report.problems.len()),
    ))
}

fn cmd_rewind(args: Args) -> io::Result<()> {
    let store_dir = store_arg(&args).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let mut store = if args.dry_run {
        open_store_readonly(&store_dir)?
    } else {
        open_store(&store_dir, false, false)?
    };
    let at_raw = args
        .at
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "rewind needs --at <time>"))?;
    // A moment of that exact name wins over time parsing, so a
    // moment named like a date stays reachable. New moments cannot
    // be named like dates.
    let at = match store.moment_at(&at_raw)? {
        Some(t) => t,
        None => {
            validate_at_shape(&at_raw)?;
            undoscope::web::parse_moment(&at_raw).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "the --at time could not be read, and no moment is named '{}'",
                        clean(&at_raw)
                    ),
                )
            })?
        }
    };
    let now = undoscope::store::now_millis();
    if at > now + 60_000 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "the --at time {} is in the future; a rewind goes to a recorded past state",
                fmt_ts(at)
            ),
        ));
    }
    let root = store.root()?;
    if args.dry_run {
        let report = capture::rewind_preview(&store, &root, at)?;
        println!(
            "rewind preview: {} to {} would restore {}, remove {}, and leave {} already there",
            clean(&root.display().to_string()),
            fmt_ts(at),
            report.restored,
            report.removed,
            report.unchanged
        );
        for failure in &report.failed {
            println!("  - {}", clean(failure));
        }
        println!("nothing was changed. Run rewind without --dry-run to apply it");
        return Ok(());
    }
    // A rewind that would remove every recorded file is almost
    // always a mistyped time. It needs an explicit --yes, with the
    // dry run named as the way to check first.
    let preview = capture::rewind_preview(&store, &root, at)?;
    let total = preview.restored + preview.removed + preview.unchanged;
    if preview.removed > 0 && preview.removed == total && !args.yes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "rewinding to {} would remove every recorded file ({} of them); check with rewind --dry-run first, and add --yes if that is really what you mean",
                fmt_ts(at),
                preview.removed
            ),
        ));
    }
    let report = capture::rewind_folder(&mut store, &root, at)?;
    println!(
        "rewound {} to {}: {} restored, {} removed, {} already there",
        clean(&root.display().to_string()),
        fmt_ts(at),
        report.restored,
        report.removed,
        report.unchanged
    );
    for failure in &report.failed {
        println!("  - {}", clean(failure));
    }
    println!("the state before this rewind was captured as snapshot versions");
    println!("to undo it: undoscope rewind --at {}", report.undo_at);
    Ok(())
}

// A datetime with non-numeric seconds must be refused, not read as
// :00 seconds by a lenient parser.
fn validate_at_shape(raw: &str) -> io::Result<()> {
    let bytes = raw.as_bytes();
    let looks_like_datetime = bytes.len() >= 16
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && (bytes[10] == b'T' || bytes[10] == b' ')
        && bytes[13] == b':';
    if looks_like_datetime && bytes.len() > 16 {
        let rest = &raw[16..];
        let valid = rest
            .strip_prefix(':')
            .map(|secs| secs.len() == 2 && secs.bytes().all(|b| b.is_ascii_digit()))
            .unwrap_or(false);
        if !valid {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "the --at time '{}' could not be read; use YYYY-MM-DDTHH:MM or YYYY-MM-DDTHH:MM:SS in UTC",
                    clean(raw)
                ),
            ));
        }
    }
    Ok(())
}

fn cmd_prune(args: Args) -> io::Result<()> {
    let store_dir = store_arg(&args).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    if args.older_than_days.is_none() && args.max_mb.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "prune needs at least one rule: --older-than-days <n> or --max-mb <n>",
        ));
    }
    let mut store = if args.dry_run {
        open_store_readonly(&store_dir)?
    } else {
        open_store(&store_dir, false, false)?
    };
    let older_than = args
        .older_than_days
        .map(|d| undoscope::store::age_cutoff(d, undoscope::store::now_millis()));
    let cap = args.max_mb.map(undoscope::store::mb_cap);
    let report = if args.dry_run {
        store.prune_dry_run(older_than, cap)?
    } else {
        store.prune(older_than, cap)?
    };
    if args.dry_run {
        println!(
            "prune preview: would remove {} versions and {} chunks, freeing {}",
            report.versions_removed,
            report.chunks_removed,
            human_bytes(report.bytes_freed)
        );
        println!("nothing was removed. Run prune without --dry-run to apply it");
    } else {
        println!(
            "pruned {} versions and {} chunks, freed {}",
            report.versions_removed,
            report.chunks_removed,
            human_bytes(report.bytes_freed)
        );
    }
    if report.kept_pinned > 0 {
        println!(
            "{} {} versions because their files are pinned",
            if args.dry_run { "would keep" } else { "kept" },
            report.kept_pinned
        );
    }
    Ok(())
}

fn cmd_stats(args: Args) -> io::Result<()> {
    let store_dir = store_arg(&args).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let store = open_store_readonly(&store_dir)?;
    let s = store.stats()?;
    let ratio = if s.stored_bytes > 0 {
        s.raw_bytes as f64 / s.stored_bytes as f64
    } else {
        1.0
    };
    let saved = if s.raw_bytes > 0 {
        100.0 * (1.0 - s.stored_bytes as f64 / s.raw_bytes as f64)
    } else {
        0.0
    };
    println!("files:         {}", s.files);
    println!("versions:      {}", s.versions);
    println!("pinned files:  {}", store.pinned_count()?);
    println!("unique chunks: {}", s.chunks);
    println!("raw bytes:     {} ({})", s.raw_bytes, human_bytes(s.raw_bytes));
    println!(
        "stored bytes:  {} ({})",
        s.stored_bytes,
        human_bytes(s.stored_bytes)
    );
    println!("dedup ratio:   {ratio:.2}x ({saved:.1}% saved, index estimate; excludes the index itself and orphan chunk files)");
    if saved < 0.0 {
        println!("stored bytes exceed raw bytes here: small contents and encryption overhead cost more than dedup saves in this store");
    }
    Ok(())
}

fn main() -> ExitCode {
    // Rust ignores SIGPIPE, so `undoscope timeline | head` used to
    // die with a "failed printing to stdout: Broken pipe" panic
    // once head closed the pipe. Restoring the default handler
    // makes the process end quietly, like other Unix tools.
    #[cfg(unix)]
    unsafe {
        extern "C" {
            fn signal(signum: i32, handler: usize) -> usize;
        }
        const SIGPIPE: i32 = 13;
        const SIG_DFL: usize = 0;
        signal(SIGPIPE, SIG_DFL);
    }
    let argv: Vec<String> = env::args().skip(1).collect();
    let (cmd, rest) = match argv.split_first() {
        Some((c, r)) => (c.as_str(), r),
        None => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
    };
    if cmd == "--version" || cmd == "-V" || cmd == "version" {
        println!("undoscope {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if cmd == "--help" || cmd == "-h" || cmd == "help" {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let args = match parse_args(cmd, rest) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}\n\n{USAGE}");
            return ExitCode::FAILURE;
        }
    };
    let result = match cmd {
        "watch" => cmd_watch(args),
        "machine" => cmd_machine(args),
        "serve" => cmd_serve(args),
        "timeline" => cmd_timeline(args),
        "search" => cmd_search(args),
        "restore" => cmd_restore(args),
        "show" => cmd_show(args),
        "diff" => cmd_diff(args),
        "rewind" => cmd_rewind(args),
        "moment" => cmd_moment(args),
        "moments" => cmd_moments(args),
        "pin" => cmd_pin(args, true),
        "unpin" => cmd_pin(args, false),
        "prune" => cmd_prune(args),
        "verify" => cmd_verify(args),
        "stats" => cmd_stats(args),
        other => {
            eprintln!("error: unknown command '{other}'\n\n{USAGE}");
            return ExitCode::FAILURE;
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {}", clean(&e.to_string()));
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::parse_args;

    fn args(rest: &[&str]) -> Result<super::Args, String> {
        parse_args(
            "timeline",
            &rest.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        )
    }

    fn args_for(cmd: &str, rest: &[&str]) -> Result<super::Args, String> {
        parse_args(cmd, &rest.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn limit_must_be_at_least_one() {
        assert!(args(&["--limit", "1"]).is_ok());
        assert!(args(&["--limit", "10"]).is_ok());
        // 0 used to print "no versions recorded" for a full store,
        // and a negative limit means "no limit" to SQLite.
        assert!(args(&["--limit", "0"]).is_err());
        assert!(args(&["--limit", "-3"]).is_err());
        assert!(args(&["--limit", "nope"]).is_err());
    }

    #[test]
    fn unknown_options_are_rejected_not_taken_as_paths() {
        assert!(args(&["--bogus"]).is_err());
        assert!(args(&["notes.md"]).is_ok());
    }

    #[test]
    fn options_a_command_does_not_use_are_refused() {
        // The dry-run footgun: these used to be silently ignored
        // while the destructive command ran for real.
        assert!(args_for("prune", &["--dry-run", "--max-mb", "0"]).is_ok());
        assert!(args_for("rewind", &["--dry-run", "--at", "0"]).is_ok());
        assert!(args_for("watch", &["folder", "--dry-run"]).is_err());
        assert!(args_for("timeline", &["--encrypt"]).is_err());
        assert!(args_for("search", &["hello", "world"]).is_err());
        assert!(args_for("watch", &["folder", "extra"]).is_err());
        assert!(args_for("timeline", &["--limit", "5", "--limit", "6"]).is_err());
        assert!(args_for("verify", &["extra"]).is_err());
    }
}
