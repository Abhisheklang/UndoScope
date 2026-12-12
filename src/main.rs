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
  undoscope rewind --at <time-or-moment> [--store <dir>]
  undoscope moment <name> [--store <dir>]
  undoscope moments [--store <dir>]
  undoscope pin <path> [--store <dir>]
  undoscope unpin <path> [--store <dir>]
  undoscope prune [--older-than-days <n>] [--max-mb <n>] [--store <dir>]
  undoscope verify [--store <dir>]
  undoscope stats [--store <dir>]

serve opens the web UI on http://127.0.0.1:<port> (default 7878),
localhost only. machine watches every folder listed in the config
file (one folder per line, # starts a comment) in one process, each
with its own store, and serves the web UI across all of them, with a
switcher at the top of every page. --encrypt on watch or machine
creates passphrase-protected stores: chunk contents are encrypted at
rest, the index is not. The passphrase is read from the
UNDOSCOPE_PASSPHRASE environment variable when it is set, and
prompted for otherwise; opening an encrypted store asks the same
way. On Linux and macOS the prompt does not echo the typed
passphrase. rewind takes a unix time in milliseconds, a UTC time like
2026-11-30T14:25, or the name of a moment: moment <name> labels the
current time, moments lists the labels, and rewind --at <name>
goes back to one. restore --dry-run shows what a restore would
change and writes nothing. diff compares any two versions of a
file, in the order they happened. pin protects a file's whole
history from prune; unpin lifts the protection. prune removes old
versions by age, by store size, or both; the latest version of a
file is always kept, and a pinned file keeps every version.
verify re-reads every chunk in the store and checks the index
against it, and fails if anything does not check out. search
finds versions whose content contains the text, and events
whose subject or detail mentions it; --kind lists events of one kind
(function-renamed, heading-renamed, paragraph-edited, and the rest),
with or without a text.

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
    positional: Vec<String>,
}

fn parse_args(rest: &[String]) -> Result<Args, String> {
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
        positional: Vec::new(),
    };
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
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
    Ok(args)
}

// The passphrase for an encrypted store comes from the environment
// when it is set there (scripts, services), and from a prompt
// otherwise. On a Linux or macOS terminal the prompt turns echo
// off while the passphrase is typed, so it does not stay on the
// screen; a piped stdin is read as a plain line, as before.
fn passphrase() -> io::Result<String> {
    if let Ok(p) = env::var("UNDOSCOPE_PASSPHRASE") {
        return Ok(p);
    }
    eprint!("passphrase for the encrypted store: ");
    io::stderr().flush()?;
    let mut line = String::new();
    let echo_off = echo::disable();
    let read = io::stdin().read_line(&mut line);
    if echo_off {
        echo::restore();
        // The Enter that ended the line was not echoed either.
        eprintln!();
    }
    read?;
    Ok(line.trim_end_matches(['\n', '\r']).to_string())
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
            clear_echo(&mut buf);
            if unsafe { tcsetattr(STDIN, TCSANOW, buf.as_ptr()) } != 0 {
                *saved = None;
                return false;
            }
            true
        }

        pub fn restore() {
            if let Ok(mut saved) = SAVED.lock() {
                if let Some(buf) = saved.take() {
                    unsafe { tcsetattr(STDIN, TCSANOW, buf.as_ptr()) };
                }
            }
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub use imp::{disable, restore};

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    pub fn disable() -> bool {
        false
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    pub fn restore() {}
}

// Every command opens its store through here, so the encryption
// behaviour is the same everywhere: --encrypt creates a protected
// store, and a store that is already protected asks for its
// passphrase instead of failing with a format error.
fn open_store(dir: &Path, create: bool, encrypt: bool) -> io::Result<Store> {
    if encrypt {
        return Store::open_encrypted(dir, true, &passphrase()?);
    }
    if Store::is_encrypted(dir) {
        return Store::open_encrypted(dir, create, &passphrase()?);
    }
    Store::open(dir, create)
}

fn store_arg(args: &Args) -> Result<PathBuf, String> {
    args.store
        .clone()
        .or_else(|| env::var_os("UNDOSCOPE_STORE").map(PathBuf::from))
        .ok_or_else(|| "pass --store <dir> (or set UNDOSCOPE_STORE)".to_string())
}

// A path argument becomes the stored relative path: absolute paths are
// stripped against the root, relative ones are taken as root-relative.
fn rel_of(store: &Store, given: &str) -> String {
    let p = Path::new(given);
    if p.is_absolute() {
        if let Ok(root) = store.root() {
            if let Ok(rel) = p.strip_prefix(&root) {
                return rel.to_string_lossy().replace('\\', "/");
            }
        }
    }
    given.replace('\\', "/")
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
        None => watch::default_store_for(&canonical),
    };
    let mut store = open_store(&store_dir, true, args.encrypt)?;
    watch::watch(&root, &mut store)
}

fn cmd_machine(args: Args) -> io::Result<()> {
    let config = args.positional.first().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "machine needs a config file")
    })?;
    let roots = undoscope::machine::read_config(Path::new(config))?;
    let mut spots = Vec::new();
    for root in &roots {
        if !root.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{} is not a folder", root.display()),
            ));
        }
        let canonical = root.canonicalize()?;
        let store_dir = watch::default_store_for(&canonical);
        let mut store = open_store(&store_dir, true, args.encrypt)?;
        spots.push(undoscope::web::StoreSpot {
            dir: store_dir,
            key: store.key(),
            label: canonical.display().to_string(),
        });
        let thread_root = canonical.clone();
        std::thread::spawn(move || {
            if let Err(e) = watch::watch(&thread_root, &mut store) {
                eprintln!("undoscope: watching {} failed: {e}", thread_root.display());
            }
        });
    }
    undoscope::web::serve(spots, args.port)
}

fn cmd_timeline(args: Args) -> io::Result<()> {
    let store_dir = store_arg(&args).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let store = open_store(&store_dir, false, false)?;
    let versions = match args.positional.first() {
        Some(given) => {
            let rel = rel_of(&store, given);
            let own = store.versions_for(&rel)?;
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
            Some(given) => println!("no versions recorded for {given}"),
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
        let hash = v
            .hash
            .as_deref()
            .map(|h| h.get(..8).unwrap_or(h))
            .unwrap_or("deleted");
        println!(
            "#{:<5} {}  {:<9} {:<40} {:>9}  {}{}",
            v.id,
            fmt_ts(v.captured_at),
            v.kind,
            v.path,
            human_bytes(v.size),
            hash,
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
            println!("       {}", semantic::sentence(&ev));
        }
    }
    Ok(())
}

fn cmd_search(args: Args) -> io::Result<()> {
    let store_dir = store_arg(&args).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let store = open_store(&store_dir, false, false)?;
    let text = args.positional.first().map(|s| s.as_str());
    if text.is_none() && args.kind.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "search needs a text, a --kind, or both",
        ));
    }
    let events = store.search_events(args.kind.as_deref(), text, args.limit)?;
    let content = match text {
        Some(t) => store.search_content(t, args.limit)?,
        None => Vec::new(),
    };
    if events.is_empty() && content.is_empty() {
        println!("no matches");
        return Ok(());
    }
    if !events.is_empty() {
        println!("events:");
        for hit in &events {
            println!(
                "  {}  {:<40} #{:<5} {}",
                fmt_ts(hit.captured_at),
                hit.path,
                hit.version_id,
                semantic::sentence(&hit.event)
            );
        }
    }
    if !content.is_empty() {
        println!("content:");
        for hit in &content {
            println!(
                "  {}  {:<40} #{:<5} {}",
                fmt_ts(hit.captured_at),
                hit.path,
                hit.version_id,
                hit.snippet
            );
        }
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
                    DiffLine::Added(t) => println!("+ {t}"),
                    DiffLine::Removed(t) => println!("- {t}"),
                    DiffLine::Context(t) => println!("  {t}"),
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
        println!("  {}", semantic::sentence(ev));
    }
}

fn cmd_restore(args: Args) -> io::Result<()> {
    let store_dir = store_arg(&args).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let mut store = open_store(&store_dir, false, false)?;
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
            format!("version {version_id} belongs to {}, not {rel}", target.path),
        ));
    }
    if args.dry_run {
        let preview = capture::restore_preview(&store, version_id)?;
        println!(
            "restore preview: {} to version {} ({}, {})",
            preview.version.path,
            preview.version.id,
            preview.version.kind,
            fmt_ts(preview.version.captured_at)
        );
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
    println!("restored {path} to version {version_id}");
    println!("the state before this restore was captured as a snapshot version");
    Ok(())
}

fn cmd_diff(args: Args) -> io::Result<()> {
    let store_dir = store_arg(&args).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let store = open_store(&store_dir, false, false)?;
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
        rel,
        cmp.from.id,
        fmt_ts(cmp.from.captured_at),
        cmp.to.id,
        fmt_ts(cmp.to.captured_at)
    );
    if cmp.old.is_none() {
        println!("version {} records a deletion: the file did not exist then", cmp.from.id);
    }
    if cmp.new.is_none() {
        println!("version {} records a deletion: the file did not exist then", cmp.to.id);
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
    let store = open_store(&store_dir, false, false)?;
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
            format!("version {version_id} belongs to {}, not {rel}", target.path),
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
            "a moment name is words, digits, spaces, - _ or ., up to 64 characters, and not just a number",
        ));
    }
    let at = undoscope::store::now_millis();
    store.add_moment(name, at)?;
    println!("moment '{name}' recorded for {}", fmt_ts(at));
    println!("rewind to it with: undoscope rewind --at \"{name}\"");
    Ok(())
}

fn cmd_moments(args: Args) -> io::Result<()> {
    let store_dir = store_arg(&args).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let store = open_store(&store_dir, false, false)?;
    let moments = store.moments()?;
    if moments.is_empty() {
        println!("no moments recorded");
        return Ok(());
    }
    for (name, at) in moments {
        println!("{:<24} {}", name, fmt_ts(at));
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
            format!("no recorded file at {rel}"),
        ));
    }
    store.set_pinned(&rel, pinned)?;
    if pinned {
        println!("pinned {rel}: prune will keep its whole history");
    } else {
        println!("unpinned {rel}: prune may remove its old versions again");
    }
    Ok(())
}

fn cmd_verify(args: Args) -> io::Result<()> {
    let store_dir = store_arg(&args).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let store = open_store(&store_dir, false, false)?;
    let report = store.verify()?;
    println!("chunks checked:   {}", report.chunks_checked);
    println!("contents checked: {}", report.contents_checked);
    if report.problems.is_empty() {
        println!("problems:         none");
        return Ok(());
    }
    println!("problems:         {}", report.problems.len());
    for problem in &report.problems {
        println!("  - {problem}");
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        format!("verify found {} problem(s)", report.problems.len()),
    ))
}

fn cmd_rewind(args: Args) -> io::Result<()> {
    let store_dir = store_arg(&args).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let mut store = open_store(&store_dir, false, false)?;
    let at_raw = args
        .at
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "rewind needs --at <time>"))?;
    // A time first, in either shape rewind has always taken; a word
    // that is not a time is tried as a moment's name.
    let at = match undoscope::web::parse_moment(&at_raw) {
        Some(t) => t,
        None => store.moment_at(&at_raw)?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("the --at time could not be read, and no moment is named '{at_raw}'"),
            )
        })?,
    };
    let root = store.root()?;
    let report = capture::rewind_folder(&mut store, &root, at)?;
    println!(
        "rewound {} to {}: {} restored, {} removed, {} already there",
        root.display(),
        fmt_ts(at),
        report.restored,
        report.removed,
        report.unchanged
    );
    println!("the state before this rewind was captured as snapshot versions");
    println!(
        "to undo it: undoscope rewind --at {}",
        report.started_at - 1
    );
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
    let mut store = open_store(&store_dir, false, false)?;
    let older_than = args
        .older_than_days
        .map(|d| undoscope::store::age_cutoff(d, undoscope::store::now_millis()));
    let cap = args.max_mb.map(undoscope::store::mb_cap);
    let report = store.prune(older_than, cap)?;
    println!(
        "pruned {} versions and {} chunks, freed {}",
        report.versions_removed,
        report.chunks_removed,
        human_bytes(report.bytes_freed)
    );
    if report.kept_pinned > 0 {
        println!(
            "kept {} versions because their files are pinned",
            report.kept_pinned
        );
    }
    Ok(())
}

fn cmd_stats(args: Args) -> io::Result<()> {
    let store_dir = store_arg(&args).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let store = open_store(&store_dir, false, false)?;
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
    println!("dedup ratio:   {ratio:.2}x ({saved:.1}% saved)");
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
    if cmd == "--help" || cmd == "-h" || cmd == "help" {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let args = match parse_args(rest) {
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
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::parse_args;

    fn args(rest: &[&str]) -> Result<super::Args, String> {
        parse_args(&rest.iter().map(|s| s.to_string()).collect::<Vec<_>>())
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
}
