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
  undoscope watch <folder> [--store <dir>]
  undoscope serve [--store <dir>] [--port <n>]
  undoscope timeline [<path>] [--store <dir>] [--limit <n>]
  undoscope search [<text>] [--kind <kind>] [--store <dir>] [--limit <n>]
  undoscope restore <path> --version <id> [--store <dir>]
  undoscope show <path> --version <id> [--store <dir>]
  undoscope rewind --at <time> [--store <dir>]
  undoscope prune [--older-than-days <n>] [--max-mb <n>] [--store <dir>]
  undoscope stats [--store <dir>]

serve opens the web UI on http://127.0.0.1:<port> (default 7878),
localhost only. rewind takes a unix time in milliseconds or a UTC
time like 2026-11-30T14:25. prune removes old versions by age, by
store size, or both; the latest version of a file is always kept.
search finds versions whose content contains the text, and events
whose subject or detail mentions it; --kind lists events of one kind
(function-renamed, heading-renamed, paragraph-edited, and the rest),
with or without a text.

Paths are taken relative to the watched folder unless absolute.
Times are UTC.";

struct Args {
    store: Option<PathBuf>,
    kind: Option<String>,
    version: Option<i64>,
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
        kind: None,
        version: None,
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
            "--store" => {
                i += 1;
                args.store = rest.get(i).map(PathBuf::from);
            }
            "--kind" => {
                i += 1;
                args.kind = rest.get(i).cloned();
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
                args.at = rest.get(i).cloned();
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
            other => args.positional.push(other.to_string()),
        }
        i += 1;
    }
    Ok(args)
}

fn default_store_for(root: &Path) -> PathBuf {
    let key = blake3::hash(root.to_string_lossy().as_bytes()).to_hex();
    let home = env::var_os("HOME").map(PathBuf::from).unwrap_or_default();
    home.join(".undoscope").join(&key[..12])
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
        None => default_store_for(&canonical),
    };
    let mut store = Store::open(&store_dir, true)?;
    watch::watch(&root, &mut store)
}

fn cmd_timeline(args: Args) -> io::Result<()> {
    let store_dir = store_arg(&args).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let store = Store::open(&store_dir, false)?;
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
        println!("no versions recorded");
        return Ok(());
    }
    for v in versions {
        let counts = match (v.lines_added, v.lines_removed) {
            (Some(a), Some(r)) => format!("  +{a} -{r}"),
            _ => String::new(),
        };
        let hash = v.hash.as_deref().map(|h| &h[..8]).unwrap_or("deleted");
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
    let store = Store::open(&store_dir, false)?;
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

fn cmd_restore(args: Args) -> io::Result<()> {
    let store_dir = store_arg(&args).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let mut store = Store::open(&store_dir, false)?;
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
    let path = capture::restore_version(&mut store, version_id)?;
    println!("restored {path} to version {version_id}");
    println!("the state before this restore was captured as a snapshot version");
    Ok(())
}

fn cmd_show(args: Args) -> io::Result<()> {
    let store_dir = store_arg(&args).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let store = Store::open(&store_dir, false)?;
    let version_id = args
        .version
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "show needs --version <id>"))?;
    let target = store
        .version_by_id(version_id)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such version"))?;
    match &target.hash {
        Some(hash) => {
            let bytes = store.read_blob(hash)?;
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
    undoscope::web::serve(&store_dir, args.port)
}

fn cmd_rewind(args: Args) -> io::Result<()> {
    let store_dir = store_arg(&args).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let mut store = Store::open(&store_dir, false)?;
    let at_raw = args
        .at
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "rewind needs --at <time>"))?;
    let at = undoscope::web::parse_moment(&at_raw).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "the --at time could not be read")
    })?;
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
    let mut store = Store::open(&store_dir, false)?;
    let older_than = args
        .older_than_days
        .map(|d| undoscope::store::now_millis() - d * 86_400_000);
    let cap = args.max_mb.map(|m| m * 1024 * 1024);
    let report = store.prune(older_than, cap)?;
    println!(
        "pruned {} versions and {} blobs, freed {}",
        report.versions_removed,
        report.blobs_removed,
        human_bytes(report.bytes_freed)
    );
    Ok(())
}

fn cmd_stats(args: Args) -> io::Result<()> {
    let store_dir = store_arg(&args).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let store = Store::open(&store_dir, false)?;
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
    println!("unique blobs:  {}", s.blobs);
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
        "serve" => cmd_serve(args),
        "timeline" => cmd_timeline(args),
        "search" => cmd_search(args),
        "restore" => cmd_restore(args),
        "show" => cmd_show(args),
        "rewind" => cmd_rewind(args),
        "prune" => cmd_prune(args),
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
