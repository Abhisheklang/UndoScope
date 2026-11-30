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
  undoscope timeline [<path>] [--store <dir>] [--limit <n>]
  undoscope restore <path> --version <id> [--store <dir>]
  undoscope show <path> --version <id> [--store <dir>]
  undoscope stats [--store <dir>]

Paths are taken relative to the watched folder unless absolute.
Times are UTC.";

struct Args {
    store: Option<PathBuf>,
    version: Option<i64>,
    limit: i64,
    positional: Vec<String>,
}

fn parse_args(rest: &[String]) -> Result<Args, String> {
    let mut args = Args {
        store: None,
        version: None,
        limit: 30,
        positional: Vec::new(),
    };
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--store" => {
                i += 1;
                args.store = rest.get(i).map(PathBuf::from);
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
        "timeline" => cmd_timeline(args),
        "restore" => cmd_restore(args),
        "show" => cmd_show(args),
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
