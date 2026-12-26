use std::fs;
use std::io;
use std::path::{Path, PathBuf};

// Whole-machine mode starts from a config file: one folder per line,
// blank lines and lines starting with # ignored, and a trailing
// comment after a space and # ignored too. A leading ~/ expands to
// the home folder, and a relative path resolves against the folder
// holding the config file, not the working directory the command
// happened to be launched from. Nothing fancier, because the file
// is meant to be written by hand and read at a glance. Each folder
// gets the store it would get from a plain `watch` of that folder;
// the stores stay separate on purpose, so one folder's history can
// be pruned, paused or deleted without touching the others, and a
// damaged store costs one folder's history, not the whole machine's.
pub fn read_config(path: &Path) -> io::Result<Vec<PathBuf>> {
    let text = fs::read_to_string(path)?;
    let base = path
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    let mut roots: Vec<PathBuf> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = match line.find(" #") {
            Some(i) => line[..i].trim_end(),
            None => line,
        };
        if line.is_empty() {
            continue;
        }
        let expanded = expand_home(line);
        let root = if expanded.is_absolute() {
            expanded
        } else {
            base.join(expanded)
        };
        if !roots.contains(&root) {
            roots.push(root);
        }
    }
    if roots.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} lists no folders to watch", path.display()),
        ));
    }
    Ok(roots)
}

fn expand_home(line: &str) -> PathBuf {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    if let Some(home) = home {
        if line == "~" {
            return home;
        }
        if let Some(rest) = line.strip_prefix("~/").or_else(|| line.strip_prefix("~\\")) {
            return home.join(rest);
        }
    }
    PathBuf::from(line)
}
