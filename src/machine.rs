use std::fs;
use std::io;
use std::path::{Path, PathBuf};

// Whole-machine mode starts from a config file: one folder per line,
// blank lines and lines starting with # ignored. Nothing fancier,
// because the file is meant to be written by hand and read at a
// glance. Each folder gets the store it would get from a plain
// `watch` of that folder, under ~/.undoscope; the stores stay
// separate on purpose, so one folder's history can be pruned, paused
// or deleted without touching the others, and a damaged store costs
// one folder's history, not the whole machine's.
pub fn read_config(path: &Path) -> io::Result<Vec<PathBuf>> {
    let text = fs::read_to_string(path)?;
    let mut roots = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        roots.push(PathBuf::from(line));
    }
    if roots.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} lists no folders to watch", path.display()),
        ));
    }
    Ok(roots)
}
