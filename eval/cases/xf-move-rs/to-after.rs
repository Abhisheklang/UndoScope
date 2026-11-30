use similar::{ChangeTag, TextDiff};

pub enum DiffLine {
    Context(String),
    Added(String),
    Removed(String),
    Fold, // a run of unchanged lines, folded away
}

// A flat line-by-line rendering for the web UI: context, additions and
// removals in file order, with a little context kept around each change
// and long unchanged runs folded to a Fold marker.
// None when either side is not plausible text, same rule as line_counts.
pub fn unified(old: &[u8], new: &[u8]) -> Option<Vec<DiffLine>> {
    if old.len() > MAX_TEXT_BYTES || new.len() > MAX_TEXT_BYTES {
        return None;
    }
    let old = std::str::from_utf8(old).ok()?;
    let new = std::str::from_utf8(new).ok()?;
    let diff = TextDiff::from_lines(old, new);
    let all: Vec<DiffLine> = diff
        .iter_all_changes()
        .map(|c| {
            let text = c.value().trim_end_matches(['\n', '\r']).to_string();
            match c.tag() {
                ChangeTag::Insert => DiffLine::Added(text),
                ChangeTag::Delete => DiffLine::Removed(text),
                ChangeTag::Equal => DiffLine::Context(text),
            }
        })
        .collect();
    // Keep 3 lines of context around changes; fold the rest.
    const KEEP: usize = 3;
    let mut keep = vec![false; all.len()];
    for (i, line) in all.iter().enumerate() {
        if !matches!(line, DiffLine::Context(_)) {
            for j in i.saturating_sub(KEEP)..=(i + KEEP).min(all.len().saturating_sub(1)) {
                keep[j] = true;
            }
        }
    }
    let mut out = Vec::new();
    let mut folding = false;
    for (i, line) in all.into_iter().enumerate() {
        if keep[i] {
            out.push(line);
            folding = false;
        } else if !folding {
            out.push(DiffLine::Fold);
            folding = true;
        }
    }
    Some(out)
}

// Line counts are all v0.1 needs from a diff. Returns None when either side
// is not plausible text, so binary versions just show no counts at all
// instead of garbage numbers.
const MAX_TEXT_BYTES: usize = 8 * 1024 * 1024;

pub fn line_counts(old: &[u8], new: &[u8]) -> Option<(i64, i64)> {
    if old.len() > MAX_TEXT_BYTES || new.len() > MAX_TEXT_BYTES {
        return None;
    }
    let old = std::str::from_utf8(old).ok()?;
    let new = std::str::from_utf8(new).ok()?;
    let diff = TextDiff::from_lines(old, new);
    let mut added = 0i64;
    let mut removed = 0i64;
    for change in diff.iter_all_changes() {
        match change.tag() {
            ChangeTag::Insert => added += 1,
            ChangeTag::Delete => removed += 1,
            ChangeTag::Equal => {}
        }
    }
    Some((added, removed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_added_and_removed_lines() {
        let (a, r) = line_counts(b"one\ntwo\nthree\n", b"one\ntwo\nthree\nfour\n").unwrap();
        assert_eq!((a, r), (1, 0));
        let (a, r) = line_counts(b"one\ntwo\nthree\n", b"one\nthree\n").unwrap();
        assert_eq!((a, r), (0, 1));
    }

    #[test]
    fn binary_is_not_diffed() {
        assert!(line_counts(&[0xff, 0x00, 0x01], &[0xff, 0x00, 0x02]).is_none());
    }
}

pub fn human_bytes(n: i64) -> String {
    let n = n.max(0) as f64;
    if n < 1024.0 {
        format!("{} B", n as i64)
    } else if n < 1024.0 * 1024.0 {
        format!("{:.1} KB", n / 1024.0)
    } else if n < 1024.0 * 1024.0 * 1024.0 {
        format!("{:.1} MB", n / (1024.0 * 1024.0))
    } else {
        format!("{:.2} GB", n / (1024.0 * 1024.0 * 1024.0))
    }
}
