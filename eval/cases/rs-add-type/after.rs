use similar::{ChangeTag, TextDiff};

// Line counts are all v0.1 needs from a diff. Returns None when either side
// is not plausible text, so binary versions just show no counts at all
// instead of garbage numbers.
const MAX_TEXT_BYTES: usize = 8 * 1024 * 1024;

pub struct ByteSize {
    pub bytes: i64,
}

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
