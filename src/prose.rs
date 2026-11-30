use std::collections::{HashMap, HashSet, VecDeque};

use crate::semantic::{self, SemEvent};

// The prose engine: the same idea as the code engine, over the blocks
// of a document instead of syntax-tree items. A Markdown file splits
// into headings, paragraphs, list items and code blocks; a plain text
// file splits into paragraphs only. Changes come out as named events:
// a heading renamed, a paragraph edited, a section moved.
//
// Matching works the way the code engine's does. Blocks with identical
// text pair up exactly, and the ones whose order changed are moves.
// What is left pairs up by similarity: headings become renames,
// paragraphs and list items become edits. Code blocks pair up exactly
// or not at all; an unmatched code block gets no event, because there
// is no honest prose sentence for it, and the line diff still shows it.

const MAX_TEXT_BYTES: usize = 8 * 1024 * 1024;

// A heading rename can change most of the words ("Configuration
// options" to "Configuration settings" scores a third), so the bar is
// lower than for paragraphs, and a lone unmatched heading on each side
// at the same level also pairs, by position, at a middling confidence.
const HEADING_RENAME_MIN: f64 = 0.3;
const HEADING_POSITIONAL_CONFIDENCE: f64 = 0.6;
// A paragraph edit keeps most of its words. Below this the honest
// report is a removal plus an addition, not an edit.
const EDIT_MIN: f64 = 0.55;
const MOVE_CONFIDENCE: f64 = 0.9;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum BlockKind {
    Heading,
    Paragraph,
    ListItem,
    Code,
}

#[derive(Debug, Clone)]
struct Block {
    kind: BlockKind,
    level: u8, // heading level, 0 for everything else
    text: String,
    tokens: HashSet<String>,
}

fn make_block(kind: BlockKind, level: u8, raw: &str) -> Block {
    let text = semantic::normalize(raw);
    let tokens = semantic::tokens(&text.to_lowercase());
    Block {
        kind,
        level,
        text,
        tokens,
    }
}

pub fn is_prose(path: &str) -> bool {
    let ext = path.rsplit('.').next().unwrap_or("");
    matches!(ext, "md" | "markdown" | "txt")
}

fn is_markdown(path: &str) -> bool {
    let ext = path.rsplit('.').next().unwrap_or("");
    matches!(ext, "md" | "markdown")
}

// How a paragraph is named in an event: its opening, cut short. The
// whole paragraph would swamp the timeline.
fn excerpt(text: &str) -> String {
    if text.chars().count() > 60 {
        let cut: String = text.chars().take(57).collect();
        format!("{cut}...")
    } else {
        text.to_string()
    }
}

// An ATX heading: up to three leading spaces, one to six hashes, then a
// space or the end of the line. Returns the level and the text, with a
// closing run of hashes stripped.
fn heading(line: &str) -> Option<(u8, &str)> {
    let s = line.trim_start_matches(' ');
    if line.len() - s.len() > 3 {
        return None;
    }
    let hashes = s.chars().take_while(|&c| c == '#').count();
    if hashes == 0 || hashes > 6 {
        return None;
    }
    let rest = &s[hashes..];
    if !rest.is_empty() && !rest.starts_with([' ', '\t']) {
        return None;
    }
    let mut text = rest.trim();
    if text.ends_with('#') {
        let stripped = text.trim_end_matches('#');
        if stripped.ends_with([' ', '\t']) {
            text = stripped.trim_end();
        }
    }
    Some((hashes as u8, text))
}

// A list item marker: up to three leading spaces, then a bullet or a
// short number, then a space. Returns where the item's text starts.
fn list_marker(line: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i] == b' ' {
        i += 1;
    }
    if i > 3 || i >= bytes.len() {
        return None;
    }
    let content_after = |j: usize| -> Option<usize> {
        if j < bytes.len() && (bytes[j] == b' ' || bytes[j] == b'\t') {
            Some(j + 1)
        } else {
            None
        }
    };
    match bytes[i] {
        b'-' | b'*' | b'+' => content_after(i + 1),
        b'0'..=b'9' => {
            let mut j = i;
            while j < bytes.len() && bytes[j].is_ascii_digit() && j - i < 9 {
                j += 1;
            }
            if j < bytes.len() && (bytes[j] == b'.' || bytes[j] == b')') {
                content_after(j + 1)
            } else {
                None
            }
        }
        _ => None,
    }
}

// A fence opening: three or more backticks or tildes. Returns the fence
// character and its length; a closing fence is a run of the same
// character at least as long, with nothing after it.
fn fence_start(trimmed: &str) -> Option<(char, usize)> {
    let c = trimmed.chars().next()?;
    if c != '`' && c != '~' {
        return None;
    }
    let n = trimmed.chars().take_while(|&x| x == c).count();
    if n >= 3 {
        Some((c, n))
    } else {
        None
    }
}

fn fence_end(trimmed: &str, fence: (char, usize)) -> bool {
    let (c, n) = fence;
    let count = trimmed.chars().take_while(|&x| x == c).count();
    count >= n && trimmed[count..].trim().is_empty()
}

fn split_markdown(src: &str) -> Vec<Block> {
    let lines: Vec<&str> = src.lines().collect();
    let mut blocks = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();
        if trimmed.is_empty() {
            i += 1;
            continue;
        }
        if let Some(fence) = fence_start(trimmed) {
            let mut text = vec![line];
            i += 1;
            while i < lines.len() {
                text.push(lines[i]);
                let closes = fence_end(lines[i].trim(), fence);
                i += 1;
                if closes {
                    break;
                }
            }
            blocks.push(make_block(BlockKind::Code, 0, &text.join("\n")));
            continue;
        }
        if let Some((level, text)) = heading(line) {
            blocks.push(make_block(BlockKind::Heading, level, text));
            i += 1;
            continue;
        }
        if let Some(start) = list_marker(line) {
            let mut parts = vec![line[start..].trim().to_string()];
            i += 1;
            while i < lines.len() {
                let next = lines[i];
                if next.trim().is_empty()
                    || heading(next).is_some()
                    || fence_start(next.trim()).is_some()
                    || list_marker(next).is_some()
                {
                    break;
                }
                if next.starts_with([' ', '\t']) {
                    parts.push(next.trim().to_string());
                    i += 1;
                } else {
                    break;
                }
            }
            blocks.push(make_block(BlockKind::ListItem, 0, &parts.join(" ")));
            continue;
        }
        let mut text = vec![line];
        i += 1;
        while i < lines.len() {
            let next = lines[i];
            if next.trim().is_empty()
                || heading(next).is_some()
                || fence_start(next.trim()).is_some()
                || list_marker(next).is_some()
            {
                break;
            }
            text.push(next);
            i += 1;
        }
        blocks.push(make_block(BlockKind::Paragraph, 0, &text.join("\n")));
    }
    blocks
}

fn split_text(src: &str) -> Vec<Block> {
    let mut blocks = Vec::new();
    let mut cur: Vec<&str> = Vec::new();
    for line in src.lines() {
        if line.trim().is_empty() {
            if !cur.is_empty() {
                blocks.push(make_block(BlockKind::Paragraph, 0, &cur.join("\n")));
                cur.clear();
            }
        } else {
            cur.push(line);
        }
    }
    if !cur.is_empty() {
        blocks.push(make_block(BlockKind::Paragraph, 0, &cur.join("\n")));
    }
    blocks
}

type Key = (BlockKind, u8, String);

fn key(b: &Block) -> Key {
    (b.kind, b.level, b.text.clone())
}

fn compare(old: Vec<Block>, new: Vec<Block>) -> Vec<SemEvent> {
    // Pair identical blocks up, in order, the way the code engine pairs
    // items by name: duplicates pair first with first, second with
    // second, so repeated boilerplate does not cross-match.
    let mut new_by_key: HashMap<Key, VecDeque<usize>> = HashMap::new();
    for (j, b) in new.iter().enumerate() {
        new_by_key.entry(key(b)).or_default().push_back(j);
    }
    let mut old_match: Vec<Option<usize>> = vec![None; old.len()];
    let mut new_match: Vec<Option<usize>> = vec![None; new.len()];
    for (i, b) in old.iter().enumerate() {
        if let Some(j) = new_by_key.get_mut(&key(b)).and_then(|q| q.pop_front()) {
            old_match[i] = Some(j);
            new_match[j] = Some(i);
        }
    }

    // What is left pairs by similarity, best scores first: headings as
    // renames, paragraphs and list items as edits.
    let mut paired_old: HashSet<usize> = HashSet::new();
    let mut paired_new: HashSet<usize> = HashSet::new();
    let mut renames: HashMap<usize, (usize, f64)> = HashMap::new();
    let mut edits: HashMap<usize, (usize, f64)> = HashMap::new();

    let mut head_scores: Vec<(f64, usize, usize)> = Vec::new();
    for (i, b) in old.iter().enumerate() {
        if b.kind != BlockKind::Heading || old_match[i].is_some() {
            continue;
        }
        for (j, nb) in new.iter().enumerate() {
            if nb.kind != BlockKind::Heading || new_match[j].is_some() || nb.level != b.level {
                continue;
            }
            let s = semantic::jaccard(&b.tokens, &nb.tokens);
            if s >= HEADING_RENAME_MIN {
                head_scores.push((s, i, j));
            }
        }
    }
    head_scores.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
    for (s, i, j) in head_scores {
        if paired_old.contains(&i) || paired_new.contains(&j) {
            continue;
        }
        paired_old.insert(i);
        paired_new.insert(j);
        renames.insert(i, (j, s));
    }
    // A lone unmatched heading on each side at the same level is a
    // rename by position, even when every word changed.
    let lone_old: Vec<usize> = old
        .iter()
        .enumerate()
        .filter(|(i, b)| {
            b.kind == BlockKind::Heading && old_match[*i].is_none() && !paired_old.contains(i)
        })
        .map(|(i, _)| i)
        .collect();
    let lone_new: Vec<usize> = new
        .iter()
        .enumerate()
        .filter(|(j, b)| {
            b.kind == BlockKind::Heading && new_match[*j].is_none() && !paired_new.contains(j)
        })
        .map(|(j, _)| j)
        .collect();
    if lone_old.len() == 1 && lone_new.len() == 1 {
        let (i, j) = (lone_old[0], lone_new[0]);
        if old[i].level == new[j].level {
            paired_old.insert(i);
            paired_new.insert(j);
            renames.insert(i, (j, HEADING_POSITIONAL_CONFIDENCE));
        }
    }

    let mut edit_scores: Vec<(f64, usize, usize)> = Vec::new();
    for (i, b) in old.iter().enumerate() {
        if !matches!(b.kind, BlockKind::Paragraph | BlockKind::ListItem)
            || old_match[i].is_some()
            || paired_old.contains(&i)
        {
            continue;
        }
        for (j, nb) in new.iter().enumerate() {
            if nb.kind != b.kind || new_match[j].is_some() || paired_new.contains(&j) {
                continue;
            }
            let s = semantic::jaccard(&b.tokens, &nb.tokens);
            if s >= EDIT_MIN {
                edit_scores.push((s, i, j));
            }
        }
    }
    edit_scores.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
    for (s, i, j) in edit_scores {
        if paired_old.contains(&i) || paired_new.contains(&j) {
            continue;
        }
        paired_old.insert(i);
        paired_new.insert(j);
        edits.insert(i, (j, s));
    }

    // Moves: identical blocks whose order among the survivors changed.
    // Same LIS approach as the code engine.
    let mut pairs: Vec<(usize, usize)> = old_match
        .iter()
        .enumerate()
        .filter_map(|(i, m)| m.map(|j| (i, j)))
        .collect();
    pairs.sort_by_key(|&(_, j)| j);
    let seq: Vec<usize> = pairs.iter().map(|&(i, _)| i).collect();
    let in_lis = semantic::longest_increasing_subsequence(&seq);
    let mut moved: HashSet<usize> = HashSet::new();
    for (k, &(i, _)) in pairs.iter().enumerate() {
        if !in_lis[k] {
            moved.insert(i);
        }
    }

    // Section bookkeeping for the ride-along rule: when a section
    // moves, the paragraphs inside it are not separate moves. A moved
    // paragraph rode along if its old section's heading also moved and
    // the paragraph landed inside that heading's new section.
    let heading_before_old: Vec<Option<usize>> = {
        let mut out = Vec::with_capacity(old.len());
        let mut cur = None;
        for (i, b) in old.iter().enumerate() {
            out.push(cur);
            if b.kind == BlockKind::Heading {
                cur = Some(i);
            }
        }
        out
    };
    let heading_before_new: Vec<Option<usize>> = {
        let mut out = Vec::with_capacity(new.len());
        let mut cur = None;
        for (j, b) in new.iter().enumerate() {
            out.push(cur);
            if b.kind == BlockKind::Heading {
                cur = Some(j);
            }
        }
        out
    };
    let counterpart = |old_head: usize| -> Option<usize> {
        old_match[old_head].or_else(|| renames.get(&old_head).map(|&(j, _)| j))
    };
    let rode_along = |i: usize, j: usize| -> bool {
        let Some(ho) = heading_before_old[i] else {
            return false;
        };
        if !moved.contains(&ho) {
            return false;
        }
        counterpart(ho) == heading_before_new[j]
    };

    let mut events = Vec::new();
    for (i, b) in old.iter().enumerate() {
        if let Some(j) = old_match[i] {
            if moved.contains(&i) {
                match b.kind {
                    BlockKind::Heading => events.push(SemEvent::detected(
                        "section-moved",
                        &b.text,
                        "",
                        MOVE_CONFIDENCE,
                    )),
                    BlockKind::Paragraph | BlockKind::ListItem => {
                        if !rode_along(i, j) {
                            events.push(SemEvent::detected(
                                "paragraph-moved",
                                &excerpt(&b.text),
                                "",
                                MOVE_CONFIDENCE,
                            ));
                        }
                    }
                    BlockKind::Code => {}
                }
            }
            continue;
        }
        if let Some(&(j, conf)) = renames.get(&i) {
            events.push(SemEvent::detected(
                "heading-renamed",
                &b.text,
                &format!("`{}`", new[j].text),
                conf,
            ));
            continue;
        }
        if let Some(&(j, conf)) = edits.get(&i) {
            events.push(SemEvent::detected(
                "paragraph-edited",
                &excerpt(&b.text),
                &excerpt(&new[j].text),
                conf,
            ));
            continue;
        }
        match b.kind {
            BlockKind::Heading => events.push(SemEvent::plain("heading-removed", &b.text)),
            BlockKind::Paragraph | BlockKind::ListItem => {
                events.push(SemEvent::plain("paragraph-removed", &excerpt(&b.text)))
            }
            BlockKind::Code => {}
        }
    }
    for (j, b) in new.iter().enumerate() {
        if new_match[j].is_some() || paired_new.contains(&j) {
            continue;
        }
        match b.kind {
            BlockKind::Heading => events.push(SemEvent::plain("heading-added", &b.text)),
            BlockKind::Paragraph | BlockKind::ListItem => {
                events.push(SemEvent::plain("paragraph-added", &excerpt(&b.text)))
            }
            BlockKind::Code => {}
        }
    }
    events
}

// Compares two versions of a Markdown or plain text file. Returns an
// empty list for anything else, and for content that is not UTF-8 text:
// a document this cannot split into blocks keeps its line diff.
pub fn analyze_prose(path: &str, old: &[u8], new: &[u8]) -> Vec<SemEvent> {
    if !is_prose(path) || old.len() > MAX_TEXT_BYTES || new.len() > MAX_TEXT_BYTES {
        return Vec::new();
    }
    let (Ok(old_src), Ok(new_src)) = (std::str::from_utf8(old), std::str::from_utf8(new)) else {
        return Vec::new();
    };
    let (old_blocks, new_blocks) = if is_markdown(path) {
        (split_markdown(old_src), split_markdown(new_src))
    } else {
        (split_text(old_src), split_text(new_src))
    };
    compare(old_blocks, new_blocks)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(evs: &[SemEvent]) -> Vec<&str> {
        evs.iter().map(|e| e.kind.as_str()).collect()
    }

    #[test]
    fn heading_rename_by_similarity() {
        let old = "# Guide\n\n## Configuration options\n\nSet the port.\n";
        let new = "# Guide\n\n## Configuration settings\n\nSet the port.\n";
        let evs = analyze_prose("a.md", old.as_bytes(), new.as_bytes());
        assert_eq!(kinds(&evs), vec!["heading-renamed"]);
        assert_eq!(evs[0].subject, "Configuration options");
        assert!(evs[0].detail.contains("Configuration settings"));
    }

    #[test]
    fn heading_rename_by_position_when_words_all_change() {
        let old = "# Guide\n\nSome text.\n\n## Roadmap\n\n- one\n";
        let new = "# Guide\n\nSome text.\n\n## Plans\n\n- one\n";
        let evs = analyze_prose("a.md", old.as_bytes(), new.as_bytes());
        assert_eq!(kinds(&evs), vec!["heading-renamed"]);
        assert_eq!(evs[0].subject, "Roadmap");
    }

    #[test]
    fn paragraph_edit_is_not_a_delete_plus_add() {
        let old = "The watcher checks the folder every second and records each change it sees.\n";
        let new = "The watcher checks the folder every second and records every change it sees.\n";
        let evs = analyze_prose("a.txt", old.as_bytes(), new.as_bytes());
        assert_eq!(kinds(&evs), vec!["paragraph-edited"]);
    }

    #[test]
    fn paragraph_rewrite_is_a_delete_plus_add() {
        let old = "The watcher checks the folder every second and records each change it sees in the store.\n";
        let new = "Cooking rice takes twenty minutes once the water boils, and resting it matters.\n";
        let evs = analyze_prose("a.txt", old.as_bytes(), new.as_bytes());
        assert_eq!(kinds(&evs), vec!["paragraph-removed", "paragraph-added"]);
    }

    #[test]
    fn section_move_reports_the_section_not_each_paragraph() {
        let old = "# Doc\n\n## Alpha\n\nFirst section text lives here now.\n\n## Beta\n\nSecond section text.\n\nMore beta text.\n";
        let new = "# Doc\n\n## Beta\n\nSecond section text.\n\nMore beta text.\n\n## Alpha\n\nFirst section text lives here now.\n";
        let evs = analyze_prose("a.md", old.as_bytes(), new.as_bytes());
        assert_eq!(kinds(&evs), vec!["section-moved"]);
        assert_eq!(evs[0].subject, "Alpha");
    }

    #[test]
    fn paragraph_move_between_sections() {
        let old = "# Doc\n\n## Alpha\n\nA wandering paragraph about caching.\n\nFiller stays put in alpha.\n\n## Beta\n\nBeta text.\n";
        let new = "# Doc\n\n## Alpha\n\nFiller stays put in alpha.\n\n## Beta\n\nBeta text.\n\nA wandering paragraph about caching.\n";
        let evs = analyze_prose("a.md", old.as_bytes(), new.as_bytes());
        assert_eq!(kinds(&evs), vec!["paragraph-moved"]);
    }

    #[test]
    fn list_item_add_and_edit() {
        let old = "# Doc\n\n- apples are red\n- bananas are yellow\n";
        let new = "# Doc\n\n- apples are red\n- bananas are quite yellow\n- cherries are dark\n";
        let evs = analyze_prose("a.md", old.as_bytes(), new.as_bytes());
        assert!(evs.iter().any(|e| e.kind == "paragraph-edited"));
        assert!(evs.iter().any(|e| e.kind == "paragraph-added"));
    }

    #[test]
    fn code_block_change_gets_no_event() {
        let old = "# Doc\n\n```sh\nrun --fast\n```\n\nText.\n";
        let new = "# Doc\n\n```sh\nrun --slow\n```\n\nText.\n";
        let evs = analyze_prose("a.md", old.as_bytes(), new.as_bytes());
        assert!(evs.is_empty());
    }

    #[test]
    fn not_prose_and_not_text_get_nothing() {
        assert!(analyze_prose("a.rs", b"x", b"y").is_empty());
        assert!(analyze_prose("a.md", &[0xff, 0x00], b"y").is_empty());
    }
}
