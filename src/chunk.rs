// Content-defined chunking. A file's content is cut into pieces whose
// boundaries depend on the bytes themselves, not on fixed offsets, so
// inserting a paragraph near the top shifts only the chunks around the
// edit and leaves the rest of the file's chunks untouched. That is
// what makes chunk-level dedup work: a new version of a large file
// stores only the chunks that actually changed.
//
// The rolling hash is a gear hash: h = 2h + GEAR[byte]. Two details
// of the cut rule were each found the hard way, by measuring:
//
// - The cut reads the TOP bits of the hash, not the low ones. Bit k
//   of a gear hash depends on up to k bytes of history, so the low
//   bits see only the last few bytes, and on repetitive content
//   (numbered log lines) those bits can cycle for tens of kilobytes
//   without ever matching: the chunks run to the cap. The top bits
//   see the full 64 byte window the hash remembers. (A buzhash-style
//   rotation was tried too: it cuts repetitive content well, but its
//   bits never age out, so the hash depends on where the chunk
//   started and an edit desynchronises every chunk after it. The
//   gear hash forgets bytes older than 64, which is exactly what
//   lets the boundaries resynchronise after an edit.)
// - The rule is normalized, in the FastCDC sense: below the target
//   size the mask is strict (the top 15 bits all set), so small
//   chunks are pushed up toward the target; above it the mask is
//   loose (the top 11 bits), so the long tail is pulled in. MAX
//   forces a cut regardless. The average chunk lands around 10 KB.
//
// One honest limit: content that is perfectly periodic with a short
// period (the same sentence repeated verbatim for megabytes) can
// still run to MAX between cuts, because its window takes only a
// handful of distinct values and none may match. Real repetitive
// files carry counters, timestamps or varying lengths and cut
// normally; the tests cover both shapes.

pub const MIN: usize = 2 * 1024;
pub const AVG: usize = 8 * 1024;
pub const MAX: usize = 64 * 1024;

// A fixed table of random-looking per-byte values. Built from a small
// LCG at compile time so there is no data file and no runtime cost,
// and so the cuts are identical on every platform and every run.
const GEAR: [u64; 256] = build_gear();

const fn build_gear() -> [u64; 256] {
    let mut table = [0u64; 256];
    let mut state: u64 = 0x9E3779B97F4A7C15;
    let mut i = 0;
    while i < 256 {
        // Knuth's MMIX LCG constants.
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        table[i] = state >> 11;
        i += 1;
    }
    table
}

// The boundaries of `bytes` as slices. Concatenating the result gives
// the input back, always; an empty input gives no chunks at all.
pub fn split(bytes: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut hash: u64 = 0;
    for (i, &b) in bytes.iter().enumerate() {
        hash = (hash << 1).wrapping_add(GEAR[b as usize]);
        let len = i + 1 - start;
        let cut = len >= MAX
            || (len >= MIN && len < AVG && hash >> 49 == 0x7FFF)
            || (len >= AVG && hash >> 53 == 0x7FF);
        if cut {
            out.push(&bytes[start..=i]);
            start = i + 1;
            hash = 0;
        }
    }
    if start < bytes.len() {
        out.push(&bytes[start..]);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(n: usize) -> Vec<u8> {
        // Deterministic bytes with enough structure to cut on.
        let mut v = Vec::with_capacity(n);
        let mut x: u64 = 42;
        for _ in 0..n {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
            v.push((x >> 33) as u8);
        }
        v
    }

    #[test]
    fn chunks_reassemble_and_respect_bounds() {
        let data = sample(300_000);
        let parts = split(&data);
        assert!(parts.len() > 4, "expected several chunks, got {}", parts.len());
        let mut joined = Vec::new();
        for (i, p) in parts.iter().enumerate() {
            assert!(p.len() <= MAX);
            if i + 1 < parts.len() {
                assert!(p.len() >= MIN, "only the last chunk may be short");
            }
            joined.extend_from_slice(p);
        }
        assert_eq!(joined, data);
    }

    #[test]
    fn small_and_empty_inputs() {
        assert!(split(b"").is_empty());
        assert_eq!(split(b"abc"), vec![&b"abc"[..]]);
        let exact = sample(MIN - 1);
        assert_eq!(split(&exact).len(), 1);
    }

    #[test]
    fn repetitive_content_still_cuts() {
        // Numbered, near-identical lines: the shape of logs and
        // generated text. A first version of this chunker read the
        // hash's low bits for its cut, and those bits cycle on
        // repetitive bytes: this input came out as a handful of
        // chunks near the maximum size. Reading the top bits is what
        // keeps the cuts coming; this test is here so that cannot
        // regress quietly.
        let mut text = Vec::new();
        for i in 0..6000 {
            text.extend_from_slice(
                format!("line {i:06} the quick brown fox jumps over the lazy dog\n").as_bytes(),
            );
        }
        let parts = split(&text);
        assert!(
            parts.len() > 20,
            "6000 repetitive lines made only {} chunks",
            parts.len()
        );
        let longest = parts.iter().map(|p| p.len()).max().unwrap();
        assert!(longest < 32 * 1024, "a chunk ran to {longest} bytes");
    }

    #[test]
    fn an_edit_only_moves_nearby_boundaries() {
        // The property the store relies on: insert a byte near the
        // front of a large input and most chunks survive unchanged.
        let data = sample(200_000);
        let before: Vec<String> = split(&data)
            .iter()
            .map(|c| blake3::hash(c).to_hex().to_string())
            .collect();
        let mut edited = data.clone();
        edited.insert(100, 0xEE);
        let after: Vec<String> = split(&edited)
            .iter()
            .map(|c| blake3::hash(c).to_hex().to_string())
            .collect();
        let kept = after.iter().filter(|h| before.contains(h)).count();
        assert!(
            kept * 2 > before.len(),
            "only {kept} of {} chunks survived a one-byte insert",
            before.len()
        );
    }
}
