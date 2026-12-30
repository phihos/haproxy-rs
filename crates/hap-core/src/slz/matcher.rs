//! Finding earlier occurrences of the input.

/// Bytes a reference covers at least, and the word that is hashed.
pub(super) const WORD: usize = 4;

/// The longest reference deflate can express.
pub(super) const MAX_MATCH: usize = 258;

/// How far back a reference may point.
pub(super) const WINDOW: usize = 32768;

#[inline]
pub(super) fn read_word(input: &[u8], pos: usize) -> u32 {
    let mut word = [0; WORD];
    word.copy_from_slice(&input[pos..pos + WORD]);
    u32::from_le_bytes(word)
}

// C: slz_hash_bits, with HAVE_FAST_MULT and fewer than 14 bits
#[inline]
pub(super) fn hash<const BITS: u32>(word: u32) -> usize {
    (word.wrapping_mul(0x001a_f42f) >> (32 - BITS)) as usize
}

/// The number of equal bytes at the start of two slices of the same length.
// C: memmatch
#[inline]
pub(super) fn common_prefix(a: &[u8], b: &[u8]) -> usize {
    debug_assert_eq!(a.len(), b.len());
    // Past the first word, which ends most matches, a long one is walked a vector at a time.
    let mut at = 0;
    if let (Some(x), Some(y)) = (a.first_chunk::<8>(), b.first_chunk::<8>()) {
        let diff = u64::from_le_bytes(*x) ^ u64::from_le_bytes(*y);
        if diff != 0 {
            return (diff.trailing_zeros() / 8) as usize;
        }
        let (blocks_a, _) = a[8..].as_chunks::<32>();
        let (blocks_b, _) = b[8..].as_chunks::<32>();
        let same = blocks_a.iter().zip(blocks_b).take_while(|(x, y)| x == y);
        at = 8 + same.count() * 32;
    }
    let (words_a, tail_a) = a[at..].as_chunks::<8>();
    let (words_b, tail_b) = b[at..].as_chunks::<8>();
    for (i, (x, y)) in words_a.iter().zip(words_b).enumerate() {
        let diff = u64::from_le_bytes(*x) ^ u64::from_le_bytes(*y);
        if diff != 0 {
            return at + i * 8 + (diff.trailing_zeros() / 8) as usize;
        }
    }
    let same = tail_a.iter().zip(tail_b).take_while(|(x, y)| x == y);
    at + words_a.len() * 8 + same.count()
}

/// The number of equal bytes at the end of two slices, up to `max`, which
/// neither may be shorter than.
// C: backward_match
#[inline]
pub(super) fn common_suffix(a: &[u8], b: &[u8], max: usize) -> usize {
    let a = &a[a.len() - max..];
    let b = &b[b.len() - max..];
    a.iter()
        .rev()
        .zip(b.iter().rev())
        .take_while(|(x, y)| x == y)
        .count()
}

/// Bits of the reference table of `Refs`.
const HASH_BITS: u32 = 13;

/// The last position of each hashed word within one call: the word in the
/// upper half, the position in the lower one.
pub(super) struct Refs([u64; 1 << HASH_BITS]);

impl Refs {
    /// Unused entries hold a position that is too far back from any other.
    // C: reset_refs
    #[inline]
    pub(super) fn new() -> Self {
        Self([0xfefe_fefe_fefe_fefe; 1 << HASH_BITS])
    }

    /// Records `word` at `pos` and returns where it was last seen, if that is
    /// within the window.
    #[inline]
    pub(super) fn replace(&mut self, word: u32, pos: usize) -> Option<usize> {
        let slot = &mut self.0[hash::<HASH_BITS>(word)];
        let old = *slot;
        *slot = (pos as u64).wrapping_add(u64::from(word) << 32);
        if (old >> 32) as u32 != word {
            return None;
        }
        let last = old as u32 as usize;
        (pos.wrapping_sub(last).wrapping_sub(1) < WINDOW).then_some(last)
    }

    /// Records the word at `pos` of `input`.
    // C: insert_ref
    #[inline]
    pub(super) fn insert(&mut self, input: &[u8], pos: usize) {
        let word = read_word(input, pos);
        self.0[hash::<HASH_BITS>(word)] = (pos as u64).wrapping_add(u64::from(word) << 32);
    }

    /// Indexes the last word of each 64-byte chunk skipped from `*pos` on, up
    /// to the first chunk whose word is already known. Returns false there.
    pub(super) fn probe_skipped(&mut self, input: &[u8], pos: &mut usize, chunks: usize) -> bool {
        for _ in 0..chunks {
            let word = read_word(input, *pos + 60);
            let slot = &mut self.0[hash::<HASH_BITS>(word)];
            let old = *slot;
            let known = (*pos + 59).wrapping_sub(old as u32 as usize) < WINDOW;
            if (old >> 32) as u32 == word && known {
                return false;
            }
            *slot = ((*pos + 60) as u64).wrapping_add(u64::from(word) << 32);
            *pos += 64;
        }
        true
    }
}
