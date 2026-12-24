//! "Did you mean": words are compared by which characters follow which.

/// Counts of character transitions in a word: `32 * from + to`, where letters
/// are 1..=26, digits 27 and everything else, begin and end included, 28.
/// Row 0 marks which characters occur.
pub struct Fingerprint([u8; 1024]);

impl Fingerprint {
    pub fn new(word: &[u8]) -> Self {
        let mut fingerprint = Self::empty();
        fingerprint.add(word);
        fingerprint
    }

    /// Of no word at all, to [`Fingerprint::add`] several to.
    pub fn empty() -> Self {
        Self([0; 1024])
    }

    /// Counts the transitions of one more word (`update_word_fingerprint`).
    pub fn add(&mut self, word: &[u8]) {
        let fp = &mut self.0;
        let mut from = 28;
        for &c in word {
            let to = match c.to_ascii_lowercase() {
                c @ b'a'..=b'z' => usize::from(c - b'a' + 1),
                b'0'..=b'9' => 27,
                _ => 28,
            };
            fp[to] = 1;
            fp[32 * from + to] = fp[32 * from + to].wrapping_add(1);
            from = to;
        }
        let end = 32 * from + 28;
        fp[end] = fp[end].wrapping_add(1);
    }

    pub fn distance(&self, other: &Self) -> usize {
        self.0
            .iter()
            .zip(&other.0)
            .map(|(&a, &b)| usize::from(a.abs_diff(b)))
            .sum()
    }
}

/// The candidate most similar to `word`, the first one on a tie, unless even
/// that one is too different from either word.
pub fn best_match<'a>(
    word: &[u8],
    candidates: impl IntoIterator<Item = &'a [u8]>,
) -> Option<&'a [u8]> {
    let wanted = Fingerprint::new(word);
    let mut best: Option<(usize, &[u8])> = None;
    for candidate in candidates {
        let distance = wanted.distance(&Fingerprint::new(candidate));
        if best.is_none_or(|(d, _)| distance < d) {
            best = Some((distance, candidate));
        }
    }
    best.filter(|&(d, c)| d <= 2 * word.len() && d <= 2 * c.len())
        .map(|(_, c)| c)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_the_closest() {
        let words: [&[u8]; 4] = [b"presetenv", b"resetenv", b"setenv", b"unsetenv"];
        assert_eq!(best_match(b"setnv", words), Some(&b"setenv"[..]));
        assert_eq!(best_match(b"zzzzzzzz", words), None);
        assert_eq!(best_match(b"", words), None);
    }
}
