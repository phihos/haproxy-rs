//! Which of many literals are in a text, letters in either case: a trie which
//! is entered at each place of the text whose two bytes begin one. A place
//! costs no more than the length of the longest literal, and building it costs
//! little enough to do it again when a list has changed.

use std::collections::VecDeque;

#[derive(Debug, Clone, Copy)]
struct Node {
    byte: u8,
    /// The literal which ends here, or [`NONE`].
    literal: u32,
    /// The children are next to each other, in the order of their bytes.
    first: u32,
    count: u16,
}

const NONE: u32 = u32::MAX;

#[derive(Debug)]
pub(super) struct Finder {
    nodes: Box<[Node]>,
    /// A bit for the first two bytes of each literal, by a hash of them.
    pairs: Box<[u64]>,
}

/// The place of the bit of two bytes in a table of `words`.
fn pair(a: u8, b: u8, words: usize) -> (usize, u64) {
    let hash = (u32::from(a) << 8 | u32::from(b)).wrapping_mul(0x9e37_79b1) >> 16;
    let bit = hash as usize & (words * 64 - 1);
    (bit / 64, 1 << (bit % 64))
}

impl Finder {
    /// `literals` are in lower case, sorted, each once and none shorter than
    /// two bytes. `find` names them by their places.
    pub(super) fn new(literals: &[&[u8]]) -> Option<Finder> {
        let root = Node {
            byte: 0,
            literal: NONE,
            first: 0,
            count: 0,
        };
        let mut nodes = vec![root];
        let words = (literals.len() / 4).next_power_of_two().clamp(8, 1024);
        let mut pairs = vec![0u64; words];
        for literal in literals {
            if let [a, b, ..] = literal {
                let (word, bit) = pair(*a, *b, words);
                *pairs.get_mut(word)? |= bit;
            }
        }
        // A node, the literals which go through it and how far in they are.
        let mut open = VecDeque::from([(0, 0, literals.len(), 0)]);
        while let Some((node, mut from, to, depth)) = open.pop_front() {
            if literals.get(from).is_some_and(|l| l.len() == depth) {
                nodes.get_mut(node)?.literal = u32::try_from(from).ok()?;
                from += 1;
            }
            let first = u32::try_from(nodes.len()).ok()?;
            let mut count = 0;
            while from < to {
                let byte = *literals.get(from)?.get(depth)?;
                let same = literals.get(from..to)?;
                let end = from + same.partition_point(|l| l.get(depth) == Some(&byte));
                open.push_back((nodes.len(), from, end, depth + 1));
                nodes.push(Node { byte, ..root });
                count += 1;
                from = end;
            }
            let node = nodes.get_mut(node)?;
            node.first = first;
            node.count = count;
        }
        Some(Finder {
            nodes: nodes.into_boxed_slice(),
            pairs: pairs.into_boxed_slice(),
        })
    }

    fn child(&self, node: Node, byte: u8) -> Option<Node> {
        let from = node.first as usize;
        let children = self.nodes.get(from..from + usize::from(node.count))?;
        let at = children.binary_search_by_key(&byte, |n| n.byte).ok()?;
        children.get(at).copied()
    }

    /// Calls `found` for every literal at every place of `text`.
    pub(super) fn find(&self, text: &[u8], mut found: impl FnMut(u32)) {
        let Some(&root) = self.nodes.first() else {
            return;
        };
        for (at, two) in text.windows(2).enumerate() {
            let [a, b] = two else { continue };
            let (a, b) = (a.to_ascii_lowercase(), b.to_ascii_lowercase());
            let (word, bit) = pair(a, b, self.pairs.len());
            if self.pairs.get(word).is_none_or(|w| w & bit == 0) {
                continue;
            }
            let mut node = self.child(root, a);
            let mut rest = text.iter().skip(at + 1);
            while let Some(here) = node {
                if here.literal != NONE {
                    found(here.literal);
                }
                if here.count == 0 {
                    break;
                }
                node = rest
                    .next()
                    .and_then(|c| self.child(here, c.to_ascii_lowercase()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Finder;

    #[test]
    fn finds_what_every_place_compared_would() {
        let mut literals: Vec<&[u8]> = vec![
            b"ab", b"abc", b"bc", b"b\0", b"c/d", b"\xffa", b"aaaa", b"zz",
        ];
        literals.sort_unstable();
        let finder = Finder::new(&literals).expect("finder");
        let texts: [&[u8]; 7] = [
            b"",
            b"a",
            b"xABCx",
            b"b\0C/D",
            b"aaaaaa",
            b"\xffA\xff",
            b"z-z",
        ];
        for text in texts {
            let lower = text.to_ascii_lowercase();
            let mut got = Vec::new();
            finder.find(text, |n| got.push(n as usize));
            got.sort_unstable();
            got.dedup();
            let there = |l: &&[u8]| lower.windows(l.len()).any(|w| w == *l);
            let expected: Vec<usize> = (0..literals.len())
                .filter(|&n| there(&literals[n]))
                .collect();
            assert_eq!(got, expected, "{text:?}");
        }
    }
}
