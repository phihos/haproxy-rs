//! One pass over a text which leaves out most expressions of a long list
//! before any is tried: those of whose literals none is in it. What is left is
//! matched one by one in the order of the list, so the first which matches is
//! the one it was.
//!
//! The pass is built by the first search of a list and stays until the list
//! has changed too much. Entries added since are always tried, those removed
//! are skipped.

use aho_corasick::{AhoCorasick, MatchKind};

use super::ordered::Ordered;
use super::parse::Listed;

/// A shorter list is matched as it is.
pub(super) const FEWEST: usize = 8;
/// Changes of a list which any pass outlasts.
const CHANGES: usize = 32;

#[derive(Debug)]
pub(super) struct Screen {
    /// `None` if too few of the expressions name literals.
    pass: Option<Pass>,
    /// The largest id which was there, and how many there were.
    last: u64,
    covered: usize,
}

#[derive(Debug)]
struct Pass {
    /// The ids of the expressions it was built from, in order: what is said of
    /// one is said by its place here.
    ids: Vec<u64>,
    literals: AhoCorasick,
    /// The expressions of literal `n` are
    /// `owners[starts[n]..starts[n + 1]]`.
    starts: Vec<u32>,
    owners: Vec<u32>,
    /// Those which have to be tried whatever the text is.
    always: Box<[u64]>,
}

impl Screen {
    pub(super) fn new(listed: &Ordered<Listed>) -> Screen {
        Screen {
            pass: Pass::new(listed),
            last: listed.iter().last().map_or(0, |(id, _)| id),
            covered: listed.len(),
        }
    }

    /// Whether it still serves after `changes` to the list, one of which gave
    /// the list the entry `id`.
    pub(super) fn serves(&self, changes: usize, added: Option<u64>) -> bool {
        changes <= CHANGES.max(self.covered / 8) && added.is_none_or(|id| id > self.last)
    }

    /// The expressions of `listed` which may match `text`, in order.
    pub(super) fn candidates<'a>(
        &'a self,
        listed: &'a Ordered<Listed>,
        text: &[u8],
    ) -> Option<impl Iterator<Item = (u64, &'a Listed)>> {
        let pass = self.pass.as_ref()?;
        let marked = pass.marked(text);
        let old = marked
            .into_iter()
            .enumerate()
            .flat_map(move |(word, bits)| {
                std::iter::successors(Some(bits), |bits| Some(bits & bits.wrapping_sub(1)))
                    .take_while(|&bits| bits != 0)
                    .filter_map(move |bits| {
                        let id = *pass.ids.get(word * 64 + bits.trailing_zeros() as usize)?;
                        Some((id, listed.get(id)?))
                    })
            });
        let added = listed.starting_at(self.last.saturating_add(1));
        Some(old.chain(added))
    }
}

impl Pass {
    fn new(listed: &Ordered<Listed>) -> Option<Pass> {
        let mut ids = Vec::with_capacity(listed.len());
        let mut found: Vec<(Vec<u8>, u32)> = Vec::new();
        let mut always = vec![0u64; listed.len().div_ceil(64)];
        let mut named = 0;
        for (place, (id, pattern)) in (0u32..).zip(listed.iter()) {
            ids.push(id);
            let Listed::Regex(regex) = pattern else {
                return None;
            };
            match regex.required_literals() {
                Some(literals) => {
                    named += 1;
                    found.extend(literals.into_iter().map(|l| (l, place)));
                }
                None => {
                    set(&mut always, place);
                }
            }
        }
        // The pass costs a little: it is worth it where it leaves out enough.
        if named < FEWEST / 2 || named * 4 < listed.len() {
            return None;
        }
        found.sort_unstable();
        let mut distinct: Vec<&[u8]> = Vec::new();
        let mut starts = Vec::new();
        let mut owners = Vec::with_capacity(found.len());
        for (literal, place) in &found {
            if distinct.last() != Some(&literal.as_slice()) {
                distinct.push(literal);
                starts.push(u32::try_from(owners.len()).ok()?);
            }
            owners.push(*place);
        }
        starts.push(u32::try_from(owners.len()).ok()?);
        let literals = AhoCorasick::builder()
            .match_kind(MatchKind::Standard)
            .ascii_case_insensitive(true)
            .build(&distinct)
            .ok()?;
        Some(Pass {
            ids,
            literals,
            starts,
            owners,
            always: always.into_boxed_slice(),
        })
    }

    /// A bit for each expression to be tried. A byte of the text ends at most
    /// as many literals as the longest has bytes, and what a literal marks is
    /// marked once: the work is bounded whatever the text is.
    fn marked(&self, text: &[u8]) -> Vec<u64> {
        let mut marked = self.always.to_vec();
        let mut seen = vec![0u64; self.literals.patterns_len().div_ceil(64)];
        for found in self.literals.find_overlapping_iter(text) {
            let literal = found.pattern().as_u32();
            if set(&mut seen, literal) {
                let from = self.starts.get(literal as usize);
                let to = self.starts.get(literal as usize + 1);
                if let (Some(&from), Some(&to)) = (from, to) {
                    for &place in self
                        .owners
                        .get(from as usize..to as usize)
                        .unwrap_or_default()
                    {
                        set(&mut marked, place);
                    }
                }
            }
        }
        marked
    }
}

/// Sets bit `n`, and says whether it was clear.
fn set(bits: &mut [u64], n: u32) -> bool {
    let Some(word) = bits.get_mut(n as usize / 64) else {
        return false;
    };
    let bit = 1 << (n % 64);
    let clear = *word & bit == 0;
    *word |= bit;
    clear
}
