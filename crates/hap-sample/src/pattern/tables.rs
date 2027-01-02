//! The patterns of one generation arranged for one way of matching.
//! C: pattern.c: pat_idx_*, pat_match_*

use std::collections::{BTreeMap, BTreeSet, HashMap, btree_map, hash_map};
use std::net::{Ipv4Addr, Ipv6Addr};

use hap_core::ip;
use hap_http::method::Method;

use super::cache::{self, Ticket};
use super::ordered::{Ids, Ordered};
use super::parse::{Listed, Parsed, Shape, Slot, Value};
use super::screen::{self, Screen};
use super::{Entry, IndexKind, Match, Retired, Text};
use crate::sample::Data;

/// Up to this many keys are compared one by one.
const FEW_KEYS: usize = 4;

#[derive(Debug, Default)]
pub(super) struct Tables {
    pub(super) entries: Ordered<Slot>,
    /// The patterns matched one by one, in order.
    pub(super) listed: Ordered<Listed>,
    /// What leaves out expressions of a long list, built by who loads or
    /// changes it, and how often the list has changed since.
    screen: Option<Box<Screen>>,
    changes: usize,
    /// Whole strings and prefixes, the ids of each in order.
    keys: HashMap<Text, Ids>,
    /// How many keys there are of each length.
    prefix_lengths: BTreeMap<usize, usize>,
    /// Networks by prefix length, masked address and id.
    v4: BTreeSet<(u8, u32, u64)>,
    v6: BTreeSet<(u8, u128, u64)>,
    /// How many networks there are of each prefix length: only those lengths
    /// are looked up.
    lengths4: BTreeMap<u8, usize>,
    lengths6: BTreeMap<u8, usize>,
}

fn one_less<K: Ord>(counts: &mut BTreeMap<K, usize>, key: K) {
    if let btree_map::Entry::Occupied(mut count) = counts.entry(key) {
        *count.get_mut() -= 1;
        if *count.get() == 0 {
            count.remove();
        }
    }
}

pub(super) fn mask4(len: u8) -> u32 {
    u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0)
}

pub(super) fn mask6(len: u8) -> u128 {
    u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0)
}

impl Tables {
    /// Room for the keys of `count` entries, so that loading a large file does
    /// not rearrange them again and again.
    pub(super) fn reserve(&mut self, kind: IndexKind, count: usize) {
        if matches!(kind.method, Match::Str | Match::Beg) {
            self.keys.reserve(count);
        }
    }

    pub(super) fn insert(&mut self, id: u64, parsed: Parsed) {
        match &parsed.slot.shape {
            Shape::Nothing | Shape::Listed => {}
            Shape::Key(key) => match self.keys.entry(key.clone()) {
                hash_map::Entry::Occupied(found) => found.into_mut().insert(id),
                hash_map::Entry::Vacant(place) => {
                    place.insert(Ids::One(id));
                    *self.prefix_lengths.entry(key.len()).or_default() += 1;
                }
            },
            Shape::V4(len, addr) => {
                if self.v4.insert((*len, *addr, id)) {
                    *self.lengths4.entry(*len).or_default() += 1;
                }
            }
            Shape::V6(len, addr) => {
                if self.v6.insert((*len, u128::from(*addr), id)) {
                    *self.lengths6.entry(*len).or_default() += 1;
                }
            }
        }
        if let Some(listed) = parsed.listed {
            self.listed.insert(id, listed);
            self.changed(Some(id));
        }
        self.entries.insert(id, parsed.slot);
    }

    pub(super) fn remove(&mut self, id: u64) {
        let Some(slot) = self.entries.remove(id) else {
            return;
        };
        match slot.shape {
            Shape::Nothing => {}
            Shape::Key(key) => {
                let Some(ids) = self.keys.get_mut(&key) else {
                    return;
                };
                if ids.remove(id) {
                    self.keys.remove(&key);
                    one_less(&mut self.prefix_lengths, key.len());
                }
            }
            Shape::V4(len, addr) => {
                if self.v4.remove(&(len, addr, id)) {
                    one_less(&mut self.lengths4, len);
                }
            }
            Shape::V6(len, addr) => {
                if self.v6.remove(&(len, u128::from(addr), id)) {
                    one_less(&mut self.lengths6, len);
                }
            }
            Shape::Listed => {
                self.listed.remove(id);
                self.changed(None);
            }
        }
    }

    /// The list got the entry `added`, or lost one.
    fn changed(&mut self, added: Option<u64>) {
        let Some(screen) = &self.screen else {
            return;
        };
        self.changes += 1;
        // One which would not find the new entry must not stay.
        if !added.is_none_or(|id| screen.finds_added(id)) {
            self.screen = None;
        }
    }

    #[cfg(test)]
    pub(super) fn screened(&self) -> (bool, usize) {
        (self.screen.is_some(), self.changes)
    }

    /// A screen for the list as it is, if it has none or `any` change, or one
    /// change too many, has come since it was built.
    pub(super) fn new_screen(&self, any: bool) -> Option<Box<Screen>> {
        let wanted = match &self.screen {
            _ if self.listed.len() < screen::FEWEST => false,
            None => true,
            Some(screen) => self.changes > 0 && (any || !screen.serves(self.changes)),
        };
        wanted.then(|| Box::new(Screen::new(&self.listed)))
    }

    /// Puts `screen`, which was built for the list as it is, in the place of
    /// the one there was, and hands that over.
    pub(super) fn set_screen(&mut self, screen: Box<Screen>) -> Option<Box<Screen>> {
        self.changes = 0;
        self.screen.replace(screen)
    }

    /// The first result of `found` for the expressions which may match `text`,
    /// in the order of the list.
    pub(super) fn first_expression<T>(
        &self,
        text: &[u8],
        mut found: impl FnMut(u64, &Listed) -> Option<T>,
    ) -> Option<T> {
        let screen = self.screen.as_ref();
        if let Some(mut candidates) = screen.and_then(|s| s.candidates(&self.listed, text)) {
            return candidates.find_map(|(id, pattern)| found(id, pattern));
        }
        self.listed
            .iter()
            .find_map(|(id, pattern)| found(id, pattern))
    }

    /// Hands over everything it holds, to be freed a part at a time.
    pub(super) fn retire(self, retired: &mut Retired) {
        retired.keep(self.entries.into_values().map(drop));
        retired.keep(self.keys.into_iter().map(drop));
        retired.keep(self.v4.into_iter().map(drop));
        retired.keep(self.v6.into_iter().map(drop));
        retired.keep(self.listed.into_values().map(drop));
    }

    /// Gives an entry another value.
    pub(super) fn set_data(&mut self, id: u64, data: Value) {
        if let Some(slot) = self.entries.get_mut(id) {
            slot.data = Some(data);
        }
    }

    /// The entry as it is given out.
    pub(super) fn entry(&self, id: u64) -> Option<Entry> {
        self.entries.get(id).map(|slot| Entry {
            key: slot.key.clone(),
            data: slot.data.as_ref().map(Value::data),
        })
    }

    fn first_key(&self, key: &[u8]) -> Option<u64> {
        // Comparing a few keys costs less than hashing the text once, and a
        // condition of many rules asks each for its one or two.
        if self.keys.len() <= FEW_KEYS {
            let (_, ids) = self.keys.iter().find(|(k, _)| &k[..] == key)?;
            return ids.first();
        }
        self.keys.get(key)?.first()
    }

    fn lookup4(&self, addr: Ipv4Addr) -> Option<u64> {
        let addr = u32::from(addr);
        self.lengths4.keys().rev().find_map(|&len| {
            let net = addr & mask4(len);
            let found = self.v4.range((len, net, 0)..=(len, net, u64::MAX)).next();
            found.map(|&(_, _, id)| id)
        })
    }

    fn lookup6(&self, addr: Ipv6Addr) -> Option<u64> {
        let addr = u128::from(addr);
        self.lengths6.keys().rev().find_map(|&len| {
            let net = addr & mask6(len);
            let found = self.v6.range((len, net, 0)..=(len, net, u64::MAX)).next();
            found.map(|&(_, _, id)| id)
        })
    }

    fn find_address(&self, value: &Data) -> Option<u64> {
        let v4 = match value {
            Data::Ipv4(a) => {
                if let Some(id) = self
                    .lookup4(*a)
                    .or_else(|| self.lookup6(ip::to_mapped6(*a)))
                {
                    return Some(id);
                }
                *a
            }
            Data::Ipv6(a) => {
                if let Some(id) = self.lookup6(*a) {
                    return Some(id);
                }
                let v4 = ip::embedded_ipv4(*a)?;
                if let Some(id) = self.lookup4(v4) {
                    return Some(id);
                }
                v4
            }
            _ => return None,
        };
        let addr = u32::from(v4);
        self.listed.iter().find_map(|(id, p)| match p {
            Listed::Net4(net, mask) if (addr ^ net) & mask == 0 => Some(id),
            _ => None,
        })
    }

    fn find_text(&self, kind: IndexKind, text: &[u8], ticket: Option<Ticket>) -> Option<u64> {
        let method = kind.method;
        if text.is_empty() && method != Match::Len {
            return None;
        }
        let indexed = match method {
            Match::Str => self.first_key(&kind.fold(text)),
            Match::Beg => {
                let text = kind.fold(text);
                self.prefix_lengths
                    .range(..=text.len())
                    .rev()
                    .find_map(|(&n, _)| self.first_key(&text[..n]))
            }
            _ => None,
        };
        if indexed.is_some() {
            return indexed;
        }
        match ticket {
            Some(ticket) => cache::recall(
                ticket,
                text,
                |id| self.entries.contains(id),
                || self.search(kind, text),
            ),
            None => self.search(kind, text),
        }
    }

    /// The first of the patterns matched one by one which matches `text`.
    fn search(&self, kind: IndexKind, text: &[u8]) -> Option<u64> {
        let method = kind.method;
        if method == Match::Reg {
            return self.first_expression(text, |id, pattern| {
                matches!(pattern, Listed::Regex(r) if r.is_match(text)).then_some(id)
            });
        }
        let equals = |a: &[u8], b: &[u8]| {
            if kind.flags.ignore_case {
                a.eq_ignore_ascii_case(b)
            } else {
                a == b
            }
        };
        self.listed.iter().find_map(|(id, pattern)| {
            let hit = match pattern {
                Listed::Range(low, high) => {
                    // C compares an unsigned length: a negative bound is huge.
                    let len = text.len() as u64;
                    low.is_none_or(|l| l as u64 <= len) && high.is_none_or(|h| len <= h as u64)
                }
                Listed::Text(p) => match method {
                    Match::Str => equals(p, text),
                    Match::Bin => **p == *text,
                    Match::Beg => text.get(..p.len()).is_some_and(|t| equals(p, t)),
                    Match::End => text
                        .len()
                        .checked_sub(p.len())
                        .is_some_and(|i| equals(p, &text[i..])),
                    Match::Sub => contains(text, p, kind.flags.ignore_case),
                    Match::Dir => has_word(text, p, b"/?", equals),
                    Match::Dom => has_word(text, p, b"/?.:", equals),
                    _ => false,
                },
                _ => false,
            };
            hit.then_some(id)
        })
    }

    pub(super) fn find(
        &self,
        kind: IndexKind,
        value: &Data,
        ticket: Option<Ticket>,
    ) -> Option<u64> {
        match kind.method {
            Match::Found | Match::Bool => None,
            Match::Int => {
                let v = value.sint();
                self.listed.iter().find_map(|(id, p)| match p {
                    Listed::Range(low, high)
                        if low.is_none_or(|l| l <= v) && high.is_none_or(|h| v <= h) =>
                    {
                        Some(id)
                    }
                    _ => None,
                })
            }
            Match::Ip => self.find_address(value),
            Match::Meth => {
                let Data::Meth(m) = value else { return None };
                self.listed.iter().find_map(|(id, p)| {
                    let Listed::Meth(p) = p else { return None };
                    let hit = if p.method != Method::Other {
                        m.method == p.method
                    } else if kind.flags.ignore_case {
                        p.other.eq_ignore_ascii_case(&m.other)
                    } else {
                        p.other == m.other
                    };
                    hit.then_some(id)
                })
            }
            _ => self.find_text(kind, value.bytes(), ticket),
        }
    }
}

/// Whether `pattern` is somewhere in `text`: the places of its first byte are
/// looked for, and only those compared.
fn contains(text: &[u8], pattern: &[u8], ignore_case: bool) -> bool {
    let Some((&first, rest)) = pattern.split_first() else {
        return true;
    };
    let Some(last) = text.len().checked_sub(pattern.len()) else {
        return false;
    };
    let starts = &text[..=last];
    let after = |at: usize| &text[at + 1..at + pattern.len()];
    if ignore_case {
        let (lower, upper) = (first.to_ascii_lowercase(), first.to_ascii_uppercase());
        memchr::memchr2_iter(lower, upper, starts).any(|at| after(at).eq_ignore_ascii_case(rest))
    } else {
        memchr::memchr_iter(first, starts).any(|at| after(at) == rest)
    }
}

/// Whether `pattern` is in `text` between delimiters or ends (`match_word`).
fn has_word(
    text: &[u8],
    pattern: &[u8],
    delimiters: &[u8],
    equals: impl Fn(&[u8], &[u8]) -> bool,
) -> bool {
    let delimiter = |c: &u8| delimiters.contains(c);
    let start = pattern.iter().take_while(|c| delimiter(c)).count();
    let pattern = &pattern[start..];
    let end = pattern.len() - pattern.iter().rev().take_while(|c| delimiter(c)).count();
    let pattern = &pattern[..end];
    if pattern.len() > text.len() {
        return false;
    }
    let last = text.len() - pattern.len();
    let mut may_match = true;
    for i in 0..=last {
        if text.get(i).is_some_and(delimiter) {
            may_match = true;
            continue;
        }
        if !may_match {
            continue;
        }
        if !pattern.is_empty()
            && equals(pattern, &text[i..i + pattern.len()])
            && (i == last || delimiter(&text[i + pattern.len()]))
        {
            return true;
        }
        may_match = false;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::contains;

    #[test]
    fn finds_a_substring_as_every_place_compared_would() {
        let texts: &[&[u8]] = &[b"", b"a", b"aAbab-", b"xxxxAB", b"abababc", b"-\x00\xff-"];
        let patterns: &[&[u8]] = &[
            b"",
            b"a",
            b"A",
            b"ab",
            b"AB",
            b"abc",
            b"b-",
            b"\xff",
            b"xab",
            b"abababcd",
        ];
        for text in texts {
            for pattern in patterns {
                let n = pattern.len();
                let each = |icase: bool| {
                    n == 0
                        || text.windows(n).any(|w| {
                            if icase {
                                w.eq_ignore_ascii_case(pattern)
                            } else {
                                w == *pattern
                            }
                        })
                };
                for icase in [false, true] {
                    assert_eq!(
                        contains(text, pattern, icase),
                        each(icase),
                        "{text:?} {pattern:?} {icase}"
                    );
                }
            }
        }
    }
}
