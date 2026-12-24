//! The patterns of one generation arranged for one way of matching.
//! C: pattern.c: pat_idx_*, pat_match_*

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use hap_core::ip;
use hap_http::method::Method;

use super::parse::{Listed, Parsed, Shape};
use super::{Entry, IndexKind, Match, Retired};
use crate::sample::Data;

#[derive(Debug, Default)]
pub(super) struct Tables {
    pub(super) entries: HashMap<u64, (Arc<Entry>, Shape)>,
    /// Entries matched one by one, in order.
    pub(super) listed: BTreeSet<u64>,
    /// Whole strings and prefixes, the ids of each in order.
    keys: HashMap<Vec<u8>, Vec<u64>>,
    /// How many keys there are of each length.
    prefix_lengths: BTreeMap<usize, usize>,
    /// Networks by prefix length, masked address and id.
    v4: BTreeSet<(u8, u32, u64)>,
    v6: BTreeSet<(u8, u128, u64)>,
}

pub(super) fn mask4(len: u8) -> u32 {
    u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0)
}

pub(super) fn mask6(len: u8) -> u128 {
    u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0)
}

impl Tables {
    pub(super) fn insert(&mut self, id: u64, parsed: Parsed) {
        match &parsed.shape {
            Shape::Nothing => {}
            Shape::Key(key) => {
                let ids = self.keys.entry(key.clone()).or_default();
                if ids.is_empty() {
                    *self.prefix_lengths.entry(key.len()).or_default() += 1;
                }
                let at = ids.partition_point(|&other| other < id);
                ids.insert(at, id);
            }
            Shape::V4(len, addr) => {
                self.v4.insert((*len, *addr, id));
            }
            Shape::V6(len, addr) => {
                self.v6.insert((*len, *addr, id));
            }
            Shape::Listed(_) => {
                self.listed.insert(id);
            }
        }
        self.entries.insert(id, (parsed.entry, parsed.shape));
    }

    pub(super) fn remove(&mut self, id: u64) {
        let Some((_, shape)) = self.entries.remove(&id) else {
            return;
        };
        match shape {
            Shape::Nothing => {}
            Shape::Key(key) => {
                let Some(ids) = self.keys.get_mut(&key) else {
                    return;
                };
                ids.retain(|&other| other != id);
                if ids.is_empty() {
                    self.keys.remove(&key);
                    if let Some(count) = self.prefix_lengths.get_mut(&key.len()) {
                        *count -= 1;
                        if *count == 0 {
                            self.prefix_lengths.remove(&key.len());
                        }
                    }
                }
            }
            Shape::V4(len, addr) => {
                self.v4.remove(&(len, addr, id));
            }
            Shape::V6(len, addr) => {
                self.v6.remove(&(len, addr, id));
            }
            Shape::Listed(_) => {
                self.listed.remove(&id);
            }
        }
    }

    /// Hands over everything it holds, to be freed a part at a time.
    pub(super) fn retire(self, retired: &mut Retired) {
        retired.keep(self.entries.into_values().map(drop));
        retired.keep(self.keys.into_iter().map(drop));
        retired.keep(self.v4.into_iter().map(drop));
        retired.keep(self.v6.into_iter().map(drop));
        retired.keep(self.listed.into_iter().map(drop));
    }

    /// Gives an entry another value.
    pub(super) fn set_data(&mut self, id: u64, data: Data) {
        if let Some((entry, _)) = self.entries.get_mut(&id) {
            *entry = Arc::new(Entry {
                key: entry.key.clone(),
                data: Some(data),
            });
        }
    }

    pub(super) fn listed(&self) -> impl Iterator<Item = (u64, &Listed)> {
        self.listed
            .iter()
            .filter_map(|id| match &self.entries.get(id)?.1 {
                Shape::Listed(pattern) => Some((*id, pattern)),
                _ => None,
            })
    }

    fn first_key(&self, key: &[u8]) -> Option<u64> {
        self.keys.get(key)?.first().copied()
    }

    fn lookup4(&self, addr: Ipv4Addr) -> Option<u64> {
        let addr = u32::from(addr);
        (0..=32).rev().find_map(|len| {
            let net = addr & mask4(len);
            let found = self.v4.range((len, net, 0)..=(len, net, u64::MAX)).next();
            found.map(|&(_, _, id)| id)
        })
    }

    fn lookup6(&self, addr: Ipv6Addr) -> Option<u64> {
        let addr = u128::from(addr);
        (0..=128).rev().find_map(|len| {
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
        self.listed().find_map(|(id, p)| match p {
            Listed::Net4(net, mask) if (addr ^ net) & mask == 0 => Some(id),
            _ => None,
        })
    }

    fn find_text(&self, kind: IndexKind, text: &[u8]) -> Option<u64> {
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
        let equals = |a: &[u8], b: &[u8]| {
            if kind.flags.ignore_case {
                a.eq_ignore_ascii_case(b)
            } else {
                a == b
            }
        };
        self.listed().find_map(|(id, pattern)| {
            let hit = match pattern {
                Listed::Range(low, high) => {
                    // C compares an unsigned length: a negative bound is huge.
                    let len = text.len() as u64;
                    low.is_none_or(|l| l as u64 <= len) && high.is_none_or(|h| len <= h as u64)
                }
                Listed::Regex(r) => r.is_match(text),
                Listed::Text(p) => match method {
                    Match::Str => equals(p, text),
                    Match::Bin => p == text,
                    Match::Beg => text.get(..p.len()).is_some_and(|t| equals(p, t)),
                    Match::End => text
                        .len()
                        .checked_sub(p.len())
                        .is_some_and(|i| equals(p, &text[i..])),
                    Match::Sub => p.is_empty() || text.windows(p.len()).any(|w| equals(p, w)),
                    Match::Dir => has_word(text, p, b"/?", equals),
                    Match::Dom => has_word(text, p, b"/?.:", equals),
                    _ => false,
                },
                _ => false,
            };
            hit.then_some(id)
        })
    }

    pub(super) fn find(&self, kind: IndexKind, value: &Data) -> Option<u64> {
        match kind.method {
            Match::Found | Match::Bool => None,
            Match::Int => {
                let v = value.sint();
                self.listed().find_map(|(id, p)| match p {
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
                self.listed().find_map(|(id, p)| {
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
            _ => self.find_text(kind, value.bytes()),
        }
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
