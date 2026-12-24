//! The group list syntax of `curves` and `ecdhe`:
//! `SSL_CTX_set1_groups_list()`, with tuples (`/`), key shares (`*`), groups
//! that may be unknown (`?`), removals (`-`) and `DEFAULT`.
//! C: t1_lib.c, tls1_set_groups_list()

use super::list::{self, is_space};
use super::tables::GROUPS;

/// One of the names of a group.
#[derive(Debug)]
pub(super) struct GroupName {
    pub id: u16,
    pub name: &'static str,
    pub real: &'static str,
}

/// What a list selects.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Groups {
    /// The IANA numbers, in the order of preference.
    pub ids: Vec<u16>,
    /// How many of them belong to each tuple of equally good ones.
    pub tuples: Vec<usize>,
    /// The groups a client sends a key share for; 0 stands for the first.
    pub key_shares: Vec<u16>,
}

/// `OPENSSL_CLIENT_MAX_KEY_SHARES`
const MAX_KEY_SHARES: usize = 4;
/// `GROUP_NAME_BUFFER_LENGTH`, less the terminator.
const MAX_NAME: usize = 63;

const DEFAULTS: [(&str, &str); 2] = [
    (
        "DEFAULT",
        "?*X25519MLKEM768 / ?*X25519:?secp256r1 / ?X448:?secp384r1:?secp521r1 / \
         ?ffdhe2048:?ffdhe3072",
    ),
    ("DEFAULT_SUITE_B", "?secp256r1:?secp384r1"),
];

fn lookup(name: &[u8]) -> Option<u16> {
    GROUPS
        .iter()
        .find(|g| {
            g.name.as_bytes().eq_ignore_ascii_case(name)
                || g.real.as_bytes().eq_ignore_ascii_case(name)
        })
        .map(|g| g.id)
}

struct Parser {
    groups: Vec<u16>,
    /// The closed tuples, then the one being read.
    tuples: Vec<usize>,
    key_shares: Vec<u16>,
    /// Reading what `DEFAULT` stands for, whose first tuple continues the
    /// one `DEFAULT` is in.
    inner: bool,
    first: bool,
}

impl Parser {
    fn close_tuple(&mut self) {
        if self.tuples.last() != Some(&0) {
            self.tuples.push(0);
        }
    }

    /// The tuples of a list. `None` for what OpenSSL refuses.
    fn list(&mut self, list: &[u8]) -> Option<()> {
        for tuple in list::elements(list, b'/') {
            let tuple = tuple?;
            if self.inner && !self.first {
                self.close_tuple();
            }
            self.first = false;
            for group in list::elements(tuple, b':') {
                self.group(group?)?;
            }
            if !self.inner {
                self.close_tuple();
            }
        }
        Some(())
    }

    fn group(&mut self, mut word: &[u8]) -> Option<()> {
        let (mut share, mut remove, mut ignore) = (false, false, false);
        while let Some((&c, rest)) = word.split_first() {
            let flag = match c {
                b'*' => &mut share,
                b'-' => &mut remove,
                b'?' => &mut ignore,
                b'/' | b':' => return None,
                b'd' | b'D' => {
                    let default = DEFAULTS
                        .iter()
                        .find(|(name, _)| name.as_bytes().eq_ignore_ascii_case(word));
                    let Some((_, groups)) = default else {
                        break;
                    };
                    if ignore || remove {
                        return None;
                    }
                    let mut expanded = Vec::new();
                    if share && !groups.starts_with('*') {
                        expanded.push(b'*');
                    }
                    expanded.extend_from_slice(groups.as_bytes());
                    let first = self.first;
                    (self.inner, self.first) = (true, true);
                    let outcome = self.list(&expanded);
                    (self.inner, self.first) = (false, first);
                    return outcome;
                }
                _ => break,
            };
            if std::mem::replace(flag, true) {
                return None;
            }
            word = rest;
        }
        if word.is_empty() || word.len() > MAX_NAME {
            return None;
        }
        let Some(id) = lookup(word) else {
            return ignore.then_some(());
        };
        let found = self.groups.iter().position(|&g| g == id);
        if remove {
            let Some(at) = found else {
                return Some(());
            };
            self.groups.remove(at);
            let mut end = 0;
            let tuple = self.tuples.iter().position(|&n| {
                end += n;
                end > at
            });
            let tuple = tuple.unwrap_or(self.tuples.len() - 1);
            self.tuples[tuple] = self.tuples[tuple].saturating_sub(1);
            if let Some(at) = self.key_shares.iter().position(|&g| g == id) {
                self.key_shares.remove(at);
            }
        } else if found.is_none() {
            self.groups.push(id);
            if let Some(count) = self.tuples.last_mut() {
                *count += 1;
            }
            if share {
                self.key_shares.push(id);
            }
        }
        Some(())
    }
}

/// What the list selects, which may be nothing. `None` when OpenSSL refuses
/// it.
pub fn parse(list: &[u8]) -> Option<Groups> {
    let start = list.iter().position(|&c| !is_space(c));
    let Some(list) = start.map(|at| &list[at..]) else {
        return Some(Groups::default());
    };
    let mut parser = Parser {
        groups: Vec::new(),
        tuples: vec![0],
        key_shares: Vec::new(),
        inner: false,
        first: false,
    };
    parser.list(list)?;
    let Parser {
        groups,
        mut tuples,
        mut key_shares,
        ..
    } = parser;
    tuples.retain(|&n| n > 0);
    if key_shares.len() > MAX_KEY_SHARES {
        return None;
    }
    if !groups.is_empty() && key_shares.is_empty() {
        key_shares.push(0);
    }
    Some(Groups {
        ids: groups,
        tuples,
        key_shares,
    })
}
