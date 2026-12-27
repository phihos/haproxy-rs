//! The thread sets of `thread` and the sockets `shards` asks for.
//! C: thread.c: parse_thread_set(), thread_resolve_group_mask();
//! listener.c: bind_complete_thread_setup()

use crate::global::{MAX_GROUPS, MAX_THREADS, MAX_THREADS_PER_GROUP};
use hap_core::msg;

const GROUPS: usize = MAX_GROUPS as usize;
const WORDS: usize = (MAX_THREADS / 64) as usize;

/// The threads `thread` lines name: by their numbers in the process, or by
/// group and number in it. As in C, both are kept in the same words, so that
/// an absolute thread beyond 64 reads as one of a later group.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ThreadSet {
    /// Absolute: bit `n` of word `w` is thread `64 w + n + 1`, in the first
    /// [`WORDS`] words. Relative: bit `n` of word `g` is thread `n + 1` of
    /// group `g + 1`.
    words: [u64; GROUPS],
    /// How many groups were named; 0 while the numbers are absolute.
    groups: u32,
}

impl ThreadSet {
    /// The groups named relative to.
    pub fn groups(&self) -> usize {
        self.groups as usize
    }

    pub fn is_empty(&self) -> bool {
        self.words.iter().all(|&w| w == 0)
    }

    /// `thread_set_pin_grp1()`: only the first thread of the first group.
    pub fn pin_first_of_group_one(&mut self) {
        *self = Self::default();
        self.words[0] = 1;
        self.groups = 1;
    }

    /// Adds the set `text` describes: `[<group>/]<thread>[-<thread>]` and the
    /// words `all`, `odd` and `even`, separated by commas.
    pub(crate) fn add(&mut self, text: &[u8]) -> Result<(), Vec<u8>> {
        let digits = |from: usize| {
            from + text
                .get(from..)
                .map_or(0, |t| t.iter().take_while(|c| c.is_ascii_digit()).count())
        };
        let byte = |at: usize| text.get(at).copied().unwrap_or(0);
        // The first delimiter tells the absolute form from the relative one.
        let relative = byte(digits(0)) == b'/';
        let limit = if relative {
            MAX_THREADS_PER_GROUP
        } else {
            MAX_THREADS
        };
        let rest = |at: usize| text.get(at..).unwrap_or_default();
        let fail = |parts: &[&[u8]]| Err(parts.concat());
        let mut at = 0;
        let mut group = 0;
        while at < text.len() {
            let set = rest(at);
            let mut sep = digits(at);
            if sep != at && !matches!(byte(sep), 0 | b'/' | b'-' | b',') {
                return fail(&[
                    b"invalid character '",
                    &[byte(sep)],
                    b"' in thread set specification: '",
                    set,
                    b"'.",
                ]);
            }
            let number = atoi(text.get(at..sep).unwrap_or_default());
            if group != 0 || !relative {
                if byte(sep) == b'/' {
                    if group != 0 {
                        let tail = msg!("' for group {}", group);
                        return fail(&[
                            b"redundant thread group specification '",
                            set,
                            tail.as_slice(),
                        ]);
                    }
                    return fail(&[
                        b"group-relative thread specification '",
                        set,
                        b"' is not permitted after a absolute thread range.",
                    ]);
                }
            } else {
                if sep == at && byte(sep) == b'/' {
                    return fail(&[b"thread group number expected before '", set, b"'."]);
                }
                if byte(sep) != b'/' {
                    return fail(&[
                        b"absolute thread specification '",
                        set,
                        b"' is not permitted after a group-relative thread range.",
                    ]);
                }
                if number < 1 || number > i64::from(MAX_GROUPS) {
                    let head = msg!(
                        "invalid thread group number '{}', permitted range is \
                         1..{} in '",
                        number,
                        MAX_GROUPS
                    );
                    return fail(&[head.as_slice(), set, b"'."]);
                }
                group = number as usize;
                at = sep + 1;
                continue;
            }

            if sep != at && !matches!(byte(sep), 0 | b'-' | b',') {
                return fail(&[
                    b"invalid character '",
                    &[byte(sep)],
                    b"' in thread set specification: '",
                    set,
                    b"'.",
                ]);
            }
            while !matches!(byte(sep), 0 | b'-' | b',') {
                sep += 1;
            }
            // 0, -1 and -2 stand for all, the odd and the even ones.
            let (mut min, mut max) = (1, 1);
            match text.get(at..sep).unwrap_or_default() {
                b"" => {}
                b"all" => max = 0,
                b"odd" => max = -1,
                b"even" => max = -2,
                _ => (min, max) = (number, number),
            }
            if min < 1 || min > i64::from(limit) {
                let tail = msg!(
                    "', permitted range is 1..{}, or 'all', 'odd', 'even'.",
                    limit
                );
                return fail(&[b"invalid first thread number '", set, tail.as_slice()]);
            }
            if byte(sep) == b'-' {
                if min != max {
                    return fail(&[
                        b"extraneous range after 'all', 'odd' or 'even': '",
                        set,
                        b"'.",
                    ]);
                }
                let from = sep + 1;
                at = from;
                sep = digits(from);
                max = atoi(text.get(from..sep).unwrap_or_default());
                if sep == from {
                    max = i64::from(limit);
                    if !matches!(byte(sep), 0 | b',') {
                        max = 0;
                    }
                }
                if max < 1 || max > i64::from(limit) {
                    let tail = msg!("', permitted range is 1..{}.", limit);
                    return fail(&[b"invalid last thread number '", rest(from), tail.as_slice()]);
                }
                if max < min {
                    (min, max) = (max, min);
                }
            }
            if !matches!(byte(sep), 0 | b',') {
                return fail(&[
                    b"invalid character '",
                    &[byte(sep)],
                    b"' after thread set specification: '",
                    rest(at),
                    b"'.",
                ]);
            }
            self.store(group, min, max);
            at = if byte(sep) != 0 { sep + 1 } else { sep };
            group = 0;
        }
        Ok(())
    }

    /// Threads `min` to `max` of `group`, or of the process for group 0. A
    /// `max` below `min` stands for a pattern.
    fn store(&mut self, group: usize, min: i64, max: i64) {
        let words = match group.checked_sub(1) {
            Some(g) => {
                let Some(word) = self.words.get_mut(g..=g) else {
                    return;
                };
                self.groups += u32::from(word.iter().all(|&w| w == 0));
                word
            }
            None => &mut self.words[..WORDS],
        };
        if max >= min {
            for thread in (min - 1)..max {
                if let Some(word) = words.get_mut((thread / 64) as usize) {
                    *word |= 1 << (thread % 64);
                }
            }
        } else {
            let pattern = match max {
                0 => u64::MAX,
                -1 => 0x5555_5555_5555_5555,
                _ => 0xaaaa_aaaa_aaaa_aaaa,
            };
            words.fill(pattern);
        }
    }

    /// The threads of each group that the set stands for with these groups.
    pub fn resolve(&self, groups: &[ThreadGroup]) -> Result<[u64; GROUPS], Vec<u8>> {
        let mut found = [0; GROUPS];
        if self.groups == 0 {
            let absolute = &self.words[..WORDS];
            let unrestricted = self.is_empty();
            for (mask, group) in found.iter_mut().zip(groups) {
                *mask = if unrestricted {
                    group.mask()
                } else {
                    let (word, bit) = ((group.base / 64) as usize, group.base % 64);
                    let mut low = absolute.get(word).map_or(0, |w| w >> bit);
                    if bit != 0 && group.count > 64 - bit {
                        low |= absolute.get(word + 1).map_or(0, |w| w << (64 - bit));
                    }
                    low & group.mask()
                };
            }
        } else {
            for (g, &named) in self.words.iter().enumerate() {
                if named == 0 {
                    continue;
                }
                let Some(group) = groups.get(g) else {
                    return Err(msg!(
                        "'thread' directive references non-existing thread group {}",
                        g + 1
                    ));
                };
                if named & group.mask() == 0 {
                    return Err(msg!(
                        "'thread' directive only references threads not belonging to group {}",
                        g + 1
                    ));
                }
                found[g] = named & group.mask();
            }
        }
        if found.iter().all(|&m| m == 0) {
            return Err(b"'thread' directive only references non-existing threads".to_vec());
        }
        Ok(found)
    }
}

/// `atoi()` of digits.
fn atoi(digits: &[u8]) -> i64 {
    i64::from(hap_core::number::atol(digits) as i32)
}

/// One thread group of the process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThreadGroup {
    /// The number of its first thread in the process, from 0.
    pub base: u32,
    pub count: u32,
}

impl ThreadGroup {
    fn mask(self) -> u64 {
        u64::MAX.checked_shr(64 - self.count.min(64)).unwrap_or(0)
    }
}

/// One listener which `shards` and the thread groups make of an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Member {
    pub shard: u32,
    /// The thread group, from 0, and which of its threads accept.
    pub group: usize,
    pub mask: u64,
    /// It shares the socket of the shard's listener which has `first`.
    pub first: bool,
    /// The line's `id` is its number.
    pub keeps_id: bool,
}

/// The listeners the threads of `resolved` in `shards` shards make, in the
/// order C has them in (`bind_complete_thread_setup`): each shard takes threads
/// in turn and needs one listener per group among them. A clone goes before the
/// listener it is made of, so the first one of all comes last.
pub(crate) fn layout(resolved: &[u64; GROUPS], shards: u32) -> Vec<Member> {
    let threads: Vec<(usize, u64)> = resolved
        .iter()
        .enumerate()
        .flat_map(|(g, &m)| {
            (0..64)
                .map(|t| 1u64 << t)
                .filter(move |bit| m & bit != 0)
                .map(move |bit| (g, bit))
        })
        .collect();
    let (todo, shards) = (threads.len() as u32, shards.max(1));
    let mut next = threads.iter();
    let mut done = 0;
    let mut of_shards: Vec<Vec<Member>> = Vec::new();
    for shard in 0..shards {
        let mut own: Vec<Member> = Vec::new();
        while done < todo {
            let Some(&(group, bit)) = next.next() else {
                break;
            };
            match own.last_mut() {
                Some(last) if last.group == group => last.mask |= bit,
                _ => own.push(Member {
                    shard,
                    group,
                    mask: bit,
                    first: own.is_empty(),
                    keeps_id: false,
                }),
            }
            done += shards;
        }
        done = done.saturating_sub(todo);
        of_shards.push(own);
    }
    // A clone for another group takes the number with it, and loses it.
    let single = |at: usize| of_shards.get(at).is_some_and(|own| own.len() == 1);
    let numbered = usize::from(shards > 1);
    if single(0)
        && single(numbered)
        && let Some(member) = of_shards.get_mut(numbered).and_then(|own| own.first_mut())
    {
        member.keeps_id = true;
    }
    let mut first_of_all = None;
    let mut all = Vec::new();
    for (shard, mut own) in of_shards.into_iter().enumerate() {
        if shard == 0 && !own.is_empty() {
            first_of_all = Some(own.remove(0));
        }
        all.extend(own.into_iter().rev());
    }
    all.extend(first_of_all);
    all
}

/// How many there are of them.
pub(crate) fn listeners(resolved: &[u64; GROUPS], shards: u32) -> u32 {
    layout(resolved, shards).len() as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shards_in_cs_order() {
        let shown = |resolved: [u64; 2], shards| {
            let mut all = [0; GROUPS];
            all[..2].copy_from_slice(&resolved);
            layout(&all, shards)
                .iter()
                .map(|m| (m.shard, m.group, m.mask, m.first, m.keeps_id))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            shown([0b1111, 0], 3),
            [
                (1, 0, 0b0100, true, true),
                (2, 0, 0b1000, true, false),
                (0, 0, 0b0011, true, false),
            ]
        );
        assert_eq!(
            shown([0b11, 0b11], 1),
            [(0, 1, 0b11, false, false), (0, 0, 0b11, true, false)]
        );
    }

    fn set(text: &str) -> Result<ThreadSet, String> {
        let mut set = ThreadSet::default();
        set.add(text.as_bytes())
            .map_err(|e| String::from_utf8_lossy(&e).into_owned())?;
        Ok(set)
    }

    #[test]
    fn specifications() {
        assert_eq!(set("1,3-4").unwrap().words[0], 0b1101);
        assert_eq!(set("4-2").unwrap().words[0], 0b1110);
        assert_eq!(set("2/1-").unwrap().words[1], u64::MAX);
        assert_eq!(set("odd").unwrap().words[1], 0x5555_5555_5555_5555);
        assert!(set("").unwrap().is_empty());
        assert_eq!(
            set("all-3").unwrap_err(),
            "extraneous range after 'all', 'odd' or 'even': 'all-3'."
        );
        assert_eq!(
            set("1-2/3").unwrap_err(),
            "invalid character '/' after thread set specification: '2/3'."
        );
        assert_eq!(
            set("x").unwrap_err(),
            "invalid first thread number 'x', permitted range is 1..1024, or 'all', 'odd', 'even'."
        );
    }

    #[test]
    fn groups_and_shards() {
        let groups = [
            ThreadGroup { base: 0, count: 2 },
            ThreadGroup { base: 2, count: 2 },
        ];
        let all = ThreadSet::default().resolve(&groups).unwrap();
        assert_eq!((all[0], all[1]), (3, 3));
        assert_eq!(set("3").unwrap().resolve(&groups).unwrap()[1], 1);
        assert!(set("5").unwrap().resolve(&groups).is_err());
        assert!(set("3/1").unwrap().resolve(&groups).is_err());
        assert_eq!(listeners(&all, 1), 2);
        assert_eq!(listeners(&all, 2), 2);
        assert_eq!(listeners(&all, 4), 4);
    }
}
