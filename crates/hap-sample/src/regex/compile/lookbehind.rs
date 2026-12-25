//! `check_lookbehinds()`, `set_lookbehind_lengths()`, `get_grouplength()` and
//! `get_branchlength()`: every branch of a lookbehind has to be of one length.

use super::super::errors::Error;
use super::super::parse::{Condition, Esc, Item, Look, Parsed, UTF, Verb};
use super::find;

/// `LOOKBEHIND_MAX`.
const LONGEST: i64 = 65535;

/// Why a length is not known: an `ERRn`, or nothing for one which the caller
/// words.
type NotFixed = Option<usize>;

#[derive(Clone, Copy)]
enum Cached {
    Unknown,
    Fixed(i64),
    NotFixed,
}

struct Walk<'a> {
    pattern: &'a [u8],
    parsed: &'a Parsed,
    /// The length of the branch which each item starts, in a lookbehind.
    lengths: Vec<u32>,
    groups: Vec<Cached>,
    error_offset: Option<usize>,
    branches: u32,
}

#[derive(Clone, Copy, PartialEq)]
enum Skip {
    Alt,
    Class,
    Ket,
}

fn opens_group(item: &Item) -> bool {
    matches!(
        item,
        Item::Atomic
            | Item::Capture(_)
            | Item::Conditional(_)
            | Item::Look { .. }
            | Item::NoCapture
            | Item::ScriptRun
    )
}

impl Walk<'_> {
    /// `parsed_skip()`: the index of the next item of that kind at this level.
    fn skip(&self, mut at: usize, skip: Skip) -> Result<usize, NotFixed> {
        let mut nest = 0;
        while let Some(item) = self.parsed.items.get(at) {
            match item {
                Item::ClassEnd if skip == Skip::Class => return Ok(at),
                item if opens_group(item) => nest += 1,
                Item::Ket => {
                    if nest == 0 {
                        return Ok(at);
                    }
                    nest -= 1;
                }
                Item::Alt { .. } if nest == 0 && skip == Skip::Alt => return Ok(at),
                _ => {}
            }
            at += 1;
        }
        Err(Some(90))
    }

    /// Looks for lookbehinds from `at` to the `Ket` which closes the group
    /// around it, or to the end. Gives the index where it stopped.
    fn run(&mut self, mut at: usize, recurses: &mut Vec<usize>) -> Result<usize, usize> {
        let mut nest = 0i32;
        self.error_offset = None;
        while let Some(item) = self.parsed.items.get(at) {
            match item {
                Item::Ket => {
                    nest -= 1;
                    if nest < 0 {
                        return Ok(at);
                    }
                }
                Item::Look {
                    look: Look::Behind | Look::BehindNot | Look::BehindNonAtomic,
                    ..
                } => at = self.lookbehind(at, recurses)?,
                item if opens_group(item) => nest += 1,
                _ => {}
            }
            at += 1;
        }
        Ok(at)
    }

    /// Sets the lengths of the lookbehind at `at` and gives the index of the
    /// item it stopped at.
    ///
    /// C: set_lookbehind_lengths: the branches end where no `META_ALT` follows
    /// whose length is still 0. Seen a second time, through a reference to a
    /// group around it, a lookbehind therefore ends at its first branch with a
    /// length, and its remaining branches and its `Ket` count as what follows.
    fn lookbehind(&mut self, at: usize, recurses: &mut Vec<usize>) -> Result<usize, usize> {
        let offset = match self.parsed.items.get(at) {
            Some(&Item::Look { offset, .. }) => offset,
            _ => 0,
        };
        let mut start = at;
        loop {
            match self.branch(start + 1, recurses) {
                Ok((length, end)) => {
                    if let Some(known) = self.lengths.get_mut(start) {
                        *known |= length as u32;
                    }
                    start = end;
                }
                Err(why) => {
                    self.error_offset.get_or_insert(offset);
                    return Err(why.unwrap_or(25));
                }
            }
            if !matches!(self.parsed.items.get(start), Some(Item::Alt { .. }))
                || self.lengths.get(start) != Some(&0)
            {
                return Ok(start);
            }
        }
    }

    /// The length of the group whose first branch starts at `at`, and the
    /// index of its `Ket` when `inline`.
    fn group(
        &mut self,
        mut at: usize,
        inline: bool,
        number: u32,
        recurses: &mut Vec<usize>,
    ) -> Result<(i64, usize), NotFixed> {
        if number > 0 && !self.parsed.duplicated_numbers {
            match self.groups.get(number as usize) {
                Some(Cached::NotFixed) => return Err(None),
                Some(&Cached::Fixed(length)) => {
                    if inline {
                        at = self.skip(at, Skip::Ket)?;
                    }
                    return Ok((length, at));
                }
                _ => {}
            }
        }
        let mut length = None;
        let result = loop {
            match self.branch(at, recurses) {
                Ok((branch, end)) => {
                    at = end;
                    if *length.get_or_insert(branch) != branch {
                        break Err(None);
                    }
                }
                Err(why) => break Err(why),
            }
            if matches!(self.parsed.items.get(at), Some(Item::Ket) | None) {
                break Ok((length.unwrap_or_default(), at));
            }
            at += 1;
        };
        if let Some(cached) = self.groups.get_mut(number as usize)
            && number > 0
            && !matches!(cached, Cached::NotFixed)
        {
            *cached = match result {
                Ok((length, _)) => Cached::Fixed(length),
                Err(_) => Cached::NotFixed,
            };
        }
        result
    }

    /// The length of the branch which starts at `at`, and the index of the
    /// `Alt` or `Ket` which ends it.
    fn branch(
        &mut self,
        mut at: usize,
        recurses: &mut Vec<usize>,
    ) -> Result<(i64, usize), NotFixed> {
        let tries = self.branches;
        self.branches += 1;
        if tries > 2000 {
            return Err(Some(35));
        }
        let mut length = 0i64;
        let mut last = 0i64;
        while let Some(item) = self.parsed.items.get(at) {
            let item = match *item {
                Item::Literal(_) => 1,
                Item::Ket | Item::Alt { .. } => break,
                Item::Verb {
                    verb: Verb::Accept | Verb::Fail,
                    ..
                } => {
                    at = self.skip(at, Skip::Alt)?;
                    break;
                }
                Item::Verb { .. }
                | Item::Circumflex
                | Item::Dollar
                | Item::Options(_)
                | Item::Callout { .. } => 0,
                Item::Class { .. } => {
                    at = self.skip(at, Skip::Class)?;
                    1
                }
                Item::Dot | Item::Property { .. } => 1,
                Item::Escape(escape) => match escape {
                    Esc::AnyNewline | Esc::Grapheme => return Err(None),
                    Esc::CodeUnit if self.parsed.options & UTF != 0 => return Err(Some(36)),
                    escape if escape.consumes() => 1,
                    _ => 0,
                },
                Item::Look {
                    look: Look::Ahead | Look::AheadNot | Look::AheadNonAtomic,
                    ..
                } => {
                    at = self.run(at + 1, recurses).map_err(Some)?;
                    if self.parsed.items.get(at + 1).is_some_and(Item::is_repeat) {
                        at += 1;
                    }
                    0
                }
                Item::Look { .. } => {
                    at = self.lookbehind(at, recurses).map_err(Some)?;
                    0
                }
                Item::BackrefNamed(name) => {
                    let Some(&named) = find(self.pattern, &self.parsed.names, name) else {
                        self.error_offset = Some(name.offset);
                        return Err(Some(15));
                    };
                    if named.duplicate || self.parsed.duplicated_numbers {
                        return Err(Some(25));
                    }
                    self.reference(at, named.number, name.offset, recurses)?
                }
                Item::RecurseNamed(name) => {
                    let Some(&named) = find(self.pattern, &self.parsed.names, name) else {
                        self.error_offset = Some(name.offset);
                        return Err(Some(15));
                    };
                    self.reference(at, named.number, name.offset, recurses)?
                }
                Item::Backref { group, offset } => {
                    if self.parsed.duplicated_numbers {
                        return Err(Some(25));
                    }
                    let offset = self
                        .parsed
                        .small_refs
                        .get(group as usize)
                        .copied()
                        .unwrap_or(offset);
                    self.reference(at, group, offset, recurses)?
                }
                Item::Recurse { group, offset } => self.reference(at, group, offset, recurses)?,
                Item::Conditional(Condition::Define { .. }) => {
                    at = self.skip(at + 1, Skip::Ket)?;
                    0
                }
                Item::Conditional(_) | Item::Atomic | Item::NoCapture | Item::ScriptRun => {
                    let (inner, end) = self.group(at + 1, true, 0, recurses)?;
                    at = end;
                    inner
                }
                Item::Capture(number) => {
                    let (inner, end) = self.group(at + 1, true, number, recurses)?;
                    at = end;
                    inner
                }
                Item::Repeat {
                    min,
                    max,
                    counted: true,
                    ..
                } if min == max => match min {
                    0 => {
                        length -= last;
                        0
                    }
                    1 => 0,
                    _ => {
                        if last != 0 && i64::from(i32::MAX) / last < i64::from(min) - 1 {
                            return Err(Some(87));
                        }
                        (i64::from(min) - 1) * last
                    }
                },
                _ => return Err(Some(25)),
            };
            length += item;
            if length > LONGEST {
                return Err(Some(87));
            }
            last = item;
            at += 1;
        }
        Ok((length, at))
    }

    /// The length of group `number`, referred to at `at`.
    fn reference(
        &mut self,
        at: usize,
        number: u32,
        offset: usize,
        recurses: &mut Vec<usize>,
    ) -> Result<i64, NotFixed> {
        if number > self.parsed.groups {
            self.error_offset = Some(offset);
            return Err(Some(15));
        }
        if number == 0 {
            return Err(Some(25));
        }
        let items = &self.parsed.items;
        let Some(start) = items.iter().position(|i| *i == Item::Capture(number)) else {
            return Err(Some(90));
        };
        let end = self.skip(start + 1, Skip::Ket)?;
        // Recursion, its own or through other groups.
        if (at > start && at < end) || recurses.contains(&start) {
            return Err(Some(25));
        }
        recurses.push(start);
        let result = self.group(start + 1, false, number, recurses);
        recurses.pop();
        match result {
            Ok((length, _)) => Ok(length),
            Err(None) => Err(Some(25)),
            Err(why) => Err(why),
        }
    }
}

pub(super) fn set_lengths(pattern: &[u8], parsed: &mut Parsed) -> Result<(), Error> {
    let mut walk = Walk {
        pattern,
        parsed,
        lengths: vec![0; parsed.items.len()],
        groups: vec![Cached::Unknown; parsed.groups as usize + 1],
        error_offset: None,
        branches: 0,
    };
    let result = walk.run(0, &mut Vec::new());
    let offset = walk.error_offset;
    let lengths = std::mem::take(&mut walk.lengths);
    if let Err(number) = result {
        return Err(Error::new(number, offset.unwrap_or(pattern.len())));
    }
    for (item, length) in parsed.items.iter_mut().zip(lengths) {
        if let Item::Look { behind, .. } | Item::Alt { behind } = item {
            *behind = length;
        }
    }
    Ok(())
}
