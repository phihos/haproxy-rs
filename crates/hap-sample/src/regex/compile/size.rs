//! The pre-compile pass of `compile_regex()` and `compile_branch()`, which
//! counts the code units of every item without writing them, and the two
//! checks of the pass which writes them.

use super::super::errors::Error;
use super::super::parse::{
    CASELESS, Condition, Esc, Item, Look, Parsed, Property, UCP, UNLIMITED, UTF, Verb,
};
use super::{find, text};

/// `MAX_PATTERN_SIZE`.
const LARGEST: u64 = 1 << 16;
const OVERFLOW: u64 = i32::MAX as u64 - 20;
/// An opcode and a link; the `OP_BRA` and `OP_KET` around an empty group.
const LINKED: u64 = 3;
const BRACKETS: u64 = 2 * LINKED;
/// A class as a bit map, after its opcode.
const MAP: u64 = 32;

/// The kind of group, as far as a repeat looks at it.
#[derive(Clone, Copy, PartialEq)]
enum Group {
    Assertion,
    Once,
    ScriptRun,
    Plain,
    Conditional,
}

/// The item a repeat would repeat, and its length.
#[derive(Clone, Copy)]
enum Last {
    /// A character, or all but one: opcode and the character.
    Character(u64),
    /// A class of characters written as an opcode.
    Type(u64),
    Class(u64),
    Reference(u64),
    Recursion,
    Group {
        kind: Group,
        stub: u64,
        whole: u64,
    },
    Other(u64),
}

impl Last {
    fn length(self) -> u64 {
        match self {
            Last::Character(n)
            | Last::Type(n)
            | Last::Class(n)
            | Last::Reference(n)
            | Last::Other(n) => n,
            Last::Recursion => LINKED,
            Last::Group { stub, .. } => stub,
        }
    }
}

struct Sizer<'a> {
    pattern: &'a [u8],
    parsed: &'a Parsed,
    assertions: u32,
    /// The assertion depth of every open capture.
    captures: Vec<u32>,
    /// What the second pass says about a condition.
    later: Option<Error>,
}

/// Whether a character has more than one other case (`UCD_CASESET`), of
/// those below 256.
fn many_cased(c: u32) -> bool {
    matches!(c, 0x4b | 0x6b | 0x53 | 0x73 | 0xb5 | 0xc5 | 0xe5)
}

/// The other case of `c`: ASCII only, or with `wide` as Unicode has it.
fn other_case(c: u32, wide: bool) -> u32 {
    let Some(ch) = char::from_u32(c) else {
        return c;
    };
    if c < 128 {
        let b = ch as u8;
        return u32::from(if b.is_ascii_lowercase() {
            b.to_ascii_uppercase()
        } else {
            b.to_ascii_lowercase()
        });
    }
    if !wide {
        return c;
    }
    let mut upper = ch.to_uppercase();
    let mut lower = ch.to_lowercase();
    match (upper.next(), upper.next(), lower.next(), lower.next()) {
        (Some(u), None, _, _) if u != ch => u32::from(u),
        (_, _, Some(l), None) if l != ch => u32::from(l),
        _ => c,
    }
}

/// A sum which `compile_branch()` checks before it adds.
fn add(total: &mut u64, delta: u64, end: usize) -> Result<(), Error> {
    if delta > i32::MAX as u64 || OVERFLOW.saturating_sub(*total) < delta {
        return Err(Error::new(20, end));
    }
    *total += delta;
    Ok(())
}

impl Sizer<'_> {
    fn too_large(&self) -> Error {
        Error::new(20, self.pattern.len())
    }

    fn character(&self, c: u32) -> u64 {
        if self.parsed.options & UTF == 0 {
            return 2;
        }
        1 + char::from_u32(c).map_or(1, char::len_utf8) as u64
    }

    fn literal(&self, c: u32, options: u32) -> Last {
        if options & (UTF | UCP) != 0 && options & CASELESS != 0 && many_cased(c) {
            Last::Type(3)
        } else {
            Last::Character(self.character(c))
        }
    }

    /// The group whose first branch starts at `at`: its length, and the index
    /// of its `Ket`. `extra` is what the opening adds (`skipunits`), `behind`
    /// the length of the first branch of a lookbehind.
    fn group(
        &mut self,
        mut at: usize,
        extra: u64,
        behind: u32,
        mut options: u32,
        branches: &mut u32,
    ) -> Result<(u64, usize), Error> {
        let mut length = BRACKETS + extra;
        let mut behind = behind;
        let mut first = true;
        // The count of the whole pattern starts at 1.
        let outermost = u64::from(at == 0);
        loop {
            if behind > 0 {
                length += LINKED;
            }
            // While a branch is counted, the reference's library holds only
            // the first one together with what is before it against the
            // limit. The alternatives together are only looked at where the
            // next one starts, and it then gives no offset.
            if first {
                at = self.branch(at, &mut options, &mut length)?;
            } else if outermost + length > LARGEST {
                return Err(Error::new(20, 0));
            } else {
                let mut branch = 0;
                at = self.branch(at, &mut options, &mut branch)?;
                length = length.saturating_add(branch);
            }
            first = false;
            *branches += 1;
            match self.parsed.items.get(at) {
                Some(&Item::Alt { behind: next }) => {
                    behind = next;
                    length += LINKED;
                    at += 1;
                }
                _ => return Ok((length, at)),
            }
        }
    }

    /// The branch which starts at `at`, added to `total`. Gives the index of
    /// the `Alt` or `Ket` which ends it.
    fn branch(
        &mut self,
        mut at: usize,
        options: &mut u32,
        total: &mut u64,
    ) -> Result<usize, Error> {
        let parsed = self.parsed;
        // The item not yet added, which a repeat may still change.
        let mut last = Last::Other(0);
        let mut pending = 0;
        // The offset of the last reference or condition of this branch.
        let mut offset = 0;
        loop {
            let item = parsed.items.get(at);
            if !item.is_some_and(Item::is_repeat) {
                *total = total.saturating_add(pending);
                if *total > LARGEST {
                    return Err(self.too_large());
                }
                pending = 0;
            }
            let Some(item) = item else {
                return Ok(at);
            };
            match *item {
                Item::Alt { .. } | Item::Ket => return Ok(at),
                Item::Repeat {
                    min, max, greed, ..
                } => {
                    let possessive = greed == super::super::parse::Greed::Possessive;
                    let new = self.repeat(last, min, max, possessive, total)?;
                    pending = pending.max(new);
                }
                _ => {
                    (at, last) = self.item(at, options, total, &mut offset)?;
                    pending = last.length();
                }
            }
            at += 1;
        }
    }

    /// The item at `at`, which is no repeat: the index of its last part, and
    /// what it is.
    fn item(
        &mut self,
        mut at: usize,
        options: &mut u32,
        total: &mut u64,
        offset: &mut usize,
    ) -> Result<(usize, Last), Error> {
        let parsed = self.parsed;
        let Some(item) = parsed.items.get(at) else {
            return Ok((at, Last::Other(0)));
        };
        let end = self.pattern.len();
        let group = |kind, extra, behind| Some((kind, extra, behind));
        let mut open = None;
        let last = match *item {
            Item::Literal(c) => self.literal(c, *options),
            Item::Circumflex | Item::Dollar => Last::Other(1),
            Item::Dot => Last::Type(1),
            Item::Class { negated } => {
                let (close, last) = self.class(at, negated, *options, total)?;
                at = close;
                last
            }
            Item::Escape(escape) => {
                if escape == Esc::KeepOut && self.assertions > 0 {
                    return Err(Error::new(99, end));
                }
                if escape.consumes() {
                    Last::Type(1)
                } else {
                    Last::Other(1)
                }
            }
            Item::Property { negated, property } => {
                if !negated && property == Property::Named("any") {
                    Last::Type(1)
                } else {
                    Last::Type(3)
                }
            }
            Item::Options(new) => {
                *options = new;
                Last::Other(0)
            }
            Item::Verb { verb, ref name } => {
                if verb == Verb::Accept {
                    let open = self
                        .captures
                        .iter()
                        .rev()
                        .take_while(|&&depth| depth >= self.assertions)
                        .count();
                    *total += 3 * open as u64;
                }
                match name {
                    Some(name) => {
                        let bytes: u64 = name.iter().map(|&c| self.character(c) - 1).sum();
                        *total += bytes;
                        Last::Other(3)
                    }
                    None => Last::Other(1),
                }
            }
            Item::Callout { string: None } => Last::Other(2 + 2 * 2),
            Item::Callout {
                string: Some((start, len)),
            } => {
                *offset = start;
                *total += len as u64 + 1 + 4 * 2;
                Last::Other(0)
            }
            Item::Backref {
                group,
                offset: written,
            } => {
                *offset = match parsed.small_refs.get(group as usize) {
                    Some(&first) => first,
                    None => written,
                };
                if group > parsed.groups {
                    return Err(Error::new(15, *offset));
                }
                Last::Reference(3)
            }
            Item::BackrefNamed(name) => {
                *offset = name.offset;
                let Some(named) = find(self.pattern, &parsed.names, name) else {
                    return Err(Error::new(15, name.offset));
                };
                if named.duplicate {
                    Last::Reference(5)
                } else {
                    Last::Reference(3)
                }
            }
            Item::Recurse {
                group,
                offset: written,
            } => {
                *offset = written;
                if group > parsed.groups {
                    return Err(Error::new(15, written));
                }
                Last::Recursion
            }
            Item::RecurseNamed(name) => {
                *offset = name.offset;
                if find(self.pattern, &parsed.names, name).is_none() {
                    return Err(Error::new(15, name.offset));
                }
                Last::Recursion
            }
            Item::Capture(_) => {
                open = group(Group::Plain, 2, 0);
                Last::Other(0)
            }
            Item::NoCapture => {
                open = group(Group::Plain, 0, 0);
                Last::Other(0)
            }
            Item::Atomic => {
                open = group(Group::Once, 0, 0);
                Last::Other(0)
            }
            Item::ScriptRun => {
                open = group(Group::ScriptRun, 0, 0);
                Last::Other(0)
            }
            Item::Look { look, behind, .. } => {
                let empty = look == Look::AheadNot
                    && parsed.items.get(at + 1) == Some(&Item::Ket)
                    && !parsed.items.get(at + 2).is_some_and(Item::is_repeat);
                if empty {
                    // `(?!)` is `(*FAIL)`.
                    at += 1;
                    Last::Other(1)
                } else {
                    open = group(Group::Assertion, 0, behind);
                    Last::Other(0)
                }
            }
            Item::Conditional(condition) => {
                let extra = self.condition(condition, offset)?;
                open = group(Group::Conditional, extra, 0);
                Last::Other(0)
            }
            Item::Alt { .. }
            | Item::Ket
            | Item::ClassEnd
            | Item::Range
            | Item::Posix { .. }
            | Item::Repeat { .. } => Last::Other(0),
        };
        let Some((kind, extra, behind)) = open else {
            return Ok((at, last));
        };

        let assertion = kind == Group::Assertion;
        let capture = matches!(item, Item::Capture(_));
        if assertion {
            self.assertions += 1;
        }
        if capture {
            self.captures.push(self.assertions);
        }
        let mut branches = 0;
        let (whole, close) = self.group(at + 1, extra, behind, *options, &mut branches)?;
        if assertion {
            self.assertions -= 1;
        }
        if capture {
            self.captures.pop();
        }
        add(total, whole - BRACKETS, end)?;
        if let Item::Conditional(condition) = *item {
            let number = match condition {
                Condition::Define { .. } => (branches > 1).then_some(54),
                _ => (branches > 2).then_some(27),
            };
            if let Some(number) = number {
                self.later.get_or_insert(Error::new(number, *offset));
            }
        }
        Ok((
            close,
            Last::Group {
                kind,
                stub: BRACKETS,
                whole,
            },
        ))
    }

    /// What a condition adds to the opening of its group.
    fn condition(&self, condition: Condition, offset: &mut usize) -> Result<u64, Error> {
        let parsed = self.parsed;
        Ok(match condition {
            Condition::Assert => 0,
            Condition::Version(_) => 1,
            Condition::Define { offset: written } => {
                *offset = written;
                1
            }
            Condition::Number {
                offset: written,
                group,
            } => {
                *offset = written;
                if group > parsed.groups {
                    return Err(Error::new(15, written));
                }
                *offset = written.saturating_sub(2);
                3
            }
            Condition::Named(name)
            | Condition::RecursionNamed(name)
            | Condition::RecursionNumber(name) => {
                *offset = name.offset;
                if let Some(named) = find(self.pattern, &parsed.names, name) {
                    if named.duplicate { 5 } else { 3 }
                } else if matches!(condition, Condition::RecursionNumber(_)) {
                    let mut group = 0u32;
                    for (i, &digit) in text(self.pattern, name).iter().enumerate().skip(1) {
                        group = group * 10 + u32::from(digit - b'0');
                        if group > super::super::parse::MAX_GROUP {
                            return Err(Error::new(61, name.offset + i));
                        }
                    }
                    if group > parsed.groups {
                        return Err(Error::new(15, name.offset));
                    }
                    3
                } else {
                    return Err(Error::new(15, name.offset));
                }
            }
        })
    }

    /// A class, from its opening at `at`: the index of its end and what it is.
    fn class(
        &mut self,
        at: usize,
        negated: bool,
        options: u32,
        total: &mut u64,
    ) -> Result<(usize, Last), Error> {
        let items = &self.parsed.items;
        let utf = options & UTF != 0;
        let unicode = options & (UTF | UCP) != 0;
        let literal = |i: usize| match items.get(i) {
            Some(&Item::Literal(c)) => Some(c),
            _ => None,
        };
        let ends = |i: usize| items.get(i) == Some(&Item::ClassEnd);

        // One character, or all but one.
        if let Some(c) = literal(at + 1)
            && ends(at + 2)
        {
            let last = if negated {
                if unicode && options & CASELESS != 0 && many_cased(c) {
                    Last::Type(3)
                } else {
                    Last::Character(self.character(c))
                }
            } else {
                self.literal(c, options)
            };
            return Ok((at + 2, last));
        }
        // A letter and its other case.
        if !negated
            && let (Some(c), Some(d)) = (literal(at + 1), literal(at + 2))
            && ends(at + 3)
            && !many_cased(c)
            && c != d
            && d == other_case(c, unicode)
        {
            return Ok((at + 3, self.literal(c, options | CASELESS)));
        }

        let mut i = at + 1;
        let mut properties = false;
        let mut narrow = false;
        // The length of the list of wide characters, which only UTF has.
        let mut wide = 0u64;
        while let Some(item) = items.get(i) {
            match *item {
                Item::ClassEnd => break,
                Item::Property { .. } => {
                    properties = true;
                    wide += 3;
                }
                Item::Posix { class, .. } => {
                    if options & UCP != 0 && matches!(class, 8..=10) {
                        properties = true;
                        wide += 3;
                    } else {
                        narrow = true;
                    }
                }
                Item::Literal(c) => {
                    let end = match (items.get(i + 1), literal(i + 2)) {
                        (Some(Item::Range), Some(d)) => {
                            i += 2;
                            d
                        }
                        _ => c,
                    };
                    narrow |= !utf || c < 256;
                    if utf && end > 255 {
                        let length = |c: u32| self.character(c.max(256)) - 1;
                        wide += 1 + length(c);
                        if end > c.max(256) {
                            wide += length(end);
                        }
                    }
                }
                _ => narrow = true,
            }
            i += 1;
        }
        *total += wide;
        let last = if properties || wide > 0 {
            // `OP_XCLASS`, a link, flags, the map and the end of the list.
            Last::Class(LINKED + 2 + if narrow { MAP } else { 0 })
        } else {
            Last::Class(1 + MAP)
        };
        Ok((i, last))
    }

    /// The length of `last` once it is repeated. What C adds to the total at
    /// once, and does not keep with the item, is added here.
    fn repeat(
        &mut self,
        last: Last,
        min: u32,
        max: u32,
        possessive: bool,
        total: &mut u64,
    ) -> Result<u64, Error> {
        let once = min == 1 && max == 1;
        let unlimited = max == UNLIMITED;
        let whole = last.length();
        Ok(match last {
            Last::Character(_) | Last::Type(_) => {
                if once || max == 0 {
                    return Ok(whole);
                }
                // The character or the opcode which each repeat names again.
                let tail = match last {
                    Last::Character(n) => n - 1,
                    _ => whole,
                };
                let new = match (min, max) {
                    (0, 1 | UNLIMITED) | (1, UNLIMITED) => 1 + tail,
                    (0, _) => 3 + tail,
                    // The item stays, and as many more of it may follow.
                    (1, _) => whole + 3 + tail,
                    _ if min == max => 3 + tail,
                    (_, UNLIMITED) => 3 + tail + 1 + tail,
                    _ if max - min == 1 => 3 + tail + 1 + tail,
                    _ => 3 + tail + 3 + tail,
                };
                // `\d{1,3}+` has no possessive opcode and is bracketed.
                if possessive && matches!(last, Last::Type(_)) && min == 1 && !unlimited {
                    new + BRACKETS
                } else {
                    new
                }
            }
            Last::Class(_) | Last::Reference(_) => {
                let new = if max == 0 || once {
                    return Ok(whole);
                } else if (min == 0 && (unlimited || max == 1)) || (min == 1 && unlimited) {
                    whole + 1
                } else {
                    whole + 5
                };
                if possessive && matches!(last, Last::Reference(_)) {
                    new + BRACKETS
                } else {
                    new
                }
            }
            Last::Recursion => {
                if once && !possessive {
                    return Ok(whole);
                }
                let mut min = min;
                let mut max = max;
                if min > 0 && (min != 1 || !unlimited) {
                    let replicas = u64::from(min) - u64::from(min == max);
                    add(total, replicas * LINKED, self.pattern.len())?;
                    if min == max {
                        return Ok(whole + if possessive { BRACKETS } else { 0 });
                    }
                    if !unlimited {
                        max -= min;
                    }
                    min = 0;
                }
                // Bracketed, and repeated as a group.
                let stub = whole + BRACKETS;
                self.repeat_group(Group::Plain, stub, stub, min, max, possessive, total)?
            }
            Last::Group {
                kind,
                stub,
                whole: group,
            } => self.repeat_group(kind, stub, group, min, max, possessive, total)?,
            Last::Other(n) => n,
        })
    }

    /// A repeated group of `whole` code units, of which `stub` are with the
    /// item in this pass.
    #[allow(clippy::too_many_arguments)]
    fn repeat_group(
        &mut self,
        mut kind: Group,
        stub: u64,
        whole: u64,
        min: u32,
        mut max: u32,
        mut possessive: bool,
        total: &mut u64,
    ) -> Result<u64, Error> {
        let end = self.pattern.len();
        if min == 1 && max == 1 && !possessive {
            return Ok(stub);
        }
        if kind == Group::Assertion && max == UNLIMITED {
            max = min + 1;
        }
        let mut new = stub;
        let mut bracketed = false;
        if min == 0 {
            if max <= 1 || max == UNLIMITED {
                new += 1;
                if max == 0 {
                    return Ok(new);
                }
            } else {
                new += 1 + LINKED;
                bracketed = true;
            }
            if max != UNLIMITED {
                max -= 1;
            }
        } else {
            if min > 1 {
                add(total, u64::from(min - 1) * whole, end)?;
            }
            if max != UNLIMITED {
                max -= min;
            }
        }
        if max != UNLIMITED {
            if max > 0 {
                let each = whole + 1 + BRACKETS;
                let all = u64::from(max) * each;
                if all > i32::MAX as u64 {
                    return Err(Error::new(20, end));
                }
                add(total, all - BRACKETS, end)?;
            }
            if bracketed {
                new += LINKED;
            }
        } else {
            if kind == Group::Once && possessive {
                kind = Group::Plain;
            }
            if !matches!(kind, Group::Once | Group::ScriptRun) && possessive {
                if kind == Group::Conditional {
                    new += BRACKETS;
                }
                if min < 2 {
                    possessive = false;
                }
            }
        }
        if possessive {
            new += BRACKETS;
        }
        Ok(new)
    }
}

pub(super) fn check(pattern: &[u8], parsed: &Parsed) -> Result<(), Error> {
    let mut sizer = Sizer {
        pattern,
        parsed,
        assertions: 0,
        captures: Vec::new(),
        later: None,
    };
    let mut branches = 0;
    let (length, _) = sizer.group(0, 0, 0, parsed.options, &mut branches)?;
    if 1 + length > LARGEST {
        return Err(sizer.too_large());
    }
    sizer.later.map_or(Ok(()), Err)
}
