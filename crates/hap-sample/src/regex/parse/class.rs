//! A character class.

use super::super::errors::Error;
use super::escape::Escaped;
use super::{Esc, Item, Look, Parser, Property, UCP};

/// `posix_names`: the first three stand for letters when case is ignored.
pub(in super::super) const POSIX_NAMES: [&[u8]; 14] = [
    b"alpha", b"lower", b"upper", b"alnum", b"ascii", b"blank", b"cntrl", b"digit", b"graph",
    b"print", b"punct", b"space", b"word", b"xdigit",
];

/// Where a range may start or is waiting for its end.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Range {
    No,
    Started,
    MayStart,
}

/// `check_posix_syntax()`: with the `:`, `.` or `=` at `pos`, where the same
/// character before a `]` follows.
fn posix_end(pattern: &[u8], pos: usize) -> Option<usize> {
    let terminator = pattern[pos];
    let mut p = pos + 1;
    while p + 1 < pattern.len() {
        let (c, next) = (pattern[p], pattern[p + 1]);
        if c == b'\\' && (next == b']' || next == b'\\') {
            p += 1;
        } else if (c == b'[' && next == terminator) || c == b']' {
            return None;
        } else if c == terminator && next == b']' {
            return Some(p);
        }
        p += 1;
    }
    None
}

impl Parser<'_> {
    /// A `[`, already taken.
    pub(super) fn class(&mut self) -> Result<(), Error> {
        let rest = &self.pattern[self.pos..];
        // `[[:<:]]` and `[[:>:]]` are the start and the end of a word.
        let start = rest.starts_with(b"[:<:]]");
        if start || rest.starts_with(b"[:>:]]") {
            self.emit(Item::Escape(Esc::Boundary));
            let look = if start {
                Look::Ahead
            } else {
                self.has_lookbehind = true;
                Look::Behind
            };
            self.emit(Item::Look {
                look,
                offset: 0,
                behind: 0,
            });
            self.class_escape(Esc::Word);
            self.emit(Item::Ket);
            self.pos += 6;
            return Ok(());
        }

        if let Some(&first @ (b':' | b'.' | b'=')) = self.pattern.get(self.pos)
            && posix_end(self.pattern, self.pos).is_some()
        {
            self.pos -= 1;
            let number = if first == b':' { 12 } else { 13 };
            return Err(self.error(number));
        }

        let mut negated = false;
        let mut c = u32::from(b'[');
        while self.pos < self.pattern.len() {
            c = self.next_char();
            if c == u32::from(b'\\') {
                if self.pattern.get(self.pos) == Some(&b'E') {
                    self.pos += 1;
                } else if self.pattern[self.pos..].starts_with(b"Q\\E") {
                    self.pos += 3;
                } else {
                    break;
                }
            } else if self.options & super::EXTENDED_MORE != 0 && (c == 32 || c == 9) {
                continue;
            } else if !negated && c == u32::from(b'^') {
                negated = true;
            } else {
                break;
            }
        }

        self.emit(Item::Class { negated });
        let mut range = Range::No;
        let mut quoting = false;
        loop {
            self.class_item(c, &mut range, &mut quoting)?;
            if self.pos >= self.pattern.len() {
                return Err(self.error(6));
            }
            c = self.next_char();
            if c == u32::from(b']') && !quoting {
                break;
            }
        }
        // A `-` before the `]` is a character.
        if range == Range::Started
            && let Some(last) = self.items.last_mut()
        {
            *last = Item::Literal(u32::from(b'-'));
        }
        self.emit(Item::ClassEnd);
        Ok(())
    }

    /// A character of a class, which may end a range.
    fn class_literal(&mut self, c: u32, range: &mut Range) -> Result<(), Error> {
        if *range != Range::Started {
            *range = Range::MayStart;
            self.emit(Item::Literal(c));
            return Ok(());
        }
        *range = Range::No;
        let first = match self.items.iter().rev().nth(1) {
            Some(&Item::Literal(first)) => first,
            _ => 0,
        };
        if c == first {
            self.items.pop();
            self.words -= 1;
        } else if first > c {
            self.pos -= 1;
            return Err(self.error(8));
        } else {
            self.emit(Item::Literal(c));
        }
        Ok(())
    }

    fn class_item(&mut self, c: u32, range: &mut Range, quoting: &mut bool) -> Result<(), Error> {
        let pattern = self.pattern;
        if *quoting {
            if c == u32::from(b'\\') && pattern.get(self.pos) == Some(&b'E') {
                *quoting = false;
                self.pos += 1;
                return Ok(());
            }
            return self.class_literal(c, range);
        }
        if self.options & super::EXTENDED_MORE != 0 && (c == 32 || c == 9) {
            return Ok(());
        }

        if c == u32::from(b'[')
            && pattern.len() - self.pos >= 3
            && matches!(pattern[self.pos], b':' | b'.' | b'=')
            && let Some(end) = posix_end(pattern, self.pos)
        {
            return self.posix(end, range);
        }
        if c == u32::from(b'-') && *range == Range::MayStart {
            self.emit(Item::Range);
            *range = Range::Started;
            return Ok(());
        }
        if c != u32::from(b'\\') {
            return self.class_literal(c, range);
        }

        let escape = match self.check_escape(true)? {
            Escaped::Char(c) => return self.class_literal(c, range),
            Escaped::Special(Esc::Boundary) => return self.class_literal(8, range),
            Escaped::Special(Esc::Quote) => {
                *quoting = true;
                return Ok(());
            }
            Escaped::Special(Esc::EndQuote) => return Ok(()),
            Escaped::Special(Esc::NotBoundary | Esc::AnyNewline | Esc::Grapheme)
            | Escaped::Backref(_) => {
                self.pos -= 1;
                return Err(self.error(7));
            }
            Escaped::Special(escape) => escape,
        };
        // Only escapes which stand for characters, and none of them in a
        // range.
        if *range == Range::Started {
            return Err(self.error(50));
        }
        *range = Range::No;
        match escape {
            Esc::NotNewline => return Err(self.error(71)),
            Esc::Hspace | Esc::NotHspace | Esc::Vspace | Esc::NotVspace => {
                self.emit(Item::Escape(escape));
            }
            Esc::Digit | Esc::NotDigit | Esc::Space | Esc::NotSpace | Esc::Word | Esc::NotWord => {
                self.class_escape(escape)
            }
            Esc::Prop | Esc::NotProp => {
                let (negated, property) = self.property()?;
                let negated = negated != (escape == Esc::NotProp);
                self.emit(Item::Property { negated, property });
            }
            _ => {
                self.pos -= 1;
                return Err(self.error(7));
            }
        }
        self.no_range_after()
    }

    /// After a class of characters a `-` may only be the last.
    fn no_range_after(&mut self) -> Result<(), Error> {
        if self.pos + 1 < self.pattern.len()
            && self.pattern[self.pos] == b'-'
            && self.pattern[self.pos + 1] != b']'
        {
            return Err(self.error(50));
        }
        Ok(())
    }

    /// `[:name:]` in a class, with `pos` at the first `:` and `end` at the
    /// second.
    fn posix(&mut self, end: usize, range: &mut Range) -> Result<(), Error> {
        if *range == Range::Started {
            return Err(self.error(50));
        }
        if self.pattern[self.pos] != b':' {
            self.pos -= 1;
            return Err(self.error(13));
        }
        self.pos += 1;
        let negated = self.pattern.get(self.pos) == Some(&b'^');
        if negated {
            self.pos += 1;
        }
        let name = self.pattern.get(self.pos..end).unwrap_or_default();
        let Some(class) = POSIX_NAMES.iter().position(|n| *n == name) else {
            return Err(self.error(30));
        };
        self.pos = end + 2;
        self.no_range_after()?;
        *range = Range::No;
        let class = class as u8;
        if self.options & UCP != 0 {
            // `posix_substitutes`
            let property = match class {
                0 => Some(Property::Letter),
                1 => Some(Property::Lower),
                2 => Some(Property::Upper),
                3 => Some(Property::Alnum),
                6 => Some(Property::Control),
                7 => Some(Property::Digit),
                11 => Some(Property::Space),
                12 => Some(Property::Word),
                _ => None,
            };
            if let Some(property) = property {
                self.emit(Item::Property { negated, property });
                return Ok(());
            }
            if class == 5 {
                let escape = if negated { Esc::NotHspace } else { Esc::Hspace };
                self.emit(Item::Escape(escape));
                return Ok(());
            }
        }
        self.emit(Item::Posix { negated, class });
        Ok(())
    }
}
