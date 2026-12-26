//! `_pcre2_check_escape()`, `get_ucp()` and what the main loop makes of an
//! escape.

use super::super::errors::Error;
use super::super::ucp::{OTHERS, SCRIPTS, SCRIPTS_WITH_EXTENSIONS};
use super::{
    Esc, Item, MAX_GROUP, Name, Parser, Previous, Property, UCP, UTF, is_digit, repeat_counts, take,
};

/// What follows a backslash.
pub(super) enum Escaped {
    /// A character.
    Char(u32),
    Special(Esc),
    /// A reference by number.
    Backref(u32),
}

/// `read_number()`: the number at `*pos`, if one is there. A sign is allowed
/// when `relative` is the count of groups it is relative to. `over` is the
/// error for more than `largest`, where 0 stands for none.
pub(super) fn read_number(
    pattern: &[u8],
    pos: &mut usize,
    relative: Option<u32>,
    largest: u32,
    over: usize,
) -> Result<Option<u32>, usize> {
    let mut largest = largest;
    let mut sign = 0i8;
    let mut p = *pos;
    if let Some(groups) = relative {
        match pattern.get(p) {
            Some(b'+') => {
                sign = 1;
                largest = largest.saturating_sub(groups);
                p += 1;
            }
            Some(b'-') => {
                sign = -1;
                p += 1;
            }
            _ => {}
        }
    }
    if !pattern.get(p).is_some_and(|&c| is_digit(c)) {
        return Ok(None);
    }
    let mut n = 0u64;
    while let Some(&c) = pattern.get(p).filter(|c| is_digit(**c)) {
        n = n * 10 + u64::from(c - b'0');
        p += 1;
        if n > u64::from(largest) {
            *pos = p;
            return if over == 0 { Ok(None) } else { Err(over) };
        }
    }
    let mut n = u32::try_from(n).unwrap_or(u32::MAX);
    *pos = p;
    if let Some(groups) = relative
        && sign != 0
    {
        if n == 0 {
            return Err(26);
        }
        if sign > 0 {
            n += groups;
        } else if n > groups {
            return Err(15);
        } else {
            n = groups + 1 - n;
        }
    }
    Ok(Some(n))
}

fn hex_digit(c: u8) -> Option<u32> {
    char::from(c).to_digit(16)
}

/// The escapes of a letter which need no look at what follows.
fn simple(c: u8) -> Option<Escaped> {
    use Esc::*;
    let special = match c {
        b'A' => StartSubject,
        b'B' => NotBoundary,
        b'C' => CodeUnit,
        b'D' => NotDigit,
        b'E' => EndQuote,
        b'G' => StartMatch,
        b'H' => NotHspace,
        b'K' => KeepOut,
        b'N' => NotNewline,
        b'P' => NotProp,
        b'Q' => Quote,
        b'R' => AnyNewline,
        b'S' => NotSpace,
        b'V' => NotVspace,
        b'W' => NotWord,
        b'X' => Grapheme,
        b'Z' => EndOrNewline,
        b'b' => Boundary,
        b'd' => Digit,
        b'h' => Hspace,
        b'k' => RefName,
        b'p' => Prop,
        b's' => Space,
        b'v' => Vspace,
        b'w' => Word,
        b'z' => End,
        b'a' => return Some(Escaped::Char(7)),
        b'e' => return Some(Escaped::Char(27)),
        b'f' => return Some(Escaped::Char(12)),
        b'n' => return Some(Escaped::Char(10)),
        b'r' => return Some(Escaped::Char(13)),
        b't' => return Some(Escaped::Char(9)),
        b':'..=b'@' | b'['..=b'`' => return Some(Escaped::Char(u32::from(c))),
        _ => return None,
    };
    Some(Escaped::Special(special))
}

/// The escape after a backslash at `*pos`, which is left where C leaves it
/// also when there is an error.
pub(super) fn check_escape(
    pattern: &[u8],
    pos: &mut usize,
    options: u32,
    in_class: bool,
    groups: u32,
) -> Result<Escaped, usize> {
    let utf = options & UTF != 0;
    if *pos >= pattern.len() {
        return Err(1);
    }
    let mut p = *pos;
    let c = take(pattern, &mut p, utf);
    let Some(byte) = u8::try_from(c).ok().filter(|c| (b'0'..=b'z').contains(c)) else {
        *pos = p;
        return Ok(Escaped::Char(c));
    };
    let at = |p: usize| pattern.get(p).copied().unwrap_or_default();
    if let Some(escaped) = simple(byte) {
        *pos = p;
        // `\N{2}` repeats `\N`; `\N{U+..}` is a character with UTF.
        if matches!(escaped, Escaped::Special(Esc::NotNewline)) && at(p) == b'{' {
            if pattern[p + 1..].starts_with(b"U+") {
                if !utf {
                    return Err(93);
                }
                *pos = p + 2;
                return hex_braces(pattern, pos, utf);
            }
            match repeat_counts(pattern, p + 1) {
                Ok(Some(_)) => {}
                Ok(None) => return Err(37),
                Err((number, _)) => return Err(number),
            }
        }
        return Ok(escaped);
    }
    let result = escape_with_more(pattern, &mut p, byte, utf, in_class, groups);
    *pos = p;
    result
}

/// `\x{...}`, with `*pos` at the brace.
fn hex_braces(pattern: &[u8], pos: &mut usize, utf: bool) -> Result<Escaped, usize> {
    let at = |p: usize| pattern.get(p).copied();
    let mut p = *pos + 1;
    if p >= pattern.len() || at(p) == Some(b'}') {
        *pos = p;
        return Err(78);
    }
    let mut c = 0u32;
    let largest = if utf { 0x10ffff } else { 0xff };
    let mut overflow = false;
    while let Some(digit) = at(p).and_then(hex_digit) {
        p += 1;
        if c == 0 && digit == 0 {
            continue;
        }
        c = (c << 4) | digit;
        if c > largest {
            overflow = true;
            break;
        }
    }
    let result = if overflow {
        while at(p).and_then(hex_digit).is_some() {
            p += 1;
        }
        Err(34)
    } else if at(p) == Some(b'}') {
        p += 1;
        if utf && (0xd800..=0xdfff).contains(&c) {
            p -= 1;
            Err(73)
        } else {
            Ok(Escaped::Char(c))
        }
    } else {
        // C steps back over the character which is no digit, or over the
        // last digit at the end of the pattern.
        if p >= pattern.len() {
            p -= 1;
        }
        Err(67)
    };
    *pos = p;
    result
}

fn escape_with_more(
    pattern: &[u8],
    p: &mut usize,
    c: u8,
    utf: bool,
    in_class: bool,
    groups: u32,
) -> Result<Escaped, usize> {
    let len = pattern.len();
    let at = |p: usize| pattern.get(p).copied().unwrap_or_default();
    match c {
        b'F' | b'l' | b'L' | b'u' | b'U' => Err(37),
        b'g' => {
            if in_class {
                return Ok(Escaped::Char(u32::from(c)));
            }
            if *p >= len {
                return Err(57);
            }
            if matches!(at(*p), b'<' | b'\'') {
                return Ok(Escaped::Special(Esc::CallName));
            }
            let number = if at(*p) == b'{' {
                let mut q = *p + 1;
                let Some(n) = read_number(pattern, &mut q, Some(groups), MAX_GROUP, 61)? else {
                    return Ok(Escaped::Special(Esc::RefName));
                };
                if q >= len || at(q) != b'}' {
                    return Err(57);
                }
                *p = q + 1;
                n
            } else {
                match read_number(pattern, p, Some(groups), MAX_GROUP, 61)? {
                    Some(n) => n,
                    None => return Err(57),
                }
            };
            if number == 0 {
                return Err(15);
            }
            Ok(Escaped::Backref(number))
        }
        b'1'..=b'9' | b'0' => {
            if c != b'0' && !in_class {
                let after = *p;
                *p -= 1;
                let largest = i32::MAX as u32 / 10 - 1;
                if let Ok(Some(n)) = read_number(pattern, p, None, largest, 0)
                    && (n < 10 || c >= b'8' || n <= groups)
                {
                    return if n > MAX_GROUP {
                        Err(61)
                    } else {
                        Ok(Escaped::Backref(n))
                    };
                }
                *p = after;
            }
            if c >= b'8' {
                return Ok(Escaped::Char(u32::from(c)));
            }
            let mut value = u32::from(c - b'0');
            for _ in 0..2 {
                if *p < len && (b'0'..=b'7').contains(&at(*p)) {
                    value = value * 8 + u32::from(at(*p) - b'0');
                    *p += 1;
                }
            }
            if !utf && value > 0xff {
                return Err(51);
            }
            Ok(Escaped::Char(value))
        }
        b'o' => {
            if *p >= len {
                // C steps back although it did not step.
                *p -= 1;
                return Err(55);
            }
            if at(*p) != b'{' {
                return Err(55);
            }
            *p += 1;
            if *p >= len || at(*p) == b'}' {
                return Err(78);
            }
            let mut value = 0u32;
            let largest = if utf { 0x10ffff } else { 0xff };
            let mut overflow = false;
            let octal = |p: usize| p < len && (b'0'..=b'7').contains(&at(p));
            while octal(*p) {
                let digit = u32::from(at(*p) - b'0');
                *p += 1;
                if value == 0 && digit == 0 {
                    continue;
                }
                value = (value << 3) + digit;
                if value > largest {
                    overflow = true;
                    break;
                }
            }
            if overflow {
                while octal(*p) {
                    *p += 1;
                }
                Err(34)
            } else if *p < len && at(*p) == b'}' {
                *p += 1;
                if utf && (0xd800..=0xdfff).contains(&value) {
                    *p -= 1;
                    return Err(73);
                }
                Ok(Escaped::Char(value))
            } else {
                if *p >= len {
                    *p -= 1;
                }
                Err(64)
            }
        }
        b'x' => {
            if at(*p) == b'{' {
                return hex_braces(pattern, p, utf);
            }
            let mut value = 0;
            for _ in 0..2 {
                let Some(digit) = pattern.get(*p).copied().and_then(hex_digit) else {
                    break;
                };
                value = (value << 4) | digit;
                *p += 1;
            }
            Ok(Escaped::Char(value))
        }
        b'c' => {
            if *p >= len {
                return Err(2);
            }
            let next = u32::from(at(*p).to_ascii_uppercase());
            if !(32..=126).contains(&next) {
                return Err(68);
            }
            *p += 1;
            Ok(Escaped::Char(next ^ 0x40))
        }
        _ => {
            *p -= 1;
            Err(3)
        }
    }
}

/// The name in `list`, which is sorted and separated by spaces.
fn find(list: &'static str, name: &[u8]) -> Option<&'static str> {
    list.split(' ').find(|n| n.as_bytes() == name)
}

/// `get_ucp()`: the property after `\p` or `\P`, and whether it is negated.
fn property(pattern: &[u8], pos: &mut usize) -> Result<(bool, Property), usize> {
    let mut p = *pos;
    let mut negated = false;
    let mut name = Vec::new();
    let mut separator = None;
    let next = |p: &mut usize| -> Option<u8> {
        let c = pattern.get(*p).copied();
        *p += 1;
        c
    };
    let malformed = |p: usize, pos: &mut usize| {
        *pos = p.min(pattern.len());
        Err(46)
    };
    let Some(first) = next(&mut p) else {
        return malformed(*pos, pos);
    };
    if first == b'{' {
        if p >= pattern.len() {
            return malformed(p, pos);
        }
        if pattern[p] == b'^' {
            negated = true;
            p += 1;
        }
        let mut closed = false;
        while name.len() < 49 {
            let Some(mut c) = next(&mut p) else {
                return malformed(pattern.len(), pos);
            };
            while c == b'_' || c == b'-' || super::is_space(u32::from(c)) {
                let Some(after) = next(&mut p) else {
                    return malformed(pattern.len(), pos);
                };
                c = after;
            }
            if c == b'}' {
                closed = true;
                break;
            }
            if matches!(c, b':' | b'=') && separator.is_none() {
                separator = Some(name.len());
            }
            name.push(c.to_ascii_lowercase());
        }
        if !closed {
            return malformed(p, pos);
        }
    } else if first.is_ascii_alphabetic() {
        name.push(first.to_ascii_lowercase());
    } else {
        return malformed(p, pos);
    }
    *pos = p;

    let mut script_only = false;
    let mut narrow = false;
    if let Some(at) = separator {
        let value = name.split_off(at + 1);
        name.pop();
        name = match name.as_slice() {
            b"bidiclass" | b"bc" => [b"bidi".as_slice(), &value].concat(),
            b"script" | b"sc" | b"scriptextensions" | b"scx" => {
                script_only = true;
                narrow = matches!(name.as_slice(), b"script" | b"sc");
                value
            }
            _ => return Err(47),
        };
    }
    let script = find(SCRIPTS_WITH_EXTENSIONS, &name).or_else(|| find(SCRIPTS, &name));
    let found = match script {
        None if script_only => None,
        None => find(OTHERS, &name),
        some => some,
    };
    match found {
        Some(found) if narrow => Ok((negated, Property::ScriptOnly(found))),
        Some(found) => Ok((negated, Property::Named(found))),
        None => Err(47),
    }
}

impl Parser<'_> {
    pub(super) fn check_escape(&mut self, in_class: bool) -> Result<Escaped, Error> {
        check_escape(
            self.pattern,
            &mut self.pos,
            self.options,
            in_class,
            self.groups,
        )
        .map_err(|number| self.error(number))
    }

    pub(super) fn property(&mut self) -> Result<(bool, Property), Error> {
        property(self.pattern, &mut self.pos).map_err(|number| self.error(number))
    }

    /// `\d`, `\s`, `\w` and their negations, which `(*UCP)` turns into
    /// properties.
    pub(super) fn class_escape(&mut self, escape: Esc) {
        let property = match escape {
            Esc::Digit | Esc::NotDigit => Property::Digit,
            Esc::Space | Esc::NotSpace => Property::Space,
            _ => Property::Word,
        };
        if self.options & UCP == 0 {
            self.emit(Item::Escape(escape));
        } else {
            let negated = matches!(escape, Esc::NotDigit | Esc::NotSpace | Esc::NotWord);
            self.emit(Item::Property { negated, property });
        }
    }

    /// A backslash outside a class.
    pub(super) fn escaped(&mut self, previous: &mut Previous) -> Result<(), Error> {
        let escape = match self.check_escape(false)? {
            Escaped::Char(c) => {
                self.emit(Item::Literal(c));
                previous.repeatable = true;
                return Ok(());
            }
            Escaped::Backref(group) => {
                let offset = self.pos - 1;
                if let Some(first) = self.small_refs.get_mut(group as usize) {
                    *first = (*first).min(offset);
                }
                self.emit(Item::Backref { group, offset });
                previous.repeatable = true;
                return Ok(());
            }
            Escaped::Special(escape) => escape,
        };
        previous.repeatable = escape.consumes();
        match escape {
            Esc::Digit | Esc::NotDigit | Esc::Space | Esc::NotSpace | Esc::Word | Esc::NotWord => {
                self.class_escape(escape)
            }
            Esc::Prop | Esc::NotProp => {
                let (negated, property) = self.property()?;
                let negated = negated != (escape == Esc::NotProp);
                self.emit(Item::Property { negated, property });
            }
            Esc::CallName | Esc::RefName => {
                previous.repeatable = true;
                self.named_reference(escape == Esc::CallName)?;
            }
            _ => self.emit(Item::Escape(escape)),
        }
        Ok(())
    }

    /// `\k<name>`, `\g'name'` and the like, after the letter.
    fn named_reference(&mut self, call: bool) -> Result<(), Error> {
        let terminator = match self.pattern.get(self.pos) {
            Some(b'<') => b'>',
            Some(b'\'') => b'\'',
            Some(b'{') => b'}',
            _ => return Err(self.error(if call { 57 } else { 69 })),
        };
        if call && terminator != b'}' {
            let mut p = self.pos + 1;
            let number = read_number(self.pattern, &mut p, Some(self.groups), MAX_GROUP, 61);
            match number {
                Err(number) => return Err(self.error(number)),
                Ok(Some(group)) => {
                    if self.pattern.get(p) != Some(&terminator) {
                        return Err(self.error(57));
                    }
                    self.pos = p;
                    self.recursion(group);
                    return Ok(());
                }
                Ok(None) => {}
            }
        }
        let name = self.read_name(terminator)?;
        // Braces make a reference of `\g` too.
        if call && terminator != b'}' {
            self.emit(Item::RecurseNamed(name));
        } else {
            self.emit(Item::BackrefNamed(name));
        }
        Ok(())
    }

    /// A call by number, with `pos` at the character which closes it.
    pub(super) fn recursion(&mut self, group: u32) {
        let offset = self.pos;
        self.pos += 1;
        self.emit(Item::Recurse { group, offset });
    }

    /// `read_name()`: the name after the character at `pos`. A group's name
    /// ends with `terminator`; with 0 it is the name of a verb.
    pub(super) fn read_name(&mut self, terminator: u8) -> Result<Name, Error> {
        let group = self.pattern.get(self.pos) != Some(&b'*');
        self.pos += 1;
        if self.pos >= self.pattern.len() {
            return Err(self.error(if group { 62 } else { 60 }));
        }
        let start = self.pos;
        let utf = self.utf() && group;
        if utf {
            self.unicode_name()?;
        } else {
            if group && is_digit(self.pattern[start]) {
                return Err(self.error(44));
            }
            while self
                .pattern
                .get(self.pos)
                .is_some_and(|&c| super::is_word(u32::from(c)))
            {
                self.pos += 1;
            }
        }
        if self.pos > start + super::MAX_NAME {
            return Err(self.error(48));
        }
        let len = self.pos - start;
        if group {
            if len == 0 {
                return Err(self.error(62));
            }
            if self.pattern.get(self.pos) != Some(&terminator) {
                return Err(self.error(42));
            }
            self.pos += 1;
        }
        Ok(Name { offset: start, len })
    }

    /// Letters, digits and underscores as Unicode has them.
    fn unicode_name(&mut self) -> Result<(), Error> {
        static LETTER_OR_DIGIT: std::sync::LazyLock<Option<[::regex::Regex; 2]>> =
            std::sync::LazyLock::new(|| {
                Some([
                    ::regex::Regex::new(r"^\p{Nd}").ok()?,
                    ::regex::Regex::new(r"^[\p{L}\p{Nd}_]").ok()?,
                ])
            });
        let Some([digit, word]) = LETTER_OR_DIGIT.as_ref() else {
            return Ok(());
        };
        let rest = String::from_utf8_lossy(&self.pattern[self.pos..]);
        if digit.is_match(&rest) {
            return Err(self.error(44));
        }
        let mut chars = rest.char_indices();
        let mut end = 0;
        for (at, c) in &mut chars {
            if !word.is_match(&rest[at..at + c.len_utf8()]) {
                break;
            }
            end = at + c.len_utf8();
        }
        self.pos += end;
        Ok(())
    }
}
