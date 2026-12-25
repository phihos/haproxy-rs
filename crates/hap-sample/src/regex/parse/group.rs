//! What starts with `(`.

use super::super::errors::Error;
use super::escape::read_number;
use super::{
    CASELESS, Condition, DOTALL, DUPNAMES, EXTENDED, EXTENDED_MORE, Item, Look, MAX_GROUP,
    MAX_NAMES, MULTILINE, NO_AUTO_CAPTURE, Name, Named, Nest, Parser, Previous, TRACKED, UNGREEDY,
    Verb, is_digit,
};

/// The names of the alphabetic assertions, `alasmeta`.
#[derive(Clone, Copy)]
enum Alpha {
    Look(Look),
    Atomic,
    ScriptRun,
    AtomicScriptRun,
}

const ALPHA: [(&[u8], Alpha); 17] = [
    (b"pla", Alpha::Look(Look::Ahead)),
    (b"plb", Alpha::Look(Look::Behind)),
    (b"napla", Alpha::Look(Look::AheadNonAtomic)),
    (b"naplb", Alpha::Look(Look::BehindNonAtomic)),
    (b"nla", Alpha::Look(Look::AheadNot)),
    (b"nlb", Alpha::Look(Look::BehindNot)),
    (b"positive_lookahead", Alpha::Look(Look::Ahead)),
    (b"positive_lookbehind", Alpha::Look(Look::Behind)),
    (
        b"non_atomic_positive_lookahead",
        Alpha::Look(Look::AheadNonAtomic),
    ),
    (
        b"non_atomic_positive_lookbehind",
        Alpha::Look(Look::BehindNonAtomic),
    ),
    (b"negative_lookahead", Alpha::Look(Look::AheadNot)),
    (b"negative_lookbehind", Alpha::Look(Look::BehindNot)),
    (b"atomic", Alpha::Atomic),
    (b"sr", Alpha::ScriptRun),
    (b"asr", Alpha::AtomicScriptRun),
    (b"script_run", Alpha::ScriptRun),
    (b"atomic_script_run", Alpha::AtomicScriptRun),
];

/// `verbs`, with what each asks of its argument: one is needed, none is kept
/// apart as a `(*MARK)`, or it may be there.
const VERBS: [(&[u8], Verb); 9] = [
    (b"", Verb::Mark),
    (b"MARK", Verb::Mark),
    (b"ACCEPT", Verb::Accept),
    (b"F", Verb::Fail),
    (b"FAIL", Verb::Fail),
    (b"COMMIT", Verb::Commit),
    (b"PRUNE", Verb::Prune),
    (b"SKIP", Verb::Skip),
    (b"THEN", Verb::Then),
];

impl Parser<'_> {
    /// A `(`, already taken. `expected` is what was expected of it after a
    /// condition.
    pub(super) fn open(&mut self, previous: &mut Previous, expected: i32) -> Result<(), Error> {
        if self.pos >= self.pattern.len() {
            return Err(self.error(14));
        }
        if self.pattern[self.pos] == b'?' {
            self.pos += 1;
            if self.pos >= self.pattern.len() {
                return Err(self.error(14));
            }
            return self.question(previous, expected);
        }
        if self.pattern[self.pos] != b'*' {
            self.depth += 1;
            if self.options & NO_AUTO_CAPTURE != 0 {
                self.emit(Item::NoCapture);
            } else {
                if self.groups >= MAX_GROUP {
                    return Err(self.error(97));
                }
                self.groups += 1;
                self.emit(Item::Capture(self.groups));
            }
            return Ok(());
        }
        // `(*` at the end or before `)` is a bracket with a repeat in it.
        match self.pattern.get(self.pos + 1) {
            None | Some(b')') => Ok(()),
            Some(c) if c.is_ascii_lowercase() => self.alpha_assertion(expected),
            Some(_) => self.verb(previous),
        }
    }

    fn alpha_assertion(&mut self, expected: i32) -> Result<(), Error> {
        let name = self.read_name(0)?;
        if self.pattern.get(self.pos) != Some(&b':') {
            return Err(self.error(95));
        }
        let text = &self.pattern[name.offset..name.offset + name.len];
        let Some(&(_, alpha)) = ALPHA.iter().find(|(n, _)| *n == text) else {
            return Err(self.error(95));
        };
        if expected > 0 {
            match alpha {
                Alpha::Look(Look::AheadNonAtomic | Look::BehindNonAtomic) => {
                    return Err(self.error(98));
                }
                Alpha::Look(_) => {}
                _ => return Err(self.error(28)),
            }
        }
        match alpha {
            Alpha::Atomic => {
                self.emit(Item::Atomic);
                self.depth += 1;
                self.pos += 1;
            }
            Alpha::Look(look @ (Look::Behind | Look::BehindNot | Look::BehindNonAtomic)) => {
                // As if at the `<` of `(?<=`.
                self.pos -= 1;
                self.assertion(look, expected);
            }
            Alpha::Look(look) => {
                self.pos += 1;
                self.assertion(look, expected);
            }
            Alpha::ScriptRun | Alpha::AtomicScriptRun => {
                self.emit(Item::ScriptRun);
                self.depth += 1;
                self.pos += 1;
                if matches!(alpha, Alpha::AtomicScriptRun) {
                    self.emit(Item::Atomic);
                    self.nests.push(Nest {
                        depth: self.depth,
                        options: self.options & TRACKED,
                        reset: None,
                        condition: false,
                        atomic_script_run: true,
                    });
                }
            }
        }
        Ok(())
    }

    /// An assertion, after its opening. For a lookbehind `pos` is at the `<`
    /// or one before the `:`.
    fn assertion(&mut self, look: Look, expected: i32) {
        let mut offset = 0;
        if matches!(look, Look::Behind | Look::BehindNot | Look::BehindNonAtomic) {
            self.has_lookbehind = true;
            offset = self.pos - 2;
            self.pos += 2;
        }
        self.emit(Item::Look {
            look,
            offset,
            behind: 0,
        });
        self.depth += 1;
        if expected > 0 {
            self.nests.push(Nest {
                depth: self.depth,
                options: self.options & TRACKED,
                reset: None,
                condition: true,
                atomic_script_run: false,
            });
        }
    }

    fn verb(&mut self, previous: &mut Previous) -> Result<(), Error> {
        let name = self.read_name(0)?;
        let next = self.pattern.get(self.pos).copied();
        if !matches!(next, Some(b':' | b')')) {
            return Err(self.error(60));
        }
        let text = &self.pattern[name.offset..name.offset + name.len];
        let Some(&(_, verb)) = VERBS.iter().find(|(n, _)| *n == text) else {
            return Err(self.error(60));
        };
        // An empty argument is none.
        let mut colon = next == Some(b':');
        if colon && self.pattern.get(self.pos + 1) == Some(&b')') {
            self.pos += 1;
            colon = false;
        }
        if verb == Verb::Mark && !colon {
            return Err(self.error(66));
        }
        self.verb_start = self.items.len();
        previous.repeatable = verb == Verb::Accept;
        self.pos += 1;
        if !colon {
            self.emit(Item::Verb { verb, name: None });
            return Ok(());
        }
        let named = if matches!(verb, Verb::Accept | Verb::Fail) {
            self.after_mark = Some(verb);
            Verb::Mark
        } else {
            verb
        };
        self.verb_name = Some((self.items.len(), self.pos));
        self.emit(Item::Verb {
            verb: named,
            name: Some(Vec::new()),
        });
        Ok(())
    }

    /// What starts with `(?`, with `pos` after the `?`.
    fn question(&mut self, previous: &mut Previous, expected: i32) -> Result<(), Error> {
        let c = self.pattern[self.pos];
        match c {
            b'P' => self.python(previous),
            b'R' => {
                self.pos += 1;
                if self.pattern.get(self.pos) != Some(&b')') {
                    return Err(self.error(58));
                }
                self.recursion(0);
                previous.repeatable = true;
                Ok(())
            }
            b'+' if !self.pattern.get(self.pos + 1).is_some_and(|&c| is_digit(c)) => {
                Err(self.error(29))
            }
            b'+' | b'0'..=b'9' => self.numbered_call(previous),
            b'-' if self.pattern.get(self.pos + 1).is_some_and(|&c| is_digit(c)) => {
                self.numbered_call(previous)
            }
            b'&' => {
                previous.repeatable = true;
                self.named_call()
            }
            b'C' => self.callout(expected),
            b'(' => self.conditional(),
            b'>' => {
                self.emit(Item::Atomic);
                self.depth += 1;
                self.pos += 1;
                Ok(())
            }
            b'=' | b'*' | b'!' => {
                let look = match c {
                    b'=' => Look::Ahead,
                    b'*' => Look::AheadNonAtomic,
                    _ => Look::AheadNot,
                };
                self.pos += 1;
                self.assertion(look, expected);
                Ok(())
            }
            b'<' => {
                let look = match self.pattern.get(self.pos + 1) {
                    Some(b'=') => Look::Behind,
                    Some(b'!') => Look::BehindNot,
                    Some(b'*') => Look::BehindNonAtomic,
                    _ => return self.named_group(b'>'),
                };
                self.assertion(look, expected);
                Ok(())
            }
            b'\'' => self.named_group(b'\''),
            _ => self.options_group(),
        }
    }

    fn python(&mut self, previous: &mut Previous) -> Result<(), Error> {
        self.pos += 1;
        match self.pattern.get(self.pos) {
            None => Err(self.error(14)),
            Some(b'<') => self.named_group(b'>'),
            Some(b'>') => {
                previous.repeatable = true;
                self.named_call()
            }
            Some(b'=') => {
                let name = self.read_name(b')')?;
                self.emit(Item::BackrefNamed(name));
                previous.repeatable = true;
                Ok(())
            }
            Some(_) => Err(self.error(41)),
        }
    }

    /// `(?1)`, `(?-1)` or `(?+1)`.
    fn numbered_call(&mut self, previous: &mut Previous) -> Result<(), Error> {
        let relative = (!is_digit(self.pattern[self.pos])).then_some(self.groups);
        let number = read_number(self.pattern, &mut self.pos, relative, MAX_GROUP, 61)
            .map_err(|number| self.error(number))?
            .unwrap_or_default();
        if self.pattern.get(self.pos) != Some(&b')') {
            return Err(self.error(14));
        }
        self.recursion(number);
        previous.repeatable = true;
        Ok(())
    }

    fn named_call(&mut self) -> Result<(), Error> {
        let name = self.read_name(b')')?;
        self.emit(Item::RecurseNamed(name));
        Ok(())
    }

    fn callout(&mut self, expected: i32) -> Result<(), Error> {
        self.pos += 1;
        let Some(&c) = self.pattern.get(self.pos) else {
            return Err(self.error(14));
        };
        self.expect_assert = expected - 1;
        if c != b')' && !is_digit(c) {
            let start = self.pos;
            // `callout_start_delims`
            let end = match c {
                b'`' | b'\'' | b'"' | b'^' | b'%' | b'#' | b'$' => c,
                b'{' => b'}',
                _ => return Err(self.error(82)),
            };
            loop {
                self.pos += 1;
                if self.pos >= self.pattern.len() {
                    self.pos = start;
                    return Err(self.error(81));
                }
                if self.pattern[self.pos] == end {
                    self.pos += 1;
                    if self.pattern.get(self.pos) != Some(&end) {
                        break;
                    }
                }
            }
            let string = Some((start, self.pos - start));
            if self.pattern.get(self.pos) != Some(&b')') {
                return Err(self.error(39));
            }
            self.emit(Item::Callout { string });
        } else {
            let mut n = 0;
            while let Some(&c) = self.pattern.get(self.pos).filter(|c| is_digit(**c)) {
                n = n * 10 + u32::from(c - b'0');
                self.pos += 1;
                if n > 255 {
                    return Err(self.error(38));
                }
            }
            if self.pattern.get(self.pos) != Some(&b')') {
                return Err(self.error(39));
            }
            self.emit(Item::Callout { string: None });
        }
        self.pos += 1;
        Ok(())
    }

    /// `(?(`, with `pos` at the second `(`.
    fn conditional(&mut self) -> Result<(), Error> {
        self.pos += 1;
        if self.pos >= self.pattern.len() {
            return Err(self.error(14));
        }
        self.depth += 1;
        let c = self.pattern[self.pos];
        if c == b'?' || c == b'*' {
            self.emit(Item::Conditional(Condition::Assert));
            self.pos -= 1;
            self.expect_assert = 2;
            return Ok(());
        }
        let mut pos = self.pos;
        let number = read_number(self.pattern, &mut pos, Some(self.groups), MAX_GROUP, 61);
        self.pos = pos;
        let number = number.map_err(|number| self.error(number))?;
        let rest = &self.pattern[self.pos..];
        let condition = if let Some(group) = number {
            if group == 0 {
                return Err(self.error(15));
            }
            Condition::Number {
                offset: self.pos - 2,
                group,
            }
        } else if rest.len() >= 10 && rest.starts_with(b"VERSION") && rest[7] != b')' {
            self.version()?
        } else {
            self.named_condition()?
        };
        self.emit(Item::Conditional(condition));
        if self.pattern.get(self.pos) != Some(&b')') {
            return Err(self.error(24));
        }
        self.pos += 1;
        Ok(())
    }

    /// `(?(VERSION>=n.m)`, against the version which C runs on: 10.42.
    fn version(&mut self) -> Result<Condition, Error> {
        self.pos += 7;
        let at = |p: usize, pattern: &[u8]| pattern.get(p).copied().unwrap_or_default();
        let at_least = at(self.pos, self.pattern) == b'>';
        if at_least {
            self.pos += 1;
        }
        if at(self.pos, self.pattern) != b'=' {
            return Err(self.error(79));
        }
        self.pos += 1;
        if !is_digit(at(self.pos, self.pattern)) {
            return Err(self.error(79));
        }
        let major = read_number(self.pattern, &mut self.pos, None, 1000, 79)
            .map_err(|number| self.error(number))?
            .unwrap_or_default();
        let mut minor = 0;
        if self.pos >= self.pattern.len() {
            return Err(self.error(79));
        }
        if self.pattern[self.pos] == b'.' {
            self.pos += 1;
            if !is_digit(at(self.pos, self.pattern)) {
                return Err(self.error(79));
            }
            minor = u32::from(self.pattern[self.pos] - b'0') * 10;
            self.pos += 1;
            if self.pos >= self.pattern.len() {
                return Err(self.error(79));
            }
            if is_digit(self.pattern[self.pos]) {
                minor += u32::from(self.pattern[self.pos] - b'0');
                self.pos += 1;
            }
            if self.pattern.get(self.pos) != Some(&b')') {
                return Err(self.error(79));
            }
        }
        let holds = if at_least {
            (10, 42) >= (major, minor)
        } else {
            (10, 42) == (major, minor)
        };
        Ok(Condition::Version(holds))
    }

    /// A condition which names a group or a recursion.
    fn named_condition(&mut self) -> Result<Condition, Error> {
        let rest = &self.pattern[self.pos..];
        let mut recursion = false;
        let terminator = if rest.starts_with(b"R&") {
            recursion = true;
            self.pos += 1;
            b')'
        } else if rest.starts_with(b"<") {
            b'>'
        } else if rest.starts_with(b"'") {
            b'\''
        } else {
            self.pos -= 1;
            b')'
        };
        let name = self.read_name(terminator)?;
        let condition = if recursion {
            self.pos -= 1;
            Condition::RecursionNamed(name)
        } else if terminator == b')' {
            self.pos -= 1;
            let text = &self.pattern[name.offset..name.offset + name.len];
            if text == b"DEFINE" {
                Condition::Define {
                    offset: name.offset,
                }
            } else if text[0] == b'R' && text[1..].iter().all(|&c| is_digit(c)) {
                Condition::RecursionNumber(name)
            } else {
                Condition::Named(name)
            }
        } else {
            Condition::Named(name)
        };
        Ok(condition)
    }

    fn named_group(&mut self, terminator: u8) -> Result<(), Error> {
        let name = self.read_name(terminator)?;
        if self.groups >= MAX_GROUP {
            return Err(self.error(97));
        }
        self.groups += 1;
        self.emit(Item::Capture(self.groups));
        self.depth += 1;
        if self.names.len() >= MAX_NAMES {
            return Err(self.error(49));
        }
        self.add_name(name)
    }

    fn add_name(&mut self, name: Name) -> Result<(), Error> {
        let number = self.groups;
        let text = &self.pattern[name.offset..name.offset + name.len];
        let mut duplicate = false;
        for named in &mut self.names {
            let other = &self.pattern[named.name.offset..named.name.offset + named.name.len];
            if other == text {
                // The same name of the same number is listed once.
                if named.number == number {
                    return Ok(());
                }
                if self.options & DUPNAMES == 0 {
                    return Err(Error::new(43, self.pos));
                }
                duplicate = true;
                named.duplicate = true;
            } else if named.number == number {
                return Err(Error::new(65, self.pos));
            }
        }
        self.names.push(Named {
            name,
            number,
            duplicate,
        });
        Ok(())
    }

    /// `(?|`, or options which are set and unset, for the group they open or
    /// for the rest of the one they are in. `pos` is after the `?`.
    fn options_group(&mut self) -> Result<(), Error> {
        self.depth += 1;
        let mut nest = Nest {
            depth: self.depth,
            options: self.options & TRACKED,
            reset: None,
            condition: false,
            atomic_script_run: false,
        };
        if self.pattern[self.pos] == b'|' {
            nest.reset = Some((self.groups, self.groups));
            self.duplicated_numbers = true;
            self.nests.push(nest);
            self.emit(Item::NoCapture);
            self.pos += 1;
            return Ok(());
        }
        self.nests.push(nest);
        let old = self.options;
        let (mut set, mut unset) = (0, 0);
        let mut unsetting = false;
        let mut hyphen_ok = true;
        // `^` unsets imnsx.
        if self.pattern[self.pos] == b'^' {
            self.options &=
                !(CASELESS | MULTILINE | NO_AUTO_CAPTURE | DOTALL | EXTENDED | EXTENDED_MORE);
            hyphen_ok = false;
            self.pos += 1;
        }
        while let Some(&c) = self
            .pattern
            .get(self.pos)
            .filter(|c| !matches!(c, b')' | b':'))
        {
            let option = match c {
                b'-' => {
                    if !hyphen_ok {
                        return Err(self.error(94));
                    }
                    unsetting = true;
                    hyphen_ok = false;
                    self.pos += 1;
                    continue;
                }
                b'J' => DUPNAMES,
                b'i' => CASELESS,
                b'm' => MULTILINE,
                b'n' => NO_AUTO_CAPTURE,
                b's' => DOTALL,
                b'U' => UNGREEDY,
                b'x' => {
                    if self.pattern.get(self.pos + 1) == Some(&b'x') {
                        self.pos += 1;
                        EXTENDED | EXTENDED_MORE
                    } else {
                        EXTENDED
                    }
                }
                _ => return Err(self.error(11)),
            };
            if unsetting {
                unset |= option;
            } else {
                set |= option;
            }
            self.pos += 1;
        }
        // `x` alone also ends `xx`.
        if set & (EXTENDED | EXTENDED_MORE) == EXTENDED || unset & EXTENDED != 0 {
            unset |= EXTENDED_MORE;
        }
        self.options = (self.options | set) & !unset;
        if self.pos >= self.pattern.len() {
            return Err(self.error(14));
        }
        let closed = self.pattern[self.pos] == b')';
        self.pos += 1;
        if closed {
            // No group: the change lasts to the end of the one around it,
            // which remembers what to restore.
            self.depth -= 1;
            let count = self.nests.len();
            if count > 1 && self.nests[count - 2].depth == self.depth {
                self.nests.pop();
            } else if let Some(last) = self.nests.last_mut() {
                last.depth = self.depth;
            }
        } else {
            self.emit(Item::NoCapture);
        }
        if self.options != old {
            self.emit(Item::Options(self.options));
        }
        Ok(())
    }
}
