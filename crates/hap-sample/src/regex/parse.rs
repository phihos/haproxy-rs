//! `parse_regex()` of PCRE2 10.42: a pattern is read into a flat list of
//! items, in which groups are bracketed by their opening item and a `Ket`, and
//! everything that can be refused while reading is refused. What HAProxy cannot
//! set (`PCRE2_ALT_BSUX`, automatic callouts, extra options) is left out; what
//! a pattern sets for itself is not.

mod class;
mod escape;
mod group;

use super::errors::Error;

pub(super) const CASELESS: u32 = 1 << 0;
pub(super) const MULTILINE: u32 = 1 << 1;
pub(super) const NO_AUTO_CAPTURE: u32 = 1 << 2;
pub(super) const DOTALL: u32 = 1 << 3;
pub(super) const EXTENDED: u32 = 1 << 4;
pub(super) const EXTENDED_MORE: u32 = 1 << 5;
pub(super) const UNGREEDY: u32 = 1 << 6;
pub(super) const DUPNAMES: u32 = 1 << 7;
pub(super) const UTF: u32 = 1 << 8;
pub(super) const UCP: u32 = 1 << 9;
/// The options a group restores at its end.
const TRACKED: u32 = CASELESS
    | DOTALL
    | DUPNAMES
    | EXTENDED
    | EXTENDED_MORE
    | MULTILINE
    | NO_AUTO_CAPTURE
    | UNGREEDY;

pub(super) const MAX_GROUP: u32 = 65535;
pub(super) const UNLIMITED: u32 = 65536;
const MAX_NAME: usize = 32;
const MAX_NAMES: usize = 10000;
const MAX_MARK: usize = 255;
/// `PARENS_NEST_LIMIT` as the library is built.
const NEST_LIMIT: u32 = 250;

/// The default character tables are those of the "C" locale.
fn is_space(c: u32) -> bool {
    matches!(c, 9..=13 | 32)
}

pub(super) fn is_word(c: u32) -> bool {
    matches!(u8::try_from(c), Ok(b) if b.is_ascii_alphanumeric() || b == b'_')
}

fn is_digit(c: u8) -> bool {
    c.is_ascii_digit()
}

/// The escapes which stand for more than a character (`ESC_x`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Esc {
    StartSubject,
    StartMatch,
    KeepOut,
    NotBoundary,
    Boundary,
    NotDigit,
    Digit,
    NotSpace,
    Space,
    NotWord,
    Word,
    NotNewline,
    CodeUnit,
    NotProp,
    Prop,
    AnyNewline,
    NotHspace,
    Hspace,
    NotVspace,
    Vspace,
    Grapheme,
    EndOrNewline,
    End,
    /// `\E`.
    EndQuote,
    /// `\Q`.
    Quote,
    /// `\g<` or `\g'`, or `\g{` before a name.
    CallName,
    /// `\k`.
    RefName,
}

impl Esc {
    /// Whether it consumes a character, so that it can be repeated.
    pub(super) fn consumes(self) -> bool {
        use Esc::*;
        matches!(
            self,
            NotDigit
                | Digit
                | NotSpace
                | Space
                | NotWord
                | Word
                | NotNewline
                | CodeUnit
                | NotProp
                | Prop
                | AnyNewline
                | NotHspace
                | Hspace
                | NotVspace
                | Vspace
                | Grapheme
        )
    }
}

/// The argument of `\p`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Property {
    /// The name in `ucp`.
    Named(&'static str),
    /// A script after `sc:`, which leaves out what is only used with it.
    ScriptOnly(&'static str),
    /// What `\d`, `\s`, `\w` and the POSIX classes stand for with `(*UCP)`.
    Digit,
    Space,
    Word,
    Alnum,
    Letter,
    Lower,
    Upper,
    Control,
}

/// A name in the pattern.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Name {
    pub offset: usize,
    pub len: usize,
}

/// A named group.
#[derive(Debug, Clone, Copy)]
pub(super) struct Named {
    pub name: Name,
    pub number: u32,
    pub duplicate: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Look {
    Ahead,
    AheadNot,
    AheadNonAtomic,
    Behind,
    BehindNot,
    BehindNonAtomic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Verb {
    Mark,
    Accept,
    Fail,
    Commit,
    Prune,
    Skip,
    Then,
}

/// What a conditional group asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Condition {
    /// The assertion which follows.
    Assert,
    Define {
        offset: usize,
    },
    Number {
        offset: usize,
        group: u32,
    },
    Named(Name),
    RecursionNamed(Name),
    /// `R` followed by digits, unless a group has that name.
    RecursionNumber(Name),
    Version(bool),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Greed {
    Greedy,
    Lazy,
    Possessive,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Item {
    Literal(u32),
    Alt {
        /// The length of the branch which follows, in a lookbehind.
        behind: u32,
    },
    Ket,
    Capture(u32),
    NoCapture,
    Atomic,
    ScriptRun,
    /// An assertion; `behind` is the length of its first branch.
    Look {
        look: Look,
        offset: usize,
        behind: u32,
    },
    Conditional(Condition),
    Circumflex,
    Dollar,
    Dot,
    /// Closed by `ClassEnd`.
    Class {
        negated: bool,
    },
    ClassEnd,
    /// Between the two ends of a range.
    Range,
    Posix {
        negated: bool,
        class: u8,
    },
    Escape(Esc),
    Property {
        negated: bool,
        property: Property,
    },
    Backref {
        group: u32,
        offset: usize,
    },
    BackrefNamed(Name),
    Recurse {
        group: u32,
        offset: usize,
    },
    RecurseNamed(Name),
    Repeat {
        min: u32,
        max: u32,
        /// Written `{...}`, which alone has a fixed length.
        counted: bool,
        greed: Greed,
    },
    Verb {
        verb: Verb,
        name: Option<Vec<u32>>,
    },
    Options(u32),
    Callout {
        /// The offset and length of a string argument.
        string: Option<(usize, usize)>,
    },
}

impl Item {
    /// How many words the item takes in `parsed_pattern`.
    fn words(&self) -> usize {
        match self {
            Item::Look {
                look: Look::Behind | Look::BehindNot | Look::BehindNonAtomic,
                ..
            } => 3,
            Item::Look { .. } => 1,
            Item::Conditional(c) => match c {
                Condition::Assert => 1,
                Condition::Define { .. } => 3,
                Condition::Number { .. } => 4,
                Condition::Version(_) => 4,
                _ => 4,
            },
            Item::Posix { .. } | Item::Property { .. } | Item::Options(_) => 2,
            Item::Backref { group, .. } if *group >= 10 => 3,
            Item::BackrefNamed(_) | Item::RecurseNamed(_) => 4,
            Item::Recurse { .. } => 3,
            Item::Repeat { counted: true, .. } => 3,
            Item::Callout { string: None } => 4,
            Item::Callout { string: Some(_) } => 6,
            Item::Verb { name: Some(n), .. } => 2 + n.len(),
            _ => 1,
        }
    }

    pub(super) fn is_repeat(&self) -> bool {
        matches!(self, Item::Repeat { .. })
    }
}

/// What a pattern asks of the whole match.
#[derive(Debug, Clone, Default)]
pub(super) struct Settings {
    pub newline: Newline,
    /// `\R` matches only CR, LF and CRLF.
    pub bsr_anycrlf: bool,
    /// `(*NO_AUTO_POSSESS)`.
    pub no_auto_possess: bool,
    /// `(*NO_START_OPT)`.
    pub no_start_opt: bool,
    /// `(*NO_DOTSTAR_ANCHOR)`.
    pub no_dotstar_anchor: bool,
    pub not_empty: bool,
    pub not_empty_at_start: bool,
    /// `(*LIMIT_HEAP=)`, in kibibytes, `(*LIMIT_MATCH=)` and `(*LIMIT_DEPTH=)`.
    pub limit_heap: Option<u32>,
    pub limit_match: Option<u32>,
    pub limit_depth: Option<u32>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum Newline {
    Cr,
    #[default]
    Lf,
    CrLf,
    Any,
    AnyCrLf,
    Nul,
}

/// A pattern which was read.
#[derive(Debug, Clone)]
pub(super) struct Parsed {
    pub items: Vec<Item>,
    /// The options at the start of the pattern.
    pub options: u32,
    #[allow(dead_code)]
    pub settings: Settings,
    /// The number of capturing groups.
    pub groups: u32,
    pub names: Vec<Named>,
    /// `(?|` was used, so that a number can stand for several groups.
    pub duplicated_numbers: bool,
    pub has_lookbehind: bool,
    /// Where `\1` to `\9` are first used.
    pub small_refs: [usize; 10],
}

/// An open group whose options or numbers have to be restored.
#[derive(Clone, Copy)]
struct Nest {
    depth: u32,
    options: u32,
    /// The count at the start of each branch of `(?|`, and the largest.
    reset: Option<(u32, u32)>,
    condition: bool,
    atomic_script_run: bool,
}

/// What the last item allows to follow.
#[derive(Clone, Copy, Default)]
struct Previous {
    repeatable: bool,
    /// The index of a repeat which may still become lazy or possessive.
    repeat: Option<usize>,
}

struct Parser<'a> {
    pattern: &'a [u8],
    pos: usize,
    options: u32,
    newline: Newline,
    items: Vec<Item>,
    words: usize,
    groups: u32,
    names: Vec<Named>,
    duplicated_numbers: bool,
    has_lookbehind: bool,
    small_refs: [usize; 10],
    depth: u32,
    nests: Vec<Nest>,
    /// Set after `(?(` when an assertion has to follow.
    expect_assert: i32,
    quoting: bool,
    /// The item of the verb whose name is being read, and where it starts.
    verb_name: Option<(usize, usize)>,
    /// The verb to add after the `(*MARK)` which its name made.
    after_mark: Option<Verb>,
    /// The index of the first item of the last verb.
    verb_start: usize,
}

/// The options which a pattern sets at its start, `pso_list`.
fn start_options(
    pattern: &[u8],
    options: &mut u32,
    settings: &mut Settings,
) -> Result<usize, Error> {
    let mut skip = 0;
    while pattern[skip..].starts_with(b"(*") {
        let rest = &pattern[skip + 2..];
        let flags: [(&[u8], u32); 6] = [
            (b"UTF8)", UTF),
            (b"UTF)", UTF),
            (b"UCP)", UCP),
            (b"NO_AUTO_POSSESS)", 0),
            (b"NO_DOTSTAR_ANCHOR)", 0),
            (b"NO_START_OPT)", 0),
        ];
        let newlines: [(&[u8], Newline); 6] = [
            (b"CR)", Newline::Cr),
            (b"LF)", Newline::Lf),
            (b"CRLF)", Newline::CrLf),
            (b"ANY)", Newline::Any),
            (b"NUL)", Newline::Nul),
            (b"ANYCRLF)", Newline::AnyCrLf),
        ];
        if let Some((name, option)) = flags.iter().find(|(n, _)| rest.starts_with(n)) {
            *options |= option;
            settings.no_auto_possess |= name.starts_with(b"NO_AUTO_P");
            settings.no_start_opt |= name.starts_with(b"NO_START");
            settings.no_dotstar_anchor |= name.starts_with(b"NO_DOTSTAR");
            skip += 2 + name.len();
        } else if let Some((name, newline)) = newlines.iter().find(|(n, _)| rest.starts_with(n)) {
            settings.newline = *newline;
            skip += 2 + name.len();
        } else if let Some(name) = [&b"NOTEMPTY)"[..], b"NOTEMPTY_ATSTART)", b"NO_JIT)"]
            .iter()
            .find(|n| rest.starts_with(n))
        {
            settings.not_empty |= name == b"NOTEMPTY)";
            settings.not_empty_at_start |= name == b"NOTEMPTY_ATSTART)";
            skip += 2 + name.len();
        } else if let Some(name) = [&b"BSR_ANYCRLF)"[..], b"BSR_UNICODE)"]
            .iter()
            .find(|n| rest.starts_with(n))
        {
            settings.bsr_anycrlf = name.starts_with(b"BSR_A");
            skip += 2 + name.len();
        } else if let Some(name) = [
            &b"LIMIT_HEAP="[..],
            b"LIMIT_MATCH=",
            b"LIMIT_DEPTH=",
            b"LIMIT_RECURSION=",
        ]
        .iter()
        .find(|n| rest.starts_with(n))
        {
            let mut at = skip + 2 + name.len();
            let byte = |at: usize| pattern.get(at).copied().unwrap_or_default();
            if !is_digit(byte(at)) {
                return Err(Error::new(60, at));
            }
            let mut value = 0u32;
            while is_digit(byte(at)) && value < u32::MAX / 10 {
                value = value * 10 + u32::from(byte(at) - b'0');
                at += 1;
            }
            if byte(at) != b')' {
                return Err(Error::new(60, at + 1));
            }
            match *name {
                b"LIMIT_HEAP=" => settings.limit_heap = Some(value),
                b"LIMIT_MATCH=" => settings.limit_match = Some(value),
                _ => settings.limit_depth = Some(value),
            }
            skip = at + 1;
        } else {
            break;
        }
    }
    Ok(skip)
}

/// `_pcre2_valid_utf()`.
fn valid_utf(text: &[u8]) -> Result<(), Error> {
    let mut at = 0;
    while let Some(&c) = text.get(at) {
        if c < 0x80 {
            at += 1;
            continue;
        }
        if c < 0xc0 {
            return Err(Error::utf8(20, at));
        }
        if c >= 0xfe {
            return Err(Error::utf8(21, at));
        }
        let extra = (c.leading_ones() - 1) as usize;
        let left = text.len() - at - 1;
        if left < extra {
            return Err(Error::utf8(extra - left, at));
        }
        let d = text[at + 1];
        if d & 0xc0 != 0x80 {
            return Err(Error::utf8(6, at));
        }
        if extra == 1 && c & 0x3e == 0 {
            return Err(Error::utf8(15, at));
        }
        for i in 2..=extra {
            if text[at + i] & 0xc0 != 0x80 {
                return Err(Error::utf8(5 + i, at));
            }
        }
        let special = match extra {
            2 if c == 0xe0 && d & 0x20 == 0 => Some(16),
            2 if c == 0xed && d >= 0xa0 => Some(14),
            3 if c == 0xf0 && d & 0x30 == 0 => Some(17),
            3 if c > 0xf4 || (c == 0xf4 && d > 0x8f) => Some(13),
            4 if c == 0xf8 && d & 0x38 == 0 => Some(18),
            5 if c == 0xfc && d & 0x3c == 0 => Some(19),
            4 => Some(11),
            5 => Some(12),
            _ => None,
        };
        if let Some(number) = special {
            return Err(Error::utf8(number, at));
        }
        at += 1 + extra;
    }
    Ok(())
}

/// Reads `pattern`, which holds no NUL, compiled with `options`.
pub(super) fn parse(pattern: &[u8], mut options: u32) -> Result<Parsed, Error> {
    let mut settings = Settings::default();
    let start = start_options(pattern, &mut options, &mut settings)?;
    if options & UTF != 0 {
        valid_utf(pattern)?;
    }
    let mut p = Parser {
        pattern,
        pos: start,
        options,
        newline: settings.newline,
        items: Vec::new(),
        words: 0,
        groups: 0,
        names: Vec::new(),
        duplicated_numbers: false,
        has_lookbehind: false,
        small_refs: [usize::MAX; 10],
        depth: 0,
        nests: Vec::new(),
        expect_assert: 0,
        quoting: false,
        verb_name: None,
        after_mark: None,
        verb_start: 0,
    };
    p.run(pattern.len() - start)?;
    Ok(Parsed {
        items: p.items,
        options,
        settings,
        groups: p.groups,
        names: p.names,
        duplicated_numbers: p.duplicated_numbers,
        has_lookbehind: p.has_lookbehind,
        small_refs: p.small_refs,
    })
}

/// The character at `*pos`, which is in bounds, and the position after it.
fn take(pattern: &[u8], pos: &mut usize, utf: bool) -> u32 {
    let first = pattern[*pos];
    *pos += 1;
    if !utf || first < 0xc0 {
        return u32::from(first);
    }
    let extra = (first.leading_ones() - 1) as usize;
    let mut c = u32::from(first) & (0x3f >> extra);
    for _ in 0..extra {
        let next = pattern.get(*pos).copied().unwrap_or_default();
        c = (c << 6) | u32::from(next & 0x3f);
        *pos += 1;
    }
    c
}

impl Parser<'_> {
    fn utf(&self) -> bool {
        self.options & UTF != 0
    }

    fn at(&self, pos: usize) -> u8 {
        self.pattern.get(pos).copied().unwrap_or_default()
    }

    fn left(&self) -> usize {
        self.pattern.len().saturating_sub(self.pos)
    }

    fn next_char(&mut self) -> u32 {
        take(self.pattern, &mut self.pos, self.options & UTF != 0)
    }

    fn error(&self, number: usize) -> Error {
        Error::new(number, self.pos)
    }

    fn emit(&mut self, item: Item) {
        self.words += item.words();
        self.items.push(item);
    }

    /// The length of the line end at `pos`, `IS_NEWLINE()`.
    fn newline_at(&self, pos: usize) -> Option<usize> {
        let c = self.at(pos);
        let pair = c == b'\r' && self.at(pos + 1) == b'\n';
        match self.newline {
            Newline::Cr => (c == b'\r').then_some(1),
            Newline::Lf => (c == b'\n').then_some(1),
            Newline::Nul => (c == 0).then_some(1),
            Newline::CrLf => pair.then_some(2),
            Newline::AnyCrLf | Newline::Any if pair => Some(2),
            Newline::AnyCrLf => matches!(c, b'\r' | b'\n').then_some(1),
            Newline::Any => {
                let rest = &self.pattern[pos..];
                if matches!(c, b'\n' | 11 | 12 | b'\r') {
                    Some(1)
                } else if !self.utf() {
                    (c == 0x85).then_some(1)
                } else if rest.starts_with(b"\xc2\x85") {
                    Some(2)
                } else if rest.starts_with(b"\xe2\x80\xa8") || rest.starts_with(b"\xe2\x80\xa9") {
                    Some(3)
                } else {
                    None
                }
            }
        }
    }

    /// The main loop. `limit` is the length without the options at the start.
    fn run(&mut self, limit: usize) -> Result<(), Error> {
        if self.options & EXTENDED_MORE != 0 {
            self.options |= EXTENDED;
        }
        let mut previous = Previous::default();
        while self.pos < self.pattern.len() {
            if self.words > limit {
                return Err(self.error(63));
            }
            if self.depth > NEST_LIMIT {
                return Err(self.error(19));
            }
            self.step(&mut previous)?;
        }
        if self.verb_name.is_some() {
            return Err(self.error(60));
        }
        if self.words > limit {
            return Err(self.error(63));
        }
        if self.depth != 0 {
            return Err(self.error(14));
        }
        Ok(())
    }

    fn step(&mut self, previous: &mut Previous) -> Result<(), Error> {
        let c = self.next_char();

        if self.quoting {
            if c == u32::from(b'\\') && self.at(self.pos) == b'E' {
                self.quoting = false;
                self.pos += 1;
            } else {
                if self.expect_assert > 0 {
                    return Err(Error::new(28, self.pos - 1));
                }
                if self.verb_name.is_some() {
                    self.name_char(c);
                } else {
                    self.emit(Item::Literal(c));
                    previous.repeatable = true;
                }
                previous.repeat = None;
            }
            return Ok(());
        }

        if self.verb_name.is_some() {
            return self.verb_name_char(c);
        }

        let byte = u8::try_from(c).ok().filter(u8::is_ascii);
        // Quoting and comments do not change what can be repeated.
        if byte == Some(b'\\') && matches!(self.at(self.pos), b'Q' | b'E') {
            self.quoting = self.at(self.pos) == b'Q';
            self.pos += 1;
            return Ok(());
        }
        if self.options & EXTENDED != 0 {
            if (c < 256 && is_space(c)) || c == 0x85 || (c | 1) == 0x200f || (c | 1) == 0x2029 {
                return Ok(());
            }
            if byte == Some(b'#') {
                while self.pos < self.pattern.len() {
                    if let Some(len) = self.newline_at(self.pos) {
                        self.pos += len;
                        break;
                    }
                    self.pos += 1;
                    while self.utf()
                        && self.pos < self.pattern.len()
                        && self.at(self.pos) & 0xc0 == 0x80
                    {
                        self.pos += 1;
                    }
                }
                return Ok(());
            }
        }
        if byte == Some(b'(') && self.pattern[self.pos..].starts_with(b"?#") {
            loop {
                self.pos += 1;
                if self.pos >= self.pattern.len() {
                    return Err(self.error(18));
                }
                if self.at(self.pos) == b')' {
                    break;
                }
            }
            self.pos += 1;
            return Ok(());
        }

        if self.expect_assert > 0 {
            let ok = byte == Some(b'(')
                && self.left() >= 3
                && match (self.at(self.pos), self.at(self.pos + 1)) {
                    (b'*', next) => next.is_ascii_lowercase(),
                    (b'?', b'C') => self.expect_assert == 2,
                    (b'?', b'=' | b'!') => true,
                    (b'?', b'<') => matches!(self.at(self.pos + 2), b'=' | b'!'),
                    _ => false,
                };
            if !ok {
                return Err(Error::new(28, self.pos - 1));
            }
        }
        let expected = self.expect_assert;
        self.expect_assert = 0;
        let before = *previous;
        *previous = Previous::default();

        if let Some(index) = before.repeat
            && matches!(byte, Some(b'?' | b'+'))
        {
            if let Some(Item::Repeat { greed, .. }) = self.items.get_mut(index) {
                *greed = if byte == Some(b'?') {
                    Greed::Lazy
                } else {
                    Greed::Possessive
                };
            }
            return Ok(());
        }

        let Some(byte) = byte else {
            self.emit(Item::Literal(c));
            previous.repeatable = true;
            return Ok(());
        };
        match byte {
            b'\\' => self.escaped(previous)?,
            b'^' => self.emit(Item::Circumflex),
            b'$' => self.emit(Item::Dollar),
            b'.' => {
                self.emit(Item::Dot);
                previous.repeatable = true;
            }
            b'*' => self.repeat(before, previous, 0, UNLIMITED, false)?,
            b'+' => self.repeat(before, previous, 1, UNLIMITED, false)?,
            b'?' => self.repeat(before, previous, 0, 1, false)?,
            b'{' => match self.repeat_counts()? {
                Some((min, max)) => self.repeat(before, previous, min, max, true)?,
                None => {
                    self.emit(Item::Literal(c));
                    previous.repeatable = true;
                }
            },
            b'[' => {
                previous.repeatable = true;
                self.class()?;
            }
            b'(' => self.open(previous, expected)?,
            b'|' => {
                if let Some(nest) = self.nests.last_mut()
                    && nest.depth == self.depth
                    && let Some((start, largest)) = &mut nest.reset
                {
                    *largest = (*largest).max(self.groups);
                    self.groups = *start;
                }
                self.emit(Item::Alt { behind: 0 });
            }
            b')' => {
                previous.repeatable = true;
                if let Some(&nest) = self.nests.last()
                    && nest.depth == self.depth
                {
                    self.options = (self.options & !TRACKED) | nest.options;
                    if let Some((_, largest)) = nest.reset {
                        self.groups = self.groups.max(largest);
                    }
                    previous.repeatable = !nest.condition;
                    if nest.atomic_script_run {
                        self.emit(Item::Ket);
                    }
                    self.nests.pop();
                }
                if self.depth == 0 {
                    return Err(Error::new(22, self.pos - 1));
                }
                self.depth -= 1;
                self.emit(Item::Ket);
            }
            _ => {
                self.emit(Item::Literal(c));
                previous.repeatable = true;
            }
        }
        Ok(())
    }

    fn repeat(
        &mut self,
        before: Previous,
        previous: &mut Previous,
        min: u32,
        max: u32,
        counted: bool,
    ) -> Result<(), Error> {
        if !before.repeatable {
            return Err(Error::new(9, self.pos - 1));
        }
        // A quantified (*ACCEPT) is put into brackets, with its (*MARK).
        if matches!(
            self.items.last(),
            Some(Item::Verb {
                verb: Verb::Accept,
                ..
            })
        ) {
            self.items.insert(self.verb_start, Item::NoCapture);
            self.words += 1;
            self.emit(Item::Ket);
        }
        previous.repeat = Some(self.items.len());
        self.emit(Item::Repeat {
            min,
            max,
            counted,
            greed: Greed::Greedy,
        });
        Ok(())
    }

    /// `read_repeat_counts()` after a `{`: nothing, if it is no quantifier.
    fn repeat_counts(&mut self) -> Result<Option<(u32, u32)>, Error> {
        match repeat_counts(self.pattern, self.pos) {
            Ok(Some((end, min, max))) => {
                self.pos = end;
                Ok(Some((min, max)))
            }
            Ok(None) => Ok(None),
            Err((number, at)) => Err(Error::new(number, at)),
        }
    }

    fn name_char(&mut self, c: u32) {
        if let Some(Item::Verb { name: Some(n), .. }) = self
            .verb_name
            .and_then(|(index, _)| self.items.get_mut(index))
        {
            n.push(c);
            self.words += 1;
        }
    }

    /// The name of a verb: literal up to the closing parenthesis, unless
    /// `(?x)` asks for spaces and comments to be left out.
    fn verb_name_char(&mut self, c: u32) -> Result<(), Error> {
        let Some((_, start)) = self.verb_name else {
            return Ok(());
        };
        if c == u32::from(b')') {
            self.verb_name = None;
            if self.pos.saturating_sub(start + 1) > MAX_MARK {
                return Err(Error::new(76, self.pos - 1));
            }
            if let Some(verb) = self.after_mark.take() {
                self.emit(Item::Verb { verb, name: None });
            }
        } else {
            self.name_char(c);
        }
        Ok(())
    }
}

/// Where a `{...}` repeat ends, and its least and most.
type Counts = (usize, u32, u32);

/// Where a `{n}`, `{n,}` or `{n,m}` at `pos`, after the `{`, ends and what it
/// says. The error is the number and the offset.
fn repeat_counts(pattern: &[u8], pos: usize) -> Result<Option<Counts>, (usize, usize)> {
    let mut commas = 0;
    let mut p = pos;
    loop {
        match pattern.get(p) {
            Some(c) if is_digit(*c) => {}
            Some(b'}') => break,
            Some(b',') if commas == 0 => commas = 1,
            _ => return Ok(None),
        }
        p += 1;
    }
    let mut p = pos;
    let number = |p: &mut usize| -> Result<Option<u32>, (usize, usize)> {
        let mut n = 0u32;
        let start = *p;
        while let Some(&c) = pattern.get(*p).filter(|c| is_digit(**c)) {
            n = n * 10 + u32::from(c - b'0');
            *p += 1;
            if n > MAX_GROUP {
                return Err((5, *p));
            }
        }
        Ok((*p > start).then_some(n))
    };
    let Some(min) = number(&mut p)? else {
        return Ok(None);
    };
    let mut max = min;
    if pattern.get(p) != Some(&b'}') {
        p += 1;
        max = UNLIMITED;
        if pattern.get(p) != Some(&b'}') {
            max = number(&mut p)?.unwrap_or(UNLIMITED);
            if max < min {
                return Err((4, p));
            }
        }
    }
    Ok(Some((p + 1, min, max)))
}
