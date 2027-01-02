//! The patterns which the linear library cannot run, matched as
//! `pcre2_match()` of 10.42 does it: the pattern becomes the same list of
//! items as in PCRE2's compiled code, with the same repeats made possessive
//! and the same checks before a match is tried, and going back happens at the
//! same places. So the answers are those of PCRE2, also where its limits on
//! the match, its depth and its memory end a search with no match.
//!
//! What is remembered for going back is on the heap; no part of a pattern or
//! subject adds to the stack.

mod compile;
mod grapheme;
mod possess;
mod risk;
mod run;
mod script;
mod study;

use std::sync::{Arc, OnceLock};

use regex_syntax::hir::ClassUnicode;

use super::parse::Newline;

pub(super) use compile::compile;
pub(super) use run::budget;

/// No group, list or name.
const NONE: u32 = u32::MAX;

/// The characters an item takes.
#[derive(Debug, Clone, Default, PartialEq)]
struct CharSet {
    low: [u64; 4],
    /// The ranges from 256 on, in order.
    high: Box<[(u32, u32)]>,
}

impl CharSet {
    fn new(set: &ClassUnicode) -> CharSet {
        let mut low = [0u64; 4];
        let mut high = Vec::new();
        for r in set.iter() {
            let (a, b) = (u32::from(r.start()), u32::from(r.end()));
            for c in a..=b.min(255) {
                low[(c >> 6) as usize] |= 1 << (c & 63);
            }
            if b > 255 {
                high.push((a.max(256), b));
            }
        }
        CharSet {
            low,
            high: high.into(),
        }
    }

    /// `\w` without `(*UCP)`: the digits, the ASCII letters and `_`.
    fn ascii_word() -> CharSet {
        CharSet {
            low: [0x03ff_0000_0000_0000, 0x07ff_fffe_87ff_fffe, 0, 0],
            high: Box::default(),
        }
    }

    fn contains(&self, c: u32) -> bool {
        match self.low.get((c >> 6) as usize) {
            Some(word) => word & (1 << (c & 63)) != 0,
            None => {
                let at = self.high.partition_point(|&(_, b)| b < c);
                self.high.get(at).is_some_and(|&(a, _)| a <= c)
            }
        }
    }
}

/// `\p` as far as it decides whether a repeat can give anything back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PropKind {
    Any,
    Lamp,
    /// A general category, by its letter.
    General(u8),
    /// A particular category, by its two letters.
    Particular([u8; 2]),
    /// A script, whether written for `sc:` or `scx:`, by its first
    /// character.
    Script(u32),
    Alnum,
    Space,
    PerlSpace,
    Word,
    UniversalName,
    Bidi,
    Boolean,
}

/// The items of one character (`OP_DIGIT` and the like), in the order of
/// PCRE2's opcodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Type {
    NotDigit,
    Digit,
    NotSpace,
    Space,
    NotWord,
    Word,
    /// `.` without `(?s)`, and `\N`.
    Any,
    AllAny,
    /// `\C` with `(*UTF)`.
    AnyByte,
    Prop,
    /// `\R`.
    AnyNewline,
    NotHspace,
    Hspace,
    NotVspace,
    Vspace,
    /// `\X`.
    Grapheme,
}

/// An item which takes a character: how PCRE2 compiles it.
#[derive(Debug, Clone)]
enum Atom {
    /// One character, or one of its cases.
    Char {
        cases: Box<[u32]>,
        caseless: bool,
    },
    /// One character, but not this one in either case.
    Not,
    Type(Type),
    Prop {
        negated: bool,
        kind: PropKind,
    },
    /// `OP_CLASS`, or `OP_NCLASS` which takes all above 255.
    Class {
        above: bool,
    },
    /// `OP_XCLASS`.
    XClass {
        negated: bool,
        has_prop: bool,
        has_map: bool,
        /// The characters above 255 which are listed.
        listed: Box<[(u32, u32)]>,
    },
}

#[derive(Debug, Clone)]
struct Single {
    set: CharSet,
    atom: Atom,
}

/// One character, which patterns mostly consist of, is kept once for all of
/// them: a place for each first case below 256, with and without caseless.
static CHARACTERS: [OnceLock<Arc<Single>>; 512] = [const { OnceLock::new() }; 512];

impl Single {
    /// Where the character of `cases` is kept, if it is.
    fn place(cases: &[u32], caseless: bool) -> Option<&'static OnceLock<Arc<Single>>> {
        let &first @ 0..=255 = cases.first()? else {
            return None;
        };
        CHARACTERS.get(first as usize * 2 + usize::from(caseless))
    }

    /// The character of `cases` as an earlier pattern made it.
    fn kept(cases: &[u32], caseless: bool) -> Option<Arc<Single>> {
        let kept = Single::place(cases, caseless)?.get()?;
        matches!(&kept.atom, Atom::Char { cases: other, .. } if **other == *cases)
            .then(|| Arc::clone(kept))
    }

    fn shared(self) -> Arc<Single> {
        if let Atom::Char { cases, caseless } = &self.atom
            && self.set.high.is_empty()
            && let Some(place) = Single::place(cases, *caseless)
        {
            place.get_or_init(|| Arc::new(self.clone()));
            if let Some(kept) = Single::kept(cases, *caseless) {
                return kept;
            }
        }
        Arc::new(self)
    }

    fn is_class(&self) -> bool {
        matches!(self.atom, Atom::Class { .. } | Atom::XClass { .. })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Greed {
    Greedy,
    Lazy,
    Possessive,
}

/// The bounds of a repeat; `max` is [`NONE`] without one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Repeat {
    min: u32,
    max: u32,
    greed: Greed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Look {
    behind: bool,
    negated: bool,
    atomic: bool,
}

/// What a group is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Group {
    Plain {
        capture: u32,
    },
    Atomic,
    /// `(*script_run:`.
    Script,
    Look(Look),
    Condition,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Open {
    group: Group,
    /// It is repeated and may match nothing, so where it started counts.
    empty: bool,
    /// Repeated without giving back.
    possessive: bool,
    /// From here to the next branch or the end.
    next: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KetKind {
    Once,
    Max,
    Min,
    Possessive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Assert {
    Circumflex { multiline: bool },
    Dollar { multiline: bool },
    SubjectStart,
    MatchStart,
    End,
    EndOrNewline,
    Boundary { negated: bool },
}

/// The test of a conditional group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Test {
    Group(u32),
    /// One of a list of groups with one name.
    AnyGroup(u32),
    /// A call of the group, or of any with [`NONE`].
    Recursion(u32),
    AnyRecursion(u32),
    Always(bool),
}

/// One item of the program. Distances are relative, so that a group can be
/// copied as it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Open(Open),
    Alt {
        next: u32,
    },
    Ket {
        kind: KetKind,
        /// Back to the opening.
        back: u32,
    },
    BraZero {
        lazy: bool,
    },
    PossessiveZero,
    SkipZero,
    Reverse(u32),
    One(u32),
    Repeat(u32, Repeat),
    /// A reference to a group, or with `list` to the first one set of a list.
    Ref {
        group: u32,
        list: bool,
        caseless: bool,
        repeat: Option<Repeat>,
    },
    Recurse(u32),
    Assert(Assert),
    KeepOut,
    Test(Test),
    Close(u32),
    Accept,
    AssertAccept,
    End,
    Fail,
    Mark(u32),
    Commit(u32),
    Prune(u32),
    /// `(*SKIP)`, or with a name.
    Skip(u32),
    Then(u32),
}

/// What is checked before a match is tried.
#[derive(Debug, Clone, Default)]
struct Start {
    anchored: bool,
    /// A match starts only where a line does.
    start_of_line: bool,
    /// The byte every match starts with, and its other case.
    first: Option<(u8, u8)>,
    /// The bytes a match can start with.
    bits: Option<Box<[u8; 32]>>,
    /// A byte every match has, and its other case.
    required: Option<(u8, u8)>,
    min_length: u32,
}

#[derive(Debug, Clone)]
pub(super) struct Program {
    ops: Vec<Op>,
    singles: Vec<Arc<Single>>,
    /// The names of the verbs.
    names: Vec<Vec<u32>>,
    /// The groups of each name which several have.
    lists: Vec<Vec<u32>>,
    start: Start,
    choices: risk::Choices,
    newline: Newline,
    utf: bool,
    ucp: bool,
    /// A CR or LF is written in the pattern.
    has_cr_or_lf: bool,
    has_then: bool,
    /// A repeat was made possessive which could have given back what follows
    /// it takes.
    possessed_more: bool,
    not_empty: bool,
    not_empty_at_start: bool,
    /// The number of capturing groups, and where each opens; 0 is the whole
    /// pattern.
    groups: u32,
    openings: Vec<u32>,
    /// What `\b` takes as part of a word.
    word: CharSet,
    match_limit: u32,
    depth_limit: u32,
    /// In kibibytes.
    heap_limit: u32,
}

impl Program {
    /// Whether a match is tried at the start of a subject only.
    pub(super) fn anchored(&self) -> bool {
        self.start.anchored
    }

    /// Whether what PCRE2 makes of the repeats changes what the pattern
    /// matches.
    pub(super) fn possessed_more(&self) -> bool {
        self.possessed_more
    }

    /// Whether a group is there which `{0}` skips. PCRE2 may take what is in
    /// it into account before a match is tried.
    pub(super) fn skips_a_group(&self) -> bool {
        self.ops.contains(&Op::SkipZero)
    }

    /// Whether a group which may match nothing is repeated without bound.
    pub(super) fn repeats_nothing(&self) -> bool {
        self.ops
            .iter()
            .any(|op| matches!(op, Op::Open(open) if open.empty))
    }
}

#[cfg(test)]
mod tests {
    use super::super::parse::Esc;
    use super::super::set::Mode;
    use super::CharSet;

    #[test]
    fn the_ascii_word_is_the_set_of_w() {
        let mode = Mode {
            utf: false,
            ucp: false,
        };
        let set = mode.escape(Esc::Word).expect("\\w");
        assert_eq!(CharSet::ascii_word(), CharSet::new(&set));
    }
}
