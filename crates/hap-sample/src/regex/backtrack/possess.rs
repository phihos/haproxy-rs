//! `_pcre2_auto_possessify()`: a repeat of a single item which nothing that
//! follows it can take up gives nothing back. It only saves work, but work is
//! what the match limit counts.

use super::super::parse::Newline;
use super::{Atom, Greed, Group, KetKind, Op, Program, PropKind, Single, Type};

/// The repeated item, as the items which follow are compared with it.
#[derive(Clone, Copy)]
struct Base<'a> {
    single: &'a Single,
    greedy: bool,
}

/// What follows.
#[derive(Clone, Copy)]
enum Next<'a> {
    Single(&'a Single),
    /// `$` and `\Z`.
    LineEnd {
        /// `$` with `(?m)`, which PCRE2 sets against types only.
        multiline: bool,
    },
    /// `\z`.
    End,
}

struct Scan<'a> {
    program: &'a Program,
    has_recurse: bool,
    /// How many more places may be looked at, for the whole pattern.
    left: u32,
    /// What follows some repeat can take what it takes.
    changes: bool,
}

fn is_vspace(c: u32) -> bool {
    matches!(c, 10..=13 | 0x85 | 0x2028 | 0x2029)
}

/// Whether no character below 256 is taken by both.
fn low_disjoint(a: &Single, b: &Single) -> bool {
    a.set.low.iter().zip(b.set.low).all(|(a, b)| a & b == 0)
}

/// `autoposstab`: items of types which have nothing in common.
fn types_disjoint(left: Type, right: Next) -> bool {
    use Type::*;
    let right = match right {
        Next::End => {
            // `\z` follows everything but a property.
            return left != Prop;
        }
        Next::LineEnd { .. } => {
            return matches!(left, Digit | NotSpace | Word);
        }
        Next::Single(s) => match s.atom {
            Atom::Type(t) => t,
            _ => return false,
        },
    };
    matches!(
        (left, right),
        (NotDigit, Digit)
            | (
                Digit,
                NotDigit | Space | NotWord | AnyNewline | Hspace | Vspace
            )
            | (NotSpace, Space | AnyNewline | Hspace | Vspace)
            | (Space, Digit | NotSpace | Word)
            | (NotWord, Digit | Word)
            | (Word, Space | NotWord | AnyNewline | Hspace | Vspace)
            | (Any, AnyNewline)
            | (AnyNewline, Digit | Space | Word | Any | Hspace)
            | (NotHspace, Hspace)
            | (
                Hspace,
                Digit | NotSpace | Word | NotHspace | AnyNewline | Vspace
            )
            | (NotVspace, AnyNewline | Vspace)
            | (Vspace, Digit | NotSpace | Word | Hspace | NotVspace)
    )
}

/// `catposstab`: whether the particular category is not part of the general.
fn outside(general: u8, particular: [u8; 2]) -> bool {
    general != particular[0]
}

/// The categories which `Alnum`, `Space` and `Word` are made of
/// (`posspropstab`).
fn members(kind: PropKind) -> ([u8; 3], [u8; 2]) {
    match kind {
        PropKind::Alnum => (*b"lnn", *b"nl"),
        PropKind::Space | PropKind::PerlSpace => (*b"zzc", *b"cc"),
        _ => (*b"lnp", *b"po"),
    }
}

/// `propposstab`: two properties which have nothing in common.
fn properties_disjoint(left: (PropKind, bool), right: (PropKind, bool)) -> bool {
    use PropKind::*;
    let (a_kind, a_negated) = left;
    let (b_kind, b_negated) = right;
    let same = a_negated == b_negated;
    let (a_prop, b_prop) = (!a_negated, !b_negated);
    // Whether a general category is none of the ones which `kind` is of.
    let general = |other: u8, kind: PropKind, kind_prop: bool| {
        let (list, _) = members(kind);
        other != list[0] && other != list[1] && (other != list[2] || !kind_prop)
    };
    let particular = |other: [u8; 2], kind: PropKind, kind_prop: bool| {
        let (list, extra) = members(kind);
        outside(list[0], other) && outside(list[1], other) && (other != extra || !kind_prop)
    };
    let special = |k: PropKind| matches!(k, Alnum | Space | PerlSpace | Word);
    match (a_kind, b_kind) {
        (Lamp, Lamp) | (Alnum, Alnum) | (Word, Word) | (UniversalName, UniversalName) => !same,
        (Space | PerlSpace, Space | PerlSpace) => !same,
        (Lamp, Alnum) | (Alnum, Lamp) => !same,
        (Lamp, Space | PerlSpace) | (Space | PerlSpace, Lamp) => a_prop && b_prop,
        (Alnum, Space | PerlSpace) | (Space | PerlSpace, Alnum) => a_prop && b_prop,
        (Space | PerlSpace, Word) | (Word, Space | PerlSpace) => a_prop && b_prop,
        (General(x), General(y)) => (x != y) == same,
        (Particular(x), Particular(y)) => (x != y) == same,
        // Only the script counts, also where `sc:` and `scx:` take other
        // characters.
        (Script(x), Script(y)) => (x != y) == same,
        (General(x), Particular(y)) => b_prop && outside(x, y) == same,
        (Particular(x), General(y)) => a_prop && outside(y, x) == same,
        (k, General(y)) if special(k) => b_prop && a_prop == general(y, k, a_prop),
        (General(x), k) if special(k) => a_prop && b_prop == general(x, k, b_prop),
        (k, Particular(y)) if special(k) => b_prop && a_prop == particular(y, k, a_prop),
        (Particular(x), k) if special(k) => a_prop && b_prop == particular(x, k, b_prop),
        _ => false,
    }
}

impl<'a> Scan<'a> {
    fn link(&self, at: usize) -> usize {
        match self.program.ops.get(at) {
            Some(Op::Open(open)) => at + open.next as usize,
            Some(Op::Alt { next }) => at + *next as usize,
            _ => at,
        }
    }

    fn is_alt(&self, at: usize) -> bool {
        matches!(self.program.ops.get(at), Some(Op::Alt { .. }))
    }

    /// Past the `Ket` of the group which has `at` as an opening or a branch.
    fn past(&self, mut at: usize) -> usize {
        loop {
            at = self.link(at);
            if !self.is_alt(at) {
                return at + 1;
            }
        }
    }

    /// `compare_opcodes()`: whether nothing from `at` on can begin with what
    /// `base` takes.
    fn follows(&mut self, mut at: usize, base: Base<'a>) -> bool {
        self.left = self.left.saturating_sub(1);
        if self.left == 0 {
            return false;
        }
        let program = self.program;
        let mut entered = false;
        loop {
            if self.is_alt(at) {
                while self.is_alt(at) {
                    at = self.link(at);
                }
            }
            let Some(&op) = program.ops.get(at) else {
                return false;
            };
            let (next, can_be_empty) = match op {
                Op::End => return base.greedy,
                Op::Ket {
                    kind: KetKind::Once | KetKind::Possessive,
                    back,
                } => {
                    if !base.greedy {
                        return false;
                    }
                    let Some(Op::Open(open)) = program.ops.get(at - back as usize) else {
                        return false;
                    };
                    match open.group {
                        Group::Plain { capture } => {
                            if capture != super::NONE && self.has_recurse {
                                return false;
                            }
                        }
                        Group::Atomic => return !entered,
                        // The run may end earlier if another script would
                        // follow, so only one character is kept.
                        Group::Script => {
                            if !matches!(base.single.atom, Atom::Char { ref cases, .. } if cases.len() <= 2)
                            {
                                return false;
                            }
                        }
                        Group::Look(look) => return look.atomic && !entered,
                        Group::Condition => {}
                    }
                    at += 1;
                    continue;
                }
                Op::Open(open)
                    if !open.empty
                        && !open.possessive
                        && matches!(open.group, Group::Plain { .. } | Group::Atomic) =>
                {
                    let mut next = self.link(at);
                    let mut branch = at + 1;
                    while self.is_alt(next) {
                        if !self.follows(branch, base) {
                            return false;
                        }
                        branch = next + 1;
                        next = self.link(next);
                    }
                    at = branch;
                    entered = true;
                    continue;
                }
                Op::BraZero { .. } => {
                    let group = at + 1;
                    let plain = matches!(
                        program.ops.get(group),
                        Some(Op::Open(o)) if !o.empty
                            && !o.possessive
                            && matches!(o.group, Group::Plain { .. } | Group::Atomic)
                    );
                    if !plain || !self.follows(self.past(group), base) {
                        return false;
                    }
                    at += 1;
                    continue;
                }
                Op::One(single) => {
                    let Some(s) = program.singles.get(single as usize) else {
                        return false;
                    };
                    (Next::Single(s), false)
                }
                Op::Repeat(single, repeat) => {
                    let Some(s) = program.singles.get(single as usize) else {
                        return false;
                    };
                    (Next::Single(s), repeat.min == 0)
                }
                Op::Assert(super::Assert::End) => (Next::End, false),
                Op::Assert(super::Assert::Dollar { multiline }) => {
                    (Next::LineEnd { multiline }, false)
                }
                Op::Assert(super::Assert::EndOrNewline) => {
                    (Next::LineEnd { multiline: false }, false)
                }
                _ => return false,
            };
            if let Next::Single(s) = next
                && matches!(s.atom, Atom::Type(Type::AnyByte))
            {
                return false;
            }
            if !disjoint(base.single, next, can_be_empty, self.program.utf) {
                return false;
            }
            self.changes |= changes(base.single, next, self.program.newline);
            if !can_be_empty {
                return true;
            }
            at += 1;
        }
    }
}

/// Whether no character of the repeated item can be taken by what follows.
fn disjoint(base: &Single, next: Next, can_be_empty: bool, utf: bool) -> bool {
    // A list of characters is looked at one by one.
    let chars = |chars: &[u32], other: Next| {
        chars.iter().all(|&c| match other {
            Next::End => true,
            Next::LineEnd { multiline } => !multiline && !is_vspace(c),
            Next::Single(s) => match &s.atom {
                // PCRE2 never finds `\p{Xuc}` or a bidi class apart from a
                // character.
                Atom::Prop {
                    kind: PropKind::UniversalName | PropKind::Bidi,
                    ..
                } => false,
                // These are not looked at.
                Atom::Type(Type::Any | Type::AllAny | Type::Grapheme) => false,
                // Any vertical space, whatever `\R` takes.
                Atom::Type(Type::AnyNewline) => !is_vspace(c),
                // `\w` is looked up below 255 only.
                Atom::Type(Type::Word) => c >= 255 || !s.set.contains(c),
                Atom::Class { above: false } => c > 255 || !s.set.contains(c),
                _ => !s.set.contains(c),
            },
        })
    };
    if let Atom::Char { cases: list, .. } = &base.atom {
        return chars(list, next);
    }
    if let Next::Single(s) = next
        && let Atom::Char { cases: list, .. } = &s.atom
    {
        return chars(list, Next::Single(base));
    }
    // With UTF the class which takes all above 255 is not compared as a map.
    let map = |s: &Single| match s.atom {
        Atom::Class { above } => !above || !utf,
        _ => false,
    };
    let next_map = matches!(next, Next::Single(s) if map(s));
    if map(base) || next_map {
        let (class, other) = match next {
            Next::Single(s) if !map(base) => (s, base),
            Next::Single(s) => (base, s),
            _ => return false,
        };
        return match &other.atom {
            Atom::Class { .. } => low_disjoint(class, other),
            Atom::XClass {
                negated,
                has_prop,
                has_map,
                ..
            } => {
                if *has_prop {
                    false
                } else if !has_map {
                    // Nothing below 256 is listed.
                    !negated || can_be_empty
                } else {
                    low_disjoint(class, other)
                }
            }
            Atom::Type(
                Type::NotDigit
                | Type::Digit
                | Type::NotSpace
                | Type::Space
                | Type::NotWord
                | Type::Word,
            ) => low_disjoint(class, other),
            _ => false,
        };
    }
    match (&base.atom, next) {
        (
            &Atom::Prop { negated, kind },
            Next::Single(Single {
                atom:
                    Atom::Prop {
                        negated: n,
                        kind: k,
                    },
                ..
            }),
        ) => properties_disjoint((kind, negated), (*k, *n)),
        (Atom::Prop { .. }, Next::End) => true,
        (&Atom::Type(t), next) => types_disjoint(t, next),
        _ => false,
    }
}

/// Whether giving nothing back changes what a repeat matches: the library's
/// tables take some items for disjoint which are not.
fn changes(base: &Single, next: Next, newline: Newline) -> bool {
    let (low, high) = (&base.set.low, &base.set.high);
    match next {
        Next::Single(s) => {
            low.iter().zip(s.set.low).any(|(a, b)| a & b != 0)
                || high
                    .iter()
                    .any(|&(a, b)| s.set.high.iter().any(|&(c, d)| a <= d && c <= b))
        }
        Next::LineEnd { .. } => {
            let ends: &[u32] = match newline {
                Newline::Cr | Newline::CrLf => &[13],
                Newline::Lf => &[10],
                Newline::Nul => &[0],
                Newline::AnyCrLf => &[10, 13],
                Newline::Any => &[10, 11, 12, 13, 0x85, 0x2028, 0x2029],
            };
            ends.iter().any(|&c| base.set.contains(c))
        }
        Next::End => false,
    }
}

/// Makes the repeats possessive which can be.
pub(super) fn possessify(program: &mut Program, has_recurse: bool) {
    let mut found = Vec::new();
    let mut scan = Scan {
        program,
        has_recurse,
        left: 1000,
        changes: false,
    };
    for (at, op) in program.ops.iter().enumerate() {
        let Op::Repeat(single, repeat) = *op else {
            continue;
        };
        let Some(single) = program.singles.get(single as usize) else {
            continue;
        };
        if repeat.greed == Greed::Possessive
            || (!single.is_class() && repeat.min == repeat.max && repeat.min > 1)
            || matches!(single.atom, Atom::Type(Type::AnyByte))
        {
            continue;
        }
        let base = Base {
            single,
            greedy: repeat.greed == Greed::Greedy,
        };
        if scan.follows(at + 1, base) {
            found.push(at);
        }
    }
    program.possessed_more = scan.changes;
    for at in found {
        if let Some(Op::Repeat(_, repeat)) = program.ops.get_mut(at) {
            repeat.greed = Greed::Possessive;
        }
    }
}
