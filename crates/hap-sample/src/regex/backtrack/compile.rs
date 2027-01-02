//! `compile_branch()` and `compile_regex()` of PCRE2 10.42: the items of the
//! pattern as they were read become the program, with PCRE2's choice of items,
//! its way of copying repeated groups and what it notes on the way for the
//! checks before a match (the first and the required code unit).

use std::sync::Arc;

use super::super::parse::{
    CASELESS, Condition, DOTALL, Esc, Greed as Written, Item, Look as LookAt, MULTILINE, Name,
    Newline, Parsed, Property, UCP, UNGREEDY, UNLIMITED, UTF, Verb,
};
use super::super::set::{self, Mode, Set};
use super::super::tree;
use super::super::ucp;
use super::risk;
use super::{
    Assert, Atom, CharSet, Greed, Group, KetKind, Look, NONE, Op, Open, Program, PropKind, Repeat,
    Single, Test, Type, possess, study,
};

/// `REQ_UNSET`, `REQ_NONE`, `REQ_CASELESS` and `REQ_VARY`.
pub(super) const UNSET: u32 = u32::MAX;
pub(super) const NOT_FIXED: u32 = u32::MAX - 1;
pub(super) const REQ_CASELESS: u32 = 1;
const VARY: u32 = 2;

/// The most items a program may have. The size of a pattern is bounded before,
/// so this only keeps a mistake from taking the memory.
const MOST_OPS: usize = 1 << 18;

/// A code unit a match starts with or has to have.
#[derive(Debug, Clone, Copy)]
pub(super) struct Unit {
    pub c: u32,
    pub flags: u32,
}

impl Unit {
    const UNSET: Unit = Unit { c: 0, flags: UNSET };

    pub(super) fn known(self) -> bool {
        self.flags < NOT_FIXED
    }
}

/// What `compile_branch()` tells the group about its branches.
#[derive(Debug, Clone, Copy)]
struct Facts {
    /// Something is taken whatever way it matches.
    takes: bool,
    first: Unit,
    required: Unit,
}

/// The items of an `OP_OPEN` which the caller knows.
struct Head {
    group: Group,
    /// The test of a condition which is not an assertion.
    test: Option<Test>,
    /// The length of the first branch of a lookbehind.
    behind: u32,
}

struct Compiler<'a> {
    pattern: &'a [u8],
    parsed: &'a Parsed,
    mode: Mode,
    at: usize,
    ops: Vec<Op>,
    singles: Vec<Arc<Single>>,
    names: Vec<Vec<u32>>,
    lists: Vec<Vec<u32>>,
    vary: u32,
    had_accept: bool,
    had_recurse: bool,
    had_prune_or_skip: bool,
    has_then: bool,
    has_cr_or_lf: bool,
    backref_map: u32,
    top_backref: u32,
    /// The capture groups which are open, with the depth of assertions.
    open: Vec<(u32, u32)>,
    assert_depth: u32,
}

/// The state of one branch.
struct Branch {
    first: Unit,
    required: Unit,
    /// What they were before the last item, for a repeat which allows none.
    zero_first: Unit,
    zero_required: Unit,
    takes: bool,
    matched_char: bool,
    had_accept: bool,
    group_sets_first: bool,
    /// What the last group or call told about taking a character.
    group_takes: bool,
}

impl Branch {
    fn new() -> Branch {
        Branch {
            first: Unit::UNSET,
            required: Unit::UNSET,
            zero_first: Unit::UNSET,
            zero_required: Unit::UNSET,
            takes: false,
            matched_char: false,
            had_accept: false,
            group_sets_first: false,
            group_takes: false,
        }
    }

    fn save(&mut self) {
        self.zero_first = self.first;
        self.zero_required = self.required;
    }

    /// An item which cannot be a first code unit.
    fn no_first(&mut self) {
        if self.first.flags == UNSET {
            self.first.flags = NOT_FIXED;
        }
    }
}

fn atom_of(singles: &[Arc<Single>], single: u32) -> Option<&Atom> {
    singles.get(single as usize).map(|s| &s.atom)
}

fn length(of: usize) -> u32 {
    u32::try_from(of).unwrap_or(NONE)
}

impl Compiler<'_> {
    fn single(&mut self, set: &Set, atom: Atom) -> u32 {
        let set = CharSet::new(set);
        self.singles.push(Single { set, atom }.shared());
        length(self.singles.len() - 1)
    }

    fn one(&mut self, set: &Set, atom: Atom) {
        let single = self.single(set, atom);
        self.ops.push(Op::One(single));
    }

    fn kind(&mut self, kind: Type, set: &Set) {
        self.one(set, Atom::Type(kind));
    }

    /// The other cases of a character, itself among them.
    fn cases(&self, c: u32) -> Vec<u32> {
        let mut chars = vec![c];
        // Only ASCII letters have another case then, and a list of 10,000
        // caseless expressions asks for each of theirs.
        if !self.mode.utf && !self.mode.ucp {
            if let Ok(byte) = u8::try_from(c)
                && byte.is_ascii_alphabetic()
            {
                chars.push(c ^ 0x20);
            }
            return chars;
        }
        for r in self.mode.fold(set::one(c)).iter() {
            let (a, b) = (u32::from(r.start()), u32::from(r.end()));
            chars.extend((a..=b).filter(|&o| o != c));
        }
        chars
    }

    fn newlines(&self) -> Set {
        match self.parsed.settings.newline {
            Newline::Cr => set::one(13),
            Newline::Lf | Newline::CrLf => set::one(10),
            Newline::Nul => set::one(0),
            Newline::AnyCrLf => {
                let mut set = set::one(10);
                set.union(&set::one(13));
                set
            }
            Newline::Any => self.mode.vspace(),
        }
    }

    /// `.` without `(?s)`, and `\N`. With CR LF alone as the newline, the
    /// matcher looks at both.
    fn any(&mut self) {
        let set = if self.parsed.settings.newline == Newline::CrLf {
            self.mode.negate(set::empty())
        } else {
            self.mode.negate(self.newlines())
        };
        self.kind(Type::Any, &set);
    }

    fn all(&mut self, kind: Type) {
        let set = self.mode.negate(set::empty());
        self.kind(kind, &set);
    }

    /// A literal character (`NORMAL_CHAR`).
    fn literal(&mut self, c: u32, caseless: bool, branch: &mut Branch) {
        let wide = self.mode.utf || self.mode.ucp;
        let chars = if caseless { self.cases(c) } else { vec![c] };
        let many = chars.len() > 2;
        if let Some(kept) = Single::kept(&chars, caseless) {
            self.singles.push(kept);
            self.ops.push(Op::One(length(self.singles.len() - 1)));
        } else {
            let mut set = set::empty();
            for &o in &chars {
                set.union(&set::one(o));
            }
            self.one(
                &set,
                Atom::Char {
                    cases: chars.into(),
                    caseless,
                },
            );
        }
        if many && wide {
            // `OP_PROP` with `PT_CLIST`.
            if branch.first.flags == UNSET {
                branch.first.flags = NOT_FIXED;
                branch.zero_first.flags = NOT_FIXED;
            }
            return;
        }
        let mut units = [0u8; 4];
        let units: &[u8] = match char::from_u32(c) {
            Some(ch) if self.mode.utf => ch.encode_utf8(&mut units).as_bytes(),
            _ => {
                units[0] = c as u8;
                &units[..1]
            }
        };
        let (head, last) = (u32::from(units[0]), u32::from(units[units.len() - 1]));
        self.has_cr_or_lf |= head == 13 || head == 10;
        let option = if caseless { REQ_CASELESS } else { 0 };
        if branch.first.flags == UNSET {
            branch.zero_first.flags = NOT_FIXED;
            branch.zero_required = branch.required;
            if units.len() == 1 || option == 0 {
                branch.first = Unit {
                    c: head,
                    flags: option,
                };
                if units.len() != 1 {
                    branch.required = Unit {
                        c: last,
                        flags: self.vary,
                    };
                }
            } else {
                branch.first.flags = NOT_FIXED;
                branch.required.flags = NOT_FIXED;
            }
        } else {
            branch.save();
            if units.len() == 1 || option == 0 {
                branch.required = Unit {
                    c: last,
                    flags: option | self.vary,
                };
            }
        }
    }

    /// The scripts have no character in common by `sc:`, so the first one
    /// tells them apart, whichever of its names was written.
    fn script(name: &'static str) -> PropKind {
        let mode = Mode {
            utf: true,
            ucp: false,
        };
        let set = mode.property(Property::ScriptOnly(name));
        let first = set.and_then(|s| s.ranges().first().map(|r| u32::from(r.start())));
        PropKind::Script(first.unwrap_or_default())
    }

    fn property_kind(property: Property) -> PropKind {
        let two = |a: u8, b: u8| PropKind::Particular([a, b]);
        match property {
            Property::Digit => two(b'n', b'd'),
            Property::Space => PropKind::Space,
            Property::Word => PropKind::Word,
            Property::Alnum => PropKind::Alnum,
            Property::Letter => PropKind::General(b'l'),
            Property::Lower => two(b'l', b'l'),
            Property::Upper => two(b'l', b'u'),
            Property::Control => two(b'c', b'c'),
            Property::ScriptOnly(name) => Self::script(name),
            Property::Named(name) => match name.as_bytes() {
                b"any" => PropKind::Any,
                b"l&" | b"lc" => PropKind::Lamp,
                [a @ (b'c' | b'l' | b'm' | b'n' | b'p' | b's' | b'z')] => PropKind::General(*a),
                b"xan" => PropKind::Alnum,
                b"xsp" => PropKind::Space,
                b"xps" => PropKind::PerlSpace,
                b"xwd" => PropKind::Word,
                b"xuc" => PropKind::UniversalName,
                [a @ (b'c' | b'l' | b'm' | b'n' | b'p' | b's' | b'z'), b] => two(*a, *b),
                _ if name.starts_with("bidi") && name.len() > 4 && name != "bidic" => {
                    PropKind::Bidi
                }
                _ => {
                    let listed = |list: &str| list.split(' ').any(|n| n == name);
                    if listed(ucp::SCRIPTS) || listed(ucp::SCRIPTS_WITH_EXTENSIONS) {
                        Self::script(name)
                    } else {
                        PropKind::Boolean
                    }
                }
            },
        }
    }

    /// A class, from the item after its opening.
    fn class(&mut self, negated: bool, options: u32, branch: &mut Branch) -> Option<()> {
        let caseless = options & CASELESS != 0;
        let items = &self.parsed.items;
        let rest = items.get(self.at..)?;
        let end = rest.iter().position(|i| *i == Item::ClassEnd)?;
        let inside = &rest[..end];
        self.at += end + 1;
        match *inside {
            [Item::Literal(c)] if !negated => {
                self.literal(c, caseless, branch);
                return Some(());
            }
            [Item::Literal(c)] => {
                branch.zero_required = branch.required;
                branch.no_first();
                branch.zero_first = branch.first;
                let chars = if caseless { self.cases(c) } else { vec![c] };
                let mut set = set::empty();
                for &o in &chars {
                    set.union(&set::one(o));
                }
                let set = self.mode.negate(set);
                self.one(&set, Atom::Not);
                return Some(());
            }
            // The two cases of a character are that character without case.
            [Item::Literal(c), Item::Literal(d)] if !negated => {
                let cases = self.cases(c);
                let other = if (self.mode.utf || self.mode.ucp) && c > 127 {
                    cases.get(1).copied().unwrap_or(c)
                } else if c < 128 && (c as u8).is_ascii_alphabetic() {
                    c ^ 32
                } else {
                    c
                };
                let many = (self.mode.utf || self.mode.ucp)
                    && self
                        .mode
                        .fold(set::one(c))
                        .iter()
                        .map(|r| r.len())
                        .sum::<usize>()
                        > 2;
                if !many && other != c && d == other {
                    self.literal(c, true, branch);
                    return Some(());
                }
            }
            _ => {}
        }

        let mut rest = inside.iter().chain(std::iter::once(&Item::ClassEnd));
        let set = tree::class(self.mode, &mut rest, negated, caseless)?;

        // What `compile_branch()` notes to choose the item.
        let mut listed = set::empty();
        let (mut has_prop, mut has_map, mut flip, mut all_wide) = (false, false, false, false);
        let (mut last, mut range) = (0, false);
        let add = |add: Set, listed: &mut Set, has_map: &mut bool| {
            let mut low = add.clone();
            low.intersect(&set::span(0, 0xff));
            *has_map |= !low.ranges().is_empty();
            if self.mode.utf {
                let mut high = add;
                high.intersect(&set::span(0x100, 0x10ffff));
                listed.union(&high);
            }
        };
        for item in inside {
            match *item {
                Item::Range => range = true,
                Item::Literal(c) => {
                    let from = if range { last } else { c };
                    (last, range) = (c, false);
                    self.has_cr_or_lf |= matches!(c, 10 | 13) || matches!(from, 10 | 13);
                    let chars = set::span(from, c);
                    let chars = if caseless {
                        self.mode.fold(chars)
                    } else {
                        chars
                    };
                    add(chars, &mut listed, &mut has_map);
                }
                Item::Escape(escape) => {
                    has_map = true;
                    match escape {
                        Esc::NotDigit | Esc::NotSpace | Esc::NotWord => flip = true,
                        Esc::Hspace | Esc::NotHspace | Esc::Vspace | Esc::NotVspace => {
                            add(self.mode.escape(escape)?, &mut listed, &mut has_map);
                        }
                        _ => {}
                    }
                }
                Item::Posix { negated, class } => {
                    flip = negated;
                    if self.mode.ucp && (8..=10).contains(&class) {
                        has_prop = true;
                    } else {
                        has_map = true;
                        all_wide |= self.mode.ucp && self.mode.utf && negated;
                    }
                }
                Item::Property { .. } => has_prop = true,
                _ => {}
            }
        }
        let extended = has_prop || !listed.ranges().is_empty() || all_wide;
        let atom = if extended && (self.mode.ucp || has_prop || !flip) {
            if all_wide || (self.mode.utf && flip && !negated && !self.mode.ucp) {
                listed.union(&set::span(0x100, 0x10ffff));
            }
            Atom::XClass {
                negated,
                has_prop,
                has_map,
                listed: listed
                    .iter()
                    .map(|r| (u32::from(r.start()), u32::from(r.end())))
                    .collect(),
            }
        } else {
            Atom::Class {
                above: negated != flip,
            }
        };
        branch.no_first();
        branch.save();
        self.one(&set, atom);
        Some(())
    }

    fn name_text(&self, name: Name) -> &[u8] {
        self.pattern
            .get(name.offset..name.offset + name.len)
            .unwrap_or_default()
    }

    /// The numbers of the groups of a name, and whether several have it.
    fn named(&self, name: Name) -> (Vec<u32>, bool) {
        let wanted = self.name_text(name);
        let mut duplicate = false;
        let numbers: Vec<u32> = self
            .parsed
            .names
            .iter()
            .filter(|n| self.name_text(n.name) == wanted)
            .map(|n| {
                duplicate |= n.duplicate;
                n.number
            })
            .collect();
        (numbers, duplicate)
    }

    fn list(&mut self, numbers: Vec<u32>) -> u32 {
        self.lists.push(numbers);
        length(self.lists.len() - 1)
    }

    fn reference(&mut self, group: u32, list: bool, options: u32) {
        self.ops.push(Op::Ref {
            group,
            list,
            caseless: options & CASELESS != 0,
            repeat: None,
        });
        if !list {
            self.backref_map |= if group < 32 { 1 << group } else { 1 };
            self.top_backref = self.top_backref.max(group);
        }
    }

    fn condition(&mut self, condition: Condition) -> Option<Option<Test>> {
        Some(match condition {
            Condition::Assert => None,
            Condition::Define { .. } => Some(Test::Always(false)),
            Condition::Version(holds) => Some(Test::Always(holds)),
            Condition::Number { group, .. } => {
                self.top_backref = self.top_backref.max(group);
                Some(Test::Group(group))
            }
            Condition::Named(name)
            | Condition::RecursionNamed(name)
            | Condition::RecursionNumber(name) => {
                let call = matches!(condition, Condition::RecursionNamed(_));
                let (numbers, duplicate) = self.named(name);
                match numbers.first() {
                    Some(&n) if !duplicate => Some(if call {
                        Test::Recursion(n)
                    } else {
                        Test::Group(n)
                    }),
                    Some(_) => {
                        let list = self.list(numbers);
                        Some(if call {
                            Test::AnyRecursion(list)
                        } else {
                            Test::AnyGroup(list)
                        })
                    }
                    None => {
                        let digits = self.name_text(name).get(1..)?;
                        let number = digits
                            .iter()
                            .fold(0u32, |n, &d| n * 10 + u32::from(d.wrapping_sub(b'0')));
                        Some(Test::Recursion(if number == 0 { NONE } else { number }))
                    }
                }
            }
        })
    }

    /// The branches of a group, up to and with its `Ket`.
    fn group(&mut self, head: Head, mut options: u32) -> Option<Facts> {
        let start = self.ops.len();
        let capture = match head.group {
            Group::Plain { capture } if capture != NONE => Some(capture),
            _ => None,
        };
        if let Some(number) = capture {
            self.open.push((number, self.assert_depth));
        }
        let lookbehind = matches!(head.group, Group::Look(l) if l.behind);
        self.ops.push(Op::Open(Open {
            group: head.group,
            empty: false,
            possessive: false,
            next: 0,
        }));
        if let Some(test) = head.test {
            self.ops.push(Op::Test(test));
        }
        let mut behind = head.behind;
        let mut facts = Facts {
            takes: true,
            first: Unit::UNSET,
            required: Unit::UNSET,
        };
        let mut previous = start;
        loop {
            if lookbehind && behind > 0 {
                self.ops.push(Op::Reverse(behind));
            }
            let branch = self.branch(&mut options)?;
            facts.takes &= branch.takes;
            merge(&mut facts, &branch, previous == start);
            let ended = match self.parsed.items.get(self.at) {
                Some(Item::Alt { behind: next }) => {
                    behind = *next;
                    false
                }
                _ => true,
            };
            self.at += 1;
            let here = self.ops.len();
            match self.ops.get_mut(previous) {
                Some(Op::Open(open)) => open.next = length(here - previous),
                Some(Op::Alt { next }) => *next = length(here - previous),
                _ => return None,
            }
            if ended {
                self.ops.push(Op::Ket {
                    kind: KetKind::Once,
                    back: length(here - start),
                });
                break;
            }
            self.ops.push(Op::Alt { next: 0 });
            previous = here;
        }
        if capture.is_some() {
            self.open.pop();
        }
        Some(facts)
    }

    /// The items of a branch, up to the `Alt` or `Ket` which ends it.
    fn branch(&mut self, options: &mut u32) -> Option<Facts> {
        let mut b = Branch::new();
        // Where the item which may be repeated starts.
        let mut previous = self.ops.len();
        let mut previous_takes;
        loop {
            if self.ops.len() > MOST_OPS {
                return None;
            }
            let item = self.parsed.items.get(self.at);
            let repeated = matches!(item, Some(Item::Repeat { .. }));
            if !repeated {
                previous = self.ops.len();
                b.takes |= b.matched_char && !b.had_accept;
            }
            if matches!(item, None | Some(Item::Ket | Item::Alt { .. })) {
                return Some(Facts {
                    takes: b.takes,
                    first: b.first,
                    required: b.required,
                });
            }
            let item = item?;
            self.at += 1;
            previous_takes = b.matched_char;
            b.matched_char = false;
            let caseless = *options & CASELESS != 0;
            let multiline = *options & MULTILINE != 0;
            match *item {
                Item::Circumflex => {
                    if multiline && b.first.flags == UNSET {
                        b.first.flags = NOT_FIXED;
                        b.zero_first.flags = NOT_FIXED;
                    }
                    self.ops.push(Op::Assert(Assert::Circumflex { multiline }));
                }
                Item::Dollar => self.ops.push(Op::Assert(Assert::Dollar { multiline })),
                Item::Dot => {
                    b.matched_char = true;
                    b.no_first();
                    b.save();
                    if *options & DOTALL != 0 {
                        self.all(Type::AllAny);
                    } else {
                        self.any();
                    }
                }
                Item::Class { negated } => {
                    b.matched_char = true;
                    self.class(negated, *options, &mut b)?;
                }
                Item::Literal(c) => {
                    b.matched_char = true;
                    self.literal(c, caseless, &mut b);
                }
                Item::Escape(escape) => {
                    if escape.consumes() {
                        b.matched_char = true;
                        b.no_first();
                    }
                    b.save();
                    match escape {
                        Esc::StartSubject => {
                            self.ops.push(Op::Assert(Assert::SubjectStart));
                        }
                        Esc::StartMatch => self.ops.push(Op::Assert(Assert::MatchStart)),
                        Esc::End => self.ops.push(Op::Assert(Assert::End)),
                        Esc::EndOrNewline => {
                            self.ops.push(Op::Assert(Assert::EndOrNewline));
                        }
                        Esc::Boundary | Esc::NotBoundary => {
                            let negated = escape == Esc::NotBoundary;
                            self.ops.push(Op::Assert(Assert::Boundary { negated }));
                        }
                        Esc::KeepOut => self.ops.push(Op::KeepOut),
                        Esc::NotNewline => self.any(),
                        // One code unit, which without UTF is a character.
                        Esc::CodeUnit if self.mode.utf => self.all(Type::AnyByte),
                        Esc::CodeUnit => self.all(Type::AllAny),
                        Esc::Grapheme => self.all(Type::Grapheme),
                        Esc::AnyNewline => {
                            let set = if self.parsed.settings.bsr_anycrlf {
                                let mut set = set::one(10);
                                set.union(&set::one(13));
                                set
                            } else {
                                self.mode.vspace()
                            };
                            self.kind(Type::AnyNewline, &set);
                        }
                        _ => {
                            let kind = match escape {
                                Esc::NotDigit => Type::NotDigit,
                                Esc::Digit => Type::Digit,
                                Esc::NotSpace => Type::NotSpace,
                                Esc::Space => Type::Space,
                                Esc::NotWord => Type::NotWord,
                                Esc::Word => Type::Word,
                                Esc::NotHspace => Type::NotHspace,
                                Esc::Hspace => Type::Hspace,
                                Esc::NotVspace => Type::NotVspace,
                                Esc::Vspace => Type::Vspace,
                                _ => return None,
                            };
                            let set = self.mode.escape(escape)?;
                            self.kind(kind, &set);
                        }
                    }
                }
                Item::Property { negated, property } => {
                    b.matched_char = true;
                    b.no_first();
                    b.save();
                    let kind = Self::property_kind(property);
                    if kind == PropKind::Any && !negated {
                        self.all(Type::AllAny);
                    } else {
                        let set = self.mode.property(property)?;
                        let set = if negated { self.mode.negate(set) } else { set };
                        self.one(&set, Atom::Prop { negated, kind });
                    }
                }
                Item::Backref { group, .. } => {
                    b.no_first();
                    b.zero_first = b.first;
                    self.reference(group, false, *options);
                }
                Item::BackrefNamed(name) => {
                    let (numbers, duplicate) = self.named(name);
                    let &first = numbers.first()?;
                    if duplicate {
                        for &n in &numbers {
                            self.backref_map |= if n < 32 { 1 << n } else { 1 };
                            self.top_backref = self.top_backref.max(n);
                        }
                        b.no_first();
                        let list = self.list(numbers);
                        self.reference(list, true, *options);
                    } else {
                        b.no_first();
                        b.zero_first = b.first;
                        self.reference(first, false, *options);
                    }
                }
                Item::Recurse { group, .. } => self.recurse(group, &mut b),
                Item::RecurseNamed(name) => {
                    let &first = self.named(name).0.first()?;
                    self.recurse(first, &mut b);
                }
                Item::Capture(number) => {
                    let group = Group::Plain { capture: number };
                    self.nested(group, None, 0, true, *options, &mut b)?;
                }
                Item::NoCapture => {
                    let group = Group::Plain { capture: NONE };
                    self.nested(group, None, 0, true, *options, &mut b)?;
                }
                Item::Atomic => {
                    self.nested(Group::Atomic, None, 0, true, *options, &mut b)?;
                }
                Item::ScriptRun => {
                    self.nested(Group::Script, None, 0, true, *options, &mut b)?;
                }
                Item::Look { look, behind, .. } => {
                    let look = match look {
                        LookAt::Ahead => (false, false, true),
                        LookAt::AheadNot => (false, true, true),
                        LookAt::AheadNonAtomic => (false, false, false),
                        LookAt::Behind => (true, false, true),
                        LookAt::BehindNot => (true, true, true),
                        LookAt::BehindNonAtomic => (true, false, false),
                    };
                    let look = Look {
                        behind: look.0,
                        negated: look.1,
                        atomic: look.2,
                    };
                    // `(?!)` which is not repeated is `(*FAIL)`.
                    if !look.behind
                        && look.negated
                        && matches!(self.parsed.items.get(self.at), Some(Item::Ket))
                        && !matches!(
                            self.parsed.items.get(self.at + 1),
                            Some(Item::Repeat { .. })
                        )
                    {
                        self.at += 1;
                        self.ops.push(Op::Fail);
                    } else {
                        self.assert_depth += 1;
                        let group = Group::Look(look);
                        self.nested(group, None, behind, false, *options, &mut b)?;
                        self.assert_depth -= 1;
                    }
                }
                Item::Conditional(condition) => {
                    let test = self.condition(condition)?;
                    let note = !matches!(condition, Condition::Define { .. });
                    self.nested(Group::Condition, test, 0, note, *options, &mut b)?;
                }
                Item::Verb { verb, ref name } => match verb {
                    Verb::Accept => {
                        self.had_accept = true;
                        b.had_accept = true;
                        for &(number, depth) in self.open.iter().rev() {
                            if depth < self.assert_depth {
                                break;
                            }
                            self.ops.push(Op::Close(number));
                        }
                        self.ops.push(if self.assert_depth > 0 {
                            Op::AssertAccept
                        } else {
                            Op::Accept
                        });
                        b.no_first();
                    }
                    Verb::Fail => self.ops.push(Op::Fail),
                    _ => {
                        let name = match name {
                            Some(name) => {
                                self.names.push(name.clone());
                                length(self.names.len() - 1)
                            }
                            None => NONE,
                        };
                        self.had_prune_or_skip |= matches!(verb, Verb::Prune | Verb::Skip);
                        self.has_then |= verb == Verb::Then;
                        self.ops.push(match verb {
                            Verb::Commit => Op::Commit(name),
                            Verb::Prune => Op::Prune(name),
                            Verb::Skip => Op::Skip(name),
                            Verb::Then => Op::Then(name),
                            _ => Op::Mark(name),
                        });
                    }
                },
                Item::Options(new) => *options = new,
                // Nothing asks to be called.
                Item::Callout { .. } => {}
                Item::Repeat {
                    min, max, greed, ..
                } => {
                    let max = if max == UNLIMITED { NONE } else { max };
                    let greedy_default = if *options & UNGREEDY != 0 {
                        Greed::Lazy
                    } else {
                        Greed::Greedy
                    };
                    let greed = match greed {
                        Written::Possessive => Greed::Possessive,
                        Written::Greedy => greedy_default,
                        Written::Lazy if greedy_default == Greed::Lazy => Greed::Greedy,
                        Written::Lazy => Greed::Lazy,
                    };
                    b.matched_char |= previous_takes && min > 0;
                    if min == 0 {
                        b.first = b.zero_first;
                        b.required = b.zero_required;
                    }
                    let repeat = Repeat { min, max, greed };
                    self.repeat(previous, repeat, &mut b)?;
                    if min != max {
                        self.vary |= VARY;
                    }
                }
                Item::ClassEnd
                | Item::Range
                | Item::Posix { .. }
                | Item::Alt { .. }
                | Item::Ket => {
                    return None;
                }
            }
        }
    }

    fn recurse(&mut self, group: u32, b: &mut Branch) {
        self.ops.push(Op::Recurse(group));
        b.group_sets_first = false;
        self.had_recurse = true;
        b.no_first();
        b.zero_first = b.first;
    }

    /// `GROUP_PROCESS`: a group in a branch, and what it adds to the facts
    /// about the branch.
    fn nested(
        &mut self,
        group: Group,
        test: Option<Test>,
        behind: u32,
        note_empty: bool,
        options: u32,
        b: &mut Branch,
    ) -> Option<()> {
        let start = self.ops.len();
        let vary = self.vary;
        let head = Head {
            group,
            test,
            behind,
        };
        let mut sub = self.group(head, options)?;
        b.group_takes = sub.takes;
        let condition = group == Group::Condition;
        if note_empty && !condition && sub.takes {
            b.matched_char = true;
        }
        let define = condition && !note_empty;
        if condition && !define {
            let second = start + usize::try_from(self.next(start)?).ok()?;
            if matches!(self.ops.get(second), Some(Op::Alt { .. })) {
                b.matched_char |= sub.takes;
            } else {
                sub.first.flags = NOT_FIXED;
                sub.required.flags = NOT_FIXED;
            }
        }
        if define {
            return Some(());
        }
        b.save();
        b.group_sets_first = false;
        match group {
            Group::Look(look) => {
                if !look.behind && !look.negated && sub.required.known() && sub.first.known() {
                    b.required = sub.required;
                }
            }
            _ => {
                if b.first.flags == UNSET && sub.first.flags != UNSET {
                    if sub.first.known() {
                        b.first = sub.first;
                        b.group_sets_first = true;
                    } else {
                        b.first.flags = NOT_FIXED;
                    }
                    b.zero_first.flags = NOT_FIXED;
                } else if sub.first.known() && !sub.required.known() {
                    sub.required = Unit {
                        c: sub.first.c,
                        flags: sub.first.flags | vary,
                    };
                }
                if sub.required.known() {
                    b.required = sub.required;
                }
            }
        }
        Some(())
    }

    fn next(&self, at: usize) -> Option<u32> {
        match self.ops.get(at)? {
            Op::Open(open) => Some(open.next),
            Op::Alt { next } => Some(*next),
            _ => None,
        }
    }

    fn copy(&mut self, from: usize, len: usize) -> Option<()> {
        if self.ops.len() + len > MOST_OPS {
            return None;
        }
        self.ops.extend_from_within(from..from + len);
        Some(())
    }

    /// Opens a `(?:` around copies which may be left out.
    fn wrap_open(&mut self, pending: &mut Vec<usize>) {
        pending.push(self.ops.len());
        self.ops.push(Op::Open(Open {
            group: Group::Plain { capture: NONE },
            empty: false,
            possessive: false,
            next: 0,
        }));
    }

    fn close(&mut self, open: usize, kind: KetKind) -> Option<()> {
        let here = self.ops.len();
        let Some(Op::Open(o)) = self.ops.get_mut(open) else {
            return None;
        };
        o.next = length(here - open);
        self.ops.push(Op::Ket {
            kind,
            back: length(here - open),
        });
        Some(())
    }

    /// The items from `from` become the inside of a new group.
    fn enclose(
        &mut self,
        from: usize,
        group: Group,
        possessive: bool,
        kind: KetKind,
    ) -> Option<()> {
        let next = 0;
        let open = Open {
            group,
            empty: false,
            possessive,
            next,
        };
        self.ops.insert(from, Op::Open(open));
        self.close(from, kind)
    }

    /// A repeat of the items from `previous` on.
    fn repeat(&mut self, previous: usize, repeat: Repeat, b: &mut Branch) -> Option<()> {
        let Repeat { min, max, greed } = repeat;
        let possessive = greed == Greed::Possessive;
        let greed = if possessive { Greed::Greedy } else { greed };
        let once = min == 1 && max == 1;
        match *self.ops.get(previous)? {
            Op::One(single) if !self.singles.get(single as usize)?.is_class() => {
                if once {
                    return Some(());
                }
                let atom = &self.singles.get(single as usize)?.atom;
                if let &Atom::Char {
                    ref cases,
                    caseless,
                } = atom
                    && cases.len() <= 2
                    && min > 1
                {
                    // The first unit of a character of several does not do.
                    let c = *cases.first()?;
                    if !self.mode.utf || c < 128 {
                        let option = if caseless { REQ_CASELESS } else { 0 };
                        b.required = Unit {
                            c,
                            flags: self.vary | option,
                        };
                    }
                }
                self.ops.pop();
                if max == 0 {
                    return Some(());
                }
                if min == 0 {
                    self.ops
                        .push(Op::Repeat(single, Repeat { min, max, greed }));
                } else if min == 1 {
                    if max == NONE {
                        self.ops
                            .push(Op::Repeat(single, Repeat { min, max, greed }));
                    } else {
                        self.ops.push(Op::One(single));
                        let rest = Repeat {
                            min: 0,
                            max: max - 1,
                            greed,
                        };
                        self.ops.push(Op::Repeat(single, rest));
                    }
                } else {
                    let exact = Repeat {
                        min,
                        max: min,
                        greed: Greed::Greedy,
                    };
                    self.ops.push(Op::Repeat(single, exact));
                    if max != min {
                        let rest = Repeat {
                            min: 0,
                            max: if max == NONE { NONE } else { max - min },
                            greed,
                        };
                        self.ops.push(Op::Repeat(single, rest));
                    }
                }
                // An item of a type which is kept before the rest has no
                // possessive form with it: the two are made atomic.
                // PCRE2 has types, and characters with more than one case as
                // a property, which is a type too.
                let typed = !matches!(
                    atom_of(&self.singles, single)?,
                    Atom::Not | Atom::Char { .. }
                ) || matches!(
                    atom_of(&self.singles, single)?,
                    Atom::Char { cases, .. } if cases.len() > 2
                );
                if possessive && typed && min == 1 && max != NONE && max > 1 {
                    self.enclose(previous, Group::Atomic, false, KetKind::Once)?;
                } else if possessive {
                    // What is exact has nothing to give back.
                    let mut at = previous;
                    match self.ops.get(at)? {
                        Op::One(_) => at += 1,
                        Op::Repeat(_, r) if r.min == r.max => at += 1,
                        _ => {}
                    }
                    if let Some(Op::Repeat(_, r)) = self.ops.get_mut(at) {
                        r.greed = Greed::Possessive;
                    }
                }
                Some(())
            }
            Op::One(single) => {
                if max == 0 {
                    self.ops.pop();
                } else if !once {
                    let greed = if possessive { Greed::Possessive } else { greed };
                    *self.ops.get_mut(previous)? = Op::Repeat(single, Repeat { min, max, greed });
                }
                Some(())
            }
            Op::Ref { .. } => {
                if max == 0 {
                    self.ops.pop();
                    return Some(());
                }
                if once {
                    return Some(());
                }
                if let Some(Op::Ref { repeat, .. }) = self.ops.get_mut(previous) {
                    *repeat = Some(Repeat { min, max, greed });
                }
                if possessive {
                    self.enclose(previous, Group::Atomic, false, KetKind::Once)?;
                }
                Some(())
            }
            Op::Fail => Some(()),
            Op::Recurse(_) => {
                if once && !possessive {
                    return Some(());
                }
                let mut at = previous;
                let (mut min, mut max) = (min, max);
                if min > 0 && (min != 1 || max != NONE) {
                    let copies = if min == max { min - 1 } else { min };
                    for _ in 0..copies {
                        self.copy(at, 1)?;
                        at += 1;
                    }
                    if min == max {
                        if possessive {
                            self.enclose(previous, Group::Atomic, false, KetKind::Once)?;
                        }
                        return Some(());
                    }
                    if max != NONE {
                        max -= min;
                    }
                    min = 0;
                }
                self.enclose(at, Group::Plain { capture: NONE }, false, KetKind::Once)?;
                // The call takes no character, as far as this goes.
                b.group_takes = false;
                let repeat = Repeat { min, max, greed };
                self.repeat_group(previous, at, repeat, possessive, b)
            }
            Op::Open(_) => {
                if once && !possessive {
                    return Some(());
                }
                self.repeat_group(
                    previous,
                    previous,
                    Repeat { min, max, greed },
                    possessive,
                    b,
                )
            }
            // Nothing else can be repeated.
            _ => Some(()),
        }
    }

    /// A repeat of the group which opens at `at`. A possessive repeat of the
    /// whole encloses what is from `from` on.
    fn repeat_group(
        &mut self,
        from: usize,
        mut at: usize,
        repeat: Repeat,
        mut possessive: bool,
        b: &mut Branch,
    ) -> Option<()> {
        let Repeat {
            min,
            mut max,
            greed,
        } = repeat;
        let lazy = greed == Greed::Lazy;
        let Some(&Op::Open(open)) = self.ops.get(at) else {
            return None;
        };
        let len = self.ops.len() - at;
        // A group which is only defined is not repeated.
        let defined_only = open.group == Group::Condition
            && self.ops.get(at + 1) == Some(&Op::Test(Test::Always(false)))
            && !matches!(
                self.ops.get(at + usize::try_from(open.next).ok()?),
                Some(Op::Alt { .. })
            );
        if defined_only {
            return Some(());
        }
        if matches!(open.group, Group::Look(_)) && max == NONE {
            max = min.saturating_add(1);
        }
        let mut pending = Vec::new();
        let mut zero = None;
        if min == 0 {
            if max <= 1 || max == NONE {
                if max == 0 {
                    self.ops.insert(at, Op::SkipZero);
                    return Some(());
                }
                zero = Some(at);
                self.ops.insert(at, Op::BraZero { lazy });
                at += 1;
            } else {
                self.ops.insert(at, Op::BraZero { lazy });
                at += 1;
                pending.push(at);
                self.ops.insert(
                    at,
                    Op::Open(Open {
                        group: Group::Plain { capture: NONE },
                        empty: false,
                        possessive: false,
                        next: 0,
                    }),
                );
                at += 1;
            }
            if max != NONE {
                max -= 1;
            }
        } else {
            if min > 1 {
                if b.group_sets_first && !b.required.known() {
                    b.required = b.first;
                }
                for _ in 1..min {
                    self.copy(at, len)?;
                }
            }
            if max != NONE {
                max -= min;
            }
        }
        if max != NONE {
            for i in (1..=max).rev() {
                self.ops.push(Op::BraZero { lazy });
                if i != 1 {
                    self.wrap_open(&mut pending);
                }
                self.copy(at, len)?;
            }
            while let Some(open) = pending.pop() {
                self.close(open, KetKind::Once)?;
            }
        } else {
            let ket = self.ops.len() - 1;
            let Some(&Op::Ket { back, .. }) = self.ops.get(ket) else {
                return None;
            };
            let bra = ket - usize::try_from(back).ok()?;
            let Some(&Op::Open(mut open)) = self.ops.get(bra) else {
                return None;
            };
            if open.group == Group::Atomic && possessive {
                open.group = Group::Plain { capture: NONE };
            }
            let mut kind = if lazy { KetKind::Min } else { KetKind::Max };
            // The end of an atomic group or a script run tells by itself
            // that nothing was matched.
            let plain = !matches!(open.group, Group::Atomic | Group::Script);
            if plain {
                open.empty = !b.group_takes;
                if open.group == Group::Condition
                    && !matches!(
                        self.ops.get(bra + usize::try_from(open.next).ok()?),
                        Some(Op::Alt { .. })
                    )
                {
                    open.empty = true;
                }
                if possessive {
                    kind = KetKind::Possessive;
                }
            }
            *self.ops.get_mut(ket)? = Op::Ket { kind, back };
            let wrapped = possessive && open.group == Group::Condition;
            if possessive && plain {
                if !wrapped {
                    open.possessive = true;
                }
                if let Some(zero) = zero {
                    *self.ops.get_mut(zero)? = Op::PossessiveZero;
                }
            }
            *self.ops.get_mut(bra)? = Op::Open(open);
            if wrapped {
                *self.ops.get_mut(ket)? = Op::Ket {
                    kind: KetKind::Once,
                    back,
                };
                let group = Group::Plain { capture: NONE };
                self.enclose(bra, group, true, KetKind::Possessive)?;
                if let Some(Op::Open(outer)) = self.ops.get_mut(bra) {
                    outer.empty = open.empty;
                }
            }
            if possessive && min < 2 && open.group != Group::Script {
                possessive = false;
            }
        }
        if possessive {
            self.enclose(from, Group::Atomic, false, KetKind::Once)?;
        }
        Some(())
    }
}

/// What the branches of a group have in common (`compile_regex()`).
fn merge(group: &mut Facts, branch: &Facts, is_first: bool) {
    if is_first {
        group.first = branch.first;
        group.required = branch.required;
        return;
    }
    let mut branch_required = branch.required;
    if group.first.flags != branch.first.flags || group.first.c != branch.first.c {
        if group.first.known() && !group.required.known() {
            group.required = group.first;
        }
        group.first.flags = NOT_FIXED;
    }
    if !group.first.known() && branch.first.known() && !branch_required.known() {
        branch_required = branch.first;
    }
    if (group.required.flags & !VARY) != (branch_required.flags & !VARY)
        || group.required.c != branch_required.c
    {
        group.required.flags = NOT_FIXED;
    } else {
        group.required = Unit {
            c: branch_required.c,
            flags: group.required.flags | branch_required.flags,
        };
    }
}

/// The program of a pattern, or `None` for what there are no tables for: a
/// property which is not known, or a script run.
pub(crate) fn compile(pattern: &[u8], parsed: &Parsed) -> Option<Program> {
    let mode = Mode {
        utf: parsed.options & UTF != 0,
        ucp: parsed.options & UCP != 0,
    };
    let mut compiler = Compiler {
        pattern,
        parsed,
        mode,
        at: 0,
        // Most patterns are a row of single characters: an item each, and
        // the group around them all.
        ops: Vec::with_capacity(parsed.items.len() + 3),
        singles: Vec::with_capacity(parsed.items.len()),
        names: Vec::new(),
        lists: Vec::new(),
        vary: 0,
        had_accept: false,
        had_recurse: false,
        had_prune_or_skip: false,
        has_then: false,
        has_cr_or_lf: false,
        backref_map: 0,
        top_backref: 0,
        open: Vec::new(),
        assert_depth: 0,
    };
    let head = Head {
        group: Group::Plain { capture: NONE },
        test: None,
        behind: 0,
    };
    let mut facts = compiler.group(head, parsed.options)?;
    compiler.ops.push(Op::End);
    if compiler.had_accept {
        facts.required = Unit {
            c: 0,
            flags: NOT_FIXED,
        };
    }
    let settings = &parsed.settings;
    let limit = |set: Option<u32>, default: u32| set.map_or(default, |v| v.min(default));
    let mut program = Program {
        ops: compiler.ops,
        singles: compiler.singles,
        names: compiler.names,
        lists: compiler.lists,
        start: Default::default(),
        choices: Default::default(),
        newline: settings.newline,
        utf: mode.utf,
        ucp: mode.ucp,
        possessed_more: false,
        has_cr_or_lf: compiler.has_cr_or_lf,
        has_then: compiler.has_then,
        not_empty: settings.not_empty,
        not_empty_at_start: settings.not_empty_at_start,
        groups: parsed.groups,
        openings: Vec::new(),
        word: CharSet::default(),
        // As the library of the reference is built.
        match_limit: limit(settings.limit_match, 10_000_000),
        depth_limit: limit(settings.limit_depth, 10_000_000),
        heap_limit: limit(settings.limit_heap, 20_000_000),
    };
    let mut openings = vec![0; program.groups as usize + 1];
    for (at, op) in program.ops.iter().enumerate().rev() {
        if let Op::Open(Open {
            group: Group::Plain { capture },
            ..
        }) = *op
            && let Some(opening) = openings.get_mut(capture as usize)
        {
            *opening = length(at);
        }
    }
    program.openings = openings;
    program.word = if mode.ucp {
        CharSet::new(&mode.property(Property::Word)?)
    } else {
        CharSet::ascii_word()
    };
    if !settings.no_auto_possess {
        possess::possessify(&mut program, compiler.had_recurse);
    }
    let notes = study::Notes {
        takes: facts.takes,
        first: facts.first,
        required: facts.required,
        no_start_opt: settings.no_start_opt,
        no_dotstar_anchor: settings.no_dotstar_anchor,
        backref_map: compiler.backref_map,
        top_backref: compiler.top_backref,
        had_accept: compiler.had_accept,
        had_prune_or_skip: compiler.had_prune_or_skip,
        duplicate_numbers: parsed.duplicated_numbers,
    };
    program.start = study::study(&program, &notes);
    // Kept for as long as the rule which has the pattern.
    program.ops.shrink_to_fit();
    program.singles.shrink_to_fit();
    program.choices = risk::Choices::of(&program.ops);
    Some(program)
}
