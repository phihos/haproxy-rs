//! What is found out about a program to rule out a subject or a place of it
//! without trying a match: `is_anchored()`, `is_startline()` and
//! `find_firstassertedcu()` of `pcre2_compile.c`, and `pcre2_study.c`.

use super::super::set::{self, Mode};
use super::compile::{NOT_FIXED, REQ_CASELESS, UNSET, Unit};
use super::{Assert, Atom, Group, NONE, Op, Program, Repeat, Single, Start, Type};

/// What the compiler saw, which the program alone does not tell.
pub(super) struct Notes {
    pub takes: bool,
    pub first: Unit,
    pub required: Unit,
    pub no_start_opt: bool,
    pub no_dotstar_anchor: bool,
    pub backref_map: u32,
    pub top_backref: u32,
    pub had_accept: bool,
    pub had_prune_or_skip: bool,
    pub duplicate_numbers: bool,
}

/// More groups than this and no least length is looked for.
const MAX_CACHE_BACKREF: u32 = 128;

/// A walk over the program.
struct Walk<'a> {
    program: &'a Program,
    notes: &'a Notes,
}

#[derive(Clone, Copy)]
struct Context {
    /// The groups around which can be referred to.
    groups: u32,
    atomic: u32,
    in_assertion: bool,
}

/// Whether a branch can start at a place: what was found of its first item.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Bits {
    Fail,
    Done,
    Continue,
}

impl Walk<'_> {
    fn op(&self, at: usize) -> Op {
        self.program.ops.get(at).copied().unwrap_or(Op::End)
    }

    /// Where the branch or group which opens at `at` ends.
    fn link(&self, at: usize) -> usize {
        match self.op(at) {
            Op::Open(open) => at + open.next as usize,
            Op::Alt { next } => at + next as usize,
            _ => at,
        }
    }

    /// The openings of the branches of the group at `at`.
    fn branches(&self, at: usize) -> impl Iterator<Item = usize> {
        std::iter::successors(Some(at), |&branch| {
            let next = self.link(branch);
            matches!(self.op(next), Op::Alt { .. }).then_some(next)
        })
    }

    /// Past the `Ket` of the group which opens at `at`.
    fn past(&self, at: usize) -> usize {
        let last = self.branches(at).last().unwrap_or(at);
        self.link(last) + 1
    }

    fn two_branches(&self, at: usize) -> bool {
        matches!(self.op(self.link(at)), Op::Alt { .. })
    }

    /// `first_significant_code()`.
    fn significant(&self, mut at: usize, skip_assertions: bool) -> usize {
        loop {
            match self.op(at) {
                Op::Open(open) => match open.group {
                    Group::Look(look) if (look.behind || look.negated) && skip_assertions => {
                        at = self.past(at);
                    }
                    Group::Condition
                        if self.op(at + 1) == Op::Test(super::Test::Always(false))
                            && !self.two_branches(at) =>
                    {
                        at = self.past(at);
                    }
                    _ => return at,
                },
                Op::Assert(Assert::Boundary { .. }) if skip_assertions => at += 1,
                Op::Test(_) | Op::Mark(_) => at += 1,
                Op::Commit(name) | Op::Prune(name) | Op::Skip(name) | Op::Then(name)
                    if name != NONE =>
                {
                    at += 1;
                }
                // The library skips only the first branch of the group which
                // is left out.
                Op::SkipZero => at = self.link(at + 1) + 1,
                _ => return at,
            }
        }
    }

    /// A repeat without bounds of an item of one character, as `.*` is.
    fn any_repeated(&self, at: usize, wanted: Type, context: Context) -> Option<bool> {
        let Op::Repeat(
            single,
            Repeat {
                min: 0, max: NONE, ..
            },
        ) = self.op(at)
        else {
            return None;
        };
        let atom = &self.program.singles.get(single as usize)?.atom;
        let kind = match atom {
            Atom::Type(kind) => *kind,
            Atom::Prop { .. } => Type::Prop,
            _ => return None,
        };
        Some(
            kind == wanted
                && context.groups & self.notes.backref_map == 0
                && context.atomic == 0
                && !self.notes.had_prune_or_skip
                && !context.in_assertion
                && !self.notes.no_dotstar_anchor,
        )
    }

    /// Whether a match at the start of the subject is the only one (`anchored`)
    /// or whether a match starts where a line does.
    fn starts(&self, group: usize, context: Context, anchored: bool) -> bool {
        self.branches(group).all(|branch| {
            let mut at = self.significant(branch + 1, false);
            if !anchored
                && let Op::Open(open) = self.op(at)
                && open.group == Group::Condition
                && !open.empty
            {
                // Only an assertion will do as a condition.
                at += 1;
                if matches!(self.op(at), Op::Test(_) | Op::Fail) {
                    return false;
                }
                let inside = Context {
                    in_assertion: true,
                    ..context
                };
                if !self.starts(at, inside, anchored) {
                    return false;
                }
                at = self.significant(self.past(at), false);
            }
            match self.op(at) {
                Op::Open(open) => match open.group {
                    Group::Plain { capture: NONE } => self.starts(at, context, anchored),
                    Group::Plain { capture } => {
                        let bit = if capture < 32 { 1 << capture } else { 1 };
                        let inside = Context {
                            groups: context.groups | bit,
                            ..context
                        };
                        self.starts(at, inside, anchored)
                    }
                    Group::Look(look) if !look.behind && !look.negated => {
                        let inside = Context {
                            in_assertion: true,
                            ..context
                        };
                        self.starts(at, inside, anchored)
                    }
                    Group::Condition => {
                        anchored && self.two_branches(at) && self.starts(at, context, anchored)
                    }
                    Group::Atomic => {
                        let inside = Context {
                            atomic: context.atomic + 1,
                            ..context
                        };
                        self.starts(at, inside, anchored)
                    }
                    Group::Look(_) | Group::Script => false,
                },
                Op::Repeat(..) => {
                    let wanted = if anchored { Type::AllAny } else { Type::Any };
                    self.any_repeated(at, wanted, context) == Some(true)
                }
                Op::Assert(Assert::Circumflex { multiline }) => !anchored || !multiline,
                Op::Assert(Assert::SubjectStart | Assert::MatchStart) => anchored,
                _ => false,
            }
        })
    }

    /// The character an item begins with for certain, its first code unit and
    /// whether it is taken without case.
    fn surely(&self, at: usize) -> Option<(u32, bool)> {
        let single = match self.op(at) {
            Op::One(single) => single,
            Op::Repeat(single, r)
                if r.min > 0 && (r.min == r.max && r.min > 1 || r.max == NONE && r.min == 1) =>
            {
                single
            }
            _ => return None,
        };
        match &self.program.singles.get(single as usize)?.atom {
            Atom::Char { cases, caseless } if cases.len() <= 2 => {
                let c = *cases.first()?;
                Some((first_unit(c, self.program.utf), *caseless))
            }
            _ => None,
        }
    }

    /// `find_firstassertedcu()`.
    fn asserted(&self, group: usize, in_assertion: bool) -> Option<(u32, bool)> {
        let mut found = None;
        for branch in self.branches(group) {
            let at = self.significant(branch + 1, true);
            let this = match self.op(at) {
                Op::Open(open) => {
                    let inside = match open.group {
                        Group::Plain { capture: NONE } if open.empty && !open.possessive => {
                            return None;
                        }
                        Group::Plain { .. } | Group::Atomic | Group::Script => in_assertion,
                        Group::Look(look) if !look.behind && !look.negated => true,
                        _ => return None,
                    };
                    self.asserted(at, inside)?
                }
                _ => {
                    let (c, caseless) = self.surely(at)?;
                    if !in_assertion || caseless && c >= 0x80 {
                        return None;
                    }
                    // A later branch is held to the unit alone.
                    match found {
                        Some((first, _)) if first != c => return None,
                        Some(first) => first,
                        None => (c, caseless),
                    }
                }
            };
            if found.is_some_and(|first| first != this) {
                return None;
            }
            found = Some(this);
        }
        found
    }

    /// `find_minlength()`: `None` where no length can be told.
    fn min_length(&self, group: usize, search: &mut Search) -> Option<u32> {
        let mut length = None;
        let mut branch_length: u32 = 0;
        let mut previous_capture: Option<(u32, u32)> = None;
        let mut previous_call: Option<(u32, u32)> = None;
        // Whether the branch calls a group it is inside of.
        let mut recursive = false;
        let Op::Open(open) = self.op(group) else {
            return None;
        };
        if open.empty {
            return Some(0);
        }
        search.count += 1;
        if search.count > 1001 {
            return None;
        }
        let mut at = group + 1;
        // Whether the next call is in a group which only wraps its repeat.
        let mut wrapped = false;
        loop {
            if branch_length >= 0xffff {
                branch_length = 0xffff;
                // To the end of this branch.
                while !matches!(self.op(at), Op::Alt { .. } | Op::Ket { .. } | Op::End) {
                    at = if matches!(self.op(at), Op::Open(_)) {
                        self.past(at)
                    } else {
                        at + 1
                    };
                }
            }
            match self.op(at) {
                Op::Alt { .. } | Op::Ket { .. } | Op::End => {
                    let shortest = match length {
                        None => branch_length,
                        Some(l) if !recursive && branch_length < l => branch_length,
                        Some(l) => l,
                    };
                    length = Some(shortest);
                    if !matches!(self.op(at), Op::Alt { .. }) || shortest == 0 {
                        return length;
                    }
                    at += 1;
                    branch_length = 0;
                    recursive = false;
                }
                Op::Open(open) => {
                    match open.group {
                        Group::Look(_) => {}
                        Group::Condition if !self.two_branches(at) => {}
                        // A call which is repeated is wrapped in a group.
                        Group::Plain { capture: NONE }
                            if !open.empty
                                && !open.possessive
                                && matches!(self.op(at + 1), Op::Recurse(_))
                                && matches!(self.op(at + 2), Op::Ket { .. }) =>
                        {
                            wrapped = true;
                            at += 1;
                            continue;
                        }
                        Group::Plain { capture } if capture != NONE => {
                            let known = previous_capture
                                .filter(|&(n, _)| n == capture && !self.notes.duplicate_numbers);
                            let length = match known {
                                Some((_, length)) => length,
                                None => self.min_length(at, search)?,
                            };
                            previous_capture = Some((capture, length));
                            branch_length = branch_length.saturating_add(length);
                        }
                        _ => {
                            branch_length =
                                branch_length.saturating_add(self.min_length(at, search)?);
                        }
                    }
                    at = self.past(at);
                    continue;
                }
                Op::Accept | Op::AssertAccept => return None,
                Op::BraZero { .. } | Op::PossessiveZero | Op::SkipZero => {
                    at = self.past(at + 1);
                    continue;
                }
                Op::One(single) => {
                    self.countable(single)?;
                    branch_length += 1;
                    at += 1;
                }
                Op::Repeat(_, repeat) => {
                    branch_length = branch_length.saturating_add(repeat.min);
                    at += 1;
                }
                Op::Ref {
                    group,
                    list,
                    repeat,
                    ..
                } => {
                    let shortest = if !list {
                        let (length, again) = self.referred(group, at, search)?;
                        recursive |= again;
                        length
                    } else if self.notes.duplicate_numbers {
                        0
                    } else {
                        let mut shortest = u32::MAX;
                        for &n in self.program.lists.get(group as usize)? {
                            let (length, again) = self.referred(n, at, search)?;
                            recursive |= again;
                            shortest = shortest.min(length);
                            if shortest == 0 {
                                break;
                            }
                        }
                        shortest
                    };
                    let times = repeat.map_or(1, |r| r.min);
                    branch_length = branch_length
                        .saturating_add(shortest.saturating_mul(times))
                        .min(0xffff);
                    at += 1;
                }
                Op::Recurse(group) => {
                    if let Some((_, length)) = previous_call.filter(|&(n, _)| n == group) {
                        branch_length = branch_length.saturating_add(length);
                    } else {
                        let start = self.opening(group)?;
                        let inside = at > start && at < self.past(start) - 1;
                        if inside || search.entered.contains(&start) {
                            recursive = true;
                        } else {
                            search.entered.push(start);
                            let length = self.min_length(start, search);
                            search.entered.pop();
                            let length = length?;
                            previous_call = Some((group, length));
                            branch_length = branch_length.saturating_add(length);
                        }
                    }
                    // Past the end of a group around the call.
                    at += 1 + usize::from(std::mem::take(&mut wrapped));
                }
                _ => at += 1,
            }
        }
    }

    /// `\C` with UTF takes a byte and not a character.
    fn countable(&self, single: u32) -> Option<()> {
        let item = self.program.singles.get(single as usize)?;
        (!matches!(item.atom, Atom::Type(Type::AnyByte))).then_some(())
    }

    /// Where the group of a number opens; 0 is the whole pattern.
    fn opening(&self, number: u32) -> Option<usize> {
        if number == 0 {
            return Some(0);
        }
        self.program
            .ops
            .iter()
            .position(|op| matches!(op, Op::Open(o) if o.group == Group::Plain { capture: number }))
    }

    /// The least length of a group which is referred to from `at`, and whether
    /// it is one which is being looked at.
    fn referred(&self, number: u32, at: usize, search: &mut Search) -> Option<(u32, bool)> {
        if let Some(&Some(length)) = search.cache.get(number as usize) {
            return Some((length, false));
        }
        let start = self.opening(number)?;
        let mut length = 0;
        let mut again = false;
        let end = self.past(start) - 1;
        let alone =
            !self.notes.duplicate_numbers
                || !self.program.ops.get(end..).unwrap_or_default().iter().any(
                    |op| matches!(op, Op::Open(o) if o.group == Group::Plain { capture: number }),
                );
        if alone {
            if at > start && at < end || search.entered.contains(&start) {
                again = true;
            } else {
                search.entered.push(start);
                let found = self.min_length(start, search);
                search.entered.pop();
                length = found?;
            }
        }
        if search.cache.len() <= number as usize {
            search.cache.resize(number as usize + 1, None);
        }
        if let Some(slot) = search.cache.get_mut(number as usize) {
            *slot = Some(length);
        }
        Some((length, again))
    }

    /// `set_start_bits()`: the bytes a match of the group at `group` can start
    /// with.
    fn start_bits(&self, group: usize, bits: &mut [u8; 32], depth: u32) -> Bits {
        if depth > 1000 {
            return Bits::Fail;
        }
        let utf = self.program.utf;
        let mut answer = Bits::Done;
        for branch in self.branches(group) {
            let mut at = branch + 1;
            loop {
                match self.op(at) {
                    Op::Alt { .. } | Op::Ket { .. } => {
                        answer = Bits::Continue;
                        break;
                    }
                    Op::Assert(
                        Assert::Boundary { .. } | Assert::Circumflex { multiline: false },
                    ) => {
                        at += 1;
                    }
                    Op::Open(open) => match open.group {
                        Group::Look(look) if look.behind || look.negated => at = self.past(at),
                        Group::Plain { .. } | Group::Atomic | Group::Script | Group::Look(_) => {
                            match self.start_bits(at, bits, depth + 1) {
                                Bits::Done => break,
                                Bits::Continue => at = self.past(at),
                                Bits::Fail => return Bits::Fail,
                            }
                        }
                        Group::Condition => return Bits::Fail,
                    },
                    Op::BraZero { .. } | Op::PossessiveZero => {
                        if self.start_bits(at + 1, bits, depth + 1) == Bits::Fail {
                            return Bits::Fail;
                        }
                        at = self.past(at + 1);
                    }
                    Op::SkipZero => at = self.past(at + 1),
                    Op::One(single) => {
                        let Some(item) = self.program.singles.get(single as usize) else {
                            return Bits::Fail;
                        };
                        if !item_bits(item, utf, false, bits) {
                            return Bits::Fail;
                        }
                        break;
                    }
                    Op::Repeat(single, repeat) => {
                        let Some(item) = self.program.singles.get(single as usize) else {
                            return Bits::Fail;
                        };
                        // An exact part is followed by the rest of the repeat,
                        // and looked at as one of its items.
                        if !item_bits(item, utf, repeat.min == 0, bits) {
                            return Bits::Fail;
                        }
                        if repeat.min > 0 {
                            break;
                        }
                        at += 1;
                    }
                    _ => return Bits::Fail,
                }
            }
        }
        answer
    }
}

struct Search {
    count: u32,
    entered: Vec<usize>,
    cache: Vec<Option<u32>>,
}

/// The first code unit of a character.
fn first_unit(c: u32, utf: bool) -> u32 {
    match char::from_u32(c) {
        Some(ch) if utf => {
            let mut units = [0; 4];
            ch.encode_utf8(&mut units);
            u32::from(units[0])
        }
        _ => c & 0xff,
    }
}

fn set_bit(bits: &mut [u8; 32], c: u32) {
    if let Some(byte) = bits.get_mut((c / 8) as usize) {
        *byte |= 1 << (c % 8);
    }
}

/// The bits of one item; false where it gives up.
fn item_bits(item: &Single, utf: bool, repeated: bool, bits: &mut [u8; 32]) -> bool {
    let set_all = |bits: &mut [u8; 32], list: &[u32]| {
        for &c in list {
            set_bit(bits, c);
        }
    };
    match &item.atom {
        Atom::Char { cases, caseless } => {
            if cases.len() > 2 {
                // `OP_PROP` with a list of cases, which a repeat has no bits
                // for.
                if repeated {
                    return false;
                }
                for &c in cases.iter() {
                    let unit = if utf {
                        first_unit(c, true)
                    } else {
                        c.min(0xff)
                    };
                    set_bit(bits, unit);
                }
                return true;
            }
            let taken = if *caseless { 2 } else { 1 };
            for &c in cases.iter().take(taken) {
                if utf || c < 256 {
                    set_bit(bits, first_unit(c, utf));
                }
            }
            true
        }
        Atom::Not | Atom::Prop { .. } => false,
        Atom::Type(kind) => match kind {
            Type::Hspace => {
                if utf {
                    set_all(bits, &[9, 32, 0xc2, 0xe1, 0xe2, 0xe3]);
                } else {
                    set_all(bits, &[9, 32, 0xa0]);
                }
                true
            }
            Type::Vspace | Type::AnyNewline => {
                if utf {
                    set_all(bits, &[10, 11, 12, 13, 0xc2, 0xe2]);
                } else {
                    set_all(bits, &[10, 11, 12, 13, 0x85]);
                }
                true
            }
            Type::Digit | Type::Space | Type::Word => {
                // With UTF the bytes below 128; above, the table of the
                // library has no such characters.
                let limit = if utf { 128 } else { 256 };
                for c in 0..limit {
                    if item.set.contains(c) {
                        set_bit(bits, c);
                    }
                }
                true
            }
            Type::NotDigit | Type::NotSpace | Type::NotWord => {
                let limit = if utf { 128 } else { 256 };
                for c in 0..limit {
                    if item.set.contains(c) {
                        set_bit(bits, c);
                    }
                }
                if utf {
                    for byte in bits.iter_mut().skip(24) {
                        *byte = 0xff;
                    }
                }
                true
            }
            _ => false,
        },
        Atom::Class { above } => {
            class_bits(item, utf, *above, bits);
            true
        }
        Atom::XClass {
            negated,
            has_prop,
            has_map,
            listed,
        } => {
            if *has_prop || *negated && !has_map {
                return false;
            }
            if utf && !negated {
                for &(a, b) in listed.iter() {
                    for unit in first_unit(a, true)..=first_unit(b, true) {
                        set_bit(bits, unit);
                    }
                }
                if *has_map {
                    class_bits(item, utf, false, bits);
                }
            } else {
                class_bits(item, utf, true, bits);
            }
            true
        }
    }
}

/// The map of a class as bytes; `above` for one which takes what is past 255.
fn class_bits(item: &Single, utf: bool, above: bool, bits: &mut [u8; 32]) {
    if !utf {
        for c in 0..256 {
            if item.set.contains(c) {
                set_bit(bits, c);
            }
        }
        return;
    }
    if above {
        for c in 0xc4..256 {
            set_bit(bits, c);
        }
    }
    for c in 0..256 {
        if item.set.contains(c) {
            set_bit(bits, if c < 128 { c } else { 0xc0 | (c >> 6) });
        }
    }
}

/// The other characters which `c` is without case, by Unicode.
fn other_cases(c: u8) -> Vec<u32> {
    let mode = Mode {
        utf: true,
        ucp: true,
    };
    let cases = mode.fold(set::one(u32::from(c)));
    cases
        .iter()
        .flat_map(|r| u32::from(r.start())..=u32::from(r.end()))
        .filter(|&o| o != u32::from(c))
        .collect()
}

/// The two bytes which `c` stands for without case.
fn pair(c: u32, caseless: bool, other: impl Fn(u8) -> u8) -> (u8, u8) {
    let c = c as u8;
    (c, if caseless { other(c) } else { c })
}

pub(super) fn study(program: &Program, notes: &Notes) -> Start {
    let walk = Walk { program, notes };
    let context = Context {
        groups: 0,
        atomic: 0,
        in_assertion: false,
    };
    let mut start = Start {
        anchored: walk.starts(0, context, true),
        ..Start::default()
    };
    if notes.no_start_opt {
        return start;
    }
    let (utf, ucp) = (program.utf, program.ucp);
    let lower = |c: u8| {
        if c.is_ascii_lowercase() {
            c ^ 32
        } else {
            c.to_ascii_lowercase()
        }
    };
    // The other case as the library has it for a byte: by its own table, or of
    // the character with that number where it takes Unicode's.
    let other_case = |c: u8| {
        if (utf || ucp) && c >= 128 {
            let others = other_cases(c);
            others
                .first()
                .and_then(|&o| u8::try_from(o).ok())
                .unwrap_or(c)
        } else {
            lower(c)
        }
    };

    let mut least = 0;
    let mut first = notes.first;
    if !first.known() {
        first = match walk.asserted(0, false) {
            Some((c, caseless)) => Unit {
                c,
                flags: if caseless { REQ_CASELESS } else { 0 },
            },
            None => Unit {
                c: 0,
                flags: NOT_FIXED,
            },
        };
    }
    if first.known() {
        let caseless = first.flags & REQ_CASELESS != 0
            && (first.c < 128 || !utf && !ucp && first.c < 255 || ucp && !utf);
        start.first = Some(pair(first.c, caseless, other_case));
        least += 1;
    } else if !start.anchored {
        start.start_of_line = walk.starts(0, context, false);
    }

    let required = notes.required;
    if required.known() && required.flags != UNSET {
        if !utf || !first.known() || first.c < 128 || required.c < 128 {
            least += 1;
        }
        if !start.anchored || required.flags & 2 != 0 {
            let caseless = required.flags & REQ_CASELESS != 0
                && (required.c < 128 || !utf && !ucp && required.c < 255 || ucp && !utf);
            start.required = Some(pair(required.c, caseless, other_case));
        }
    }

    if start.first.is_none() && !start.start_of_line {
        let mut bits = [0; 32];
        if walk.start_bits(0, &mut bits, 1) == Bits::Done {
            match one_of(&bits, utf, ucp, other_case) {
                Some((a, b))
                    if start
                        .required
                        .is_none_or(|(r, _)| r != a && b.is_none_or(|b| r != b)) =>
                {
                    start.first = Some((a, b.unwrap_or(a)));
                }
                _ => {
                    start.bits = Some(Box::new(bits));
                    least = least.max(1);
                }
            }
        }
    }

    let mut length = 0;
    if notes.takes && !notes.had_accept && notes.top_backref <= MAX_CACHE_BACKREF {
        let mut search = Search {
            count: 0,
            entered: Vec::new(),
            cache: Vec::new(),
        };
        length = walk.min_length(0, &mut search).unwrap_or(0).min(0xffff);
    }
    start.min_length = length.max(least);
    start
}

/// Whether a map holds a single character, or the two cases of one.
fn one_of(
    bits: &[u8; 32],
    utf: bool,
    ucp: bool,
    other_case: impl Fn(u8) -> u8,
) -> Option<(u8, Option<u8>)> {
    let mut set = (0..=255u8).filter(|&c| {
        bits.get(usize::from(c / 8))
            .is_some_and(|byte| byte & (1 << (c % 8)) != 0)
    });
    let (a, b, c) = (set.next()?, set.next(), set.next());
    // Two in one byte of the map are more than the library looks for.
    if c.is_some() || b.is_some_and(|b| b / 8 == a / 8) || utf && (a > 127 || b > Some(127)) {
        return None;
    }
    let Some(b) = b else {
        return Some((a, None));
    };
    let many = (utf || ucp) && other_cases(b).len() > 1;
    (!many && other_case(b) == a).then_some((a, Some(b)))
}
