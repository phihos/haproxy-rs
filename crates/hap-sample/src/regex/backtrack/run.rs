//! `match()` and `pcre2_match()` of PCRE2 10.42. A frame is what is kept of
//! the state to come back to; frames are made where the library makes them,
//! so that the limits end a match where they do there.

use std::cell::Cell;

use super::super::parse::Newline;
use super::super::{Captures, MAX_MATCH};
use super::grapheme::{self, Break};
use super::script;
use super::{Assert, Atom, Greed, Group, KetKind, NONE, Op, Open, Program, Repeat, Test, Type};

/// `REQ_CU_MAX`.
const FAR: usize = 5000;

const UNSET: (usize, usize) = (usize::MAX, usize::MAX);

/// The work a [`Program::try_find`] may do on `length` bytes: the places a
/// match is tried at, the frames made and an eighth of what repeats take. A
/// search which goes through the subject once or so stays below.
pub(in super::super) fn budget(length: usize) -> u64 {
    128 + 4 * length as u64
}

/// A limit was hit, or a call which would never end: the whole match fails.
struct Abort;

/// What a frame hands to the one it goes back to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rrc {
    NoMatch,
    Match,
    KetPossessive,
    Accept,
    Commit,
    Prune,
    Skip,
    SkipArg,
    Then,
}

impl Rrc {
    /// Returns of `(*COMMIT)`, `(*PRUNE)`, `(*SKIP)` and `(*THEN)`.
    fn verb(self) -> bool {
        matches!(
            self,
            Rrc::Commit | Rrc::Prune | Rrc::Skip | Rrc::SkipArg | Rrc::Then
        )
    }
}

#[derive(Debug, Clone, Copy)]
struct State {
    ip: usize,
    pos: usize,
    start_match: usize,
    mark: u32,
    /// The frame which opened the innermost group that is noted.
    group: u32,
    /// The group which is being called.
    recurse: u32,
    /// The highest group with a capture.
    top: u32,
    depth: u32,
}

/// What the group is which a frame was made for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    None,
    Capture(u32),
    NoCapture,
    Condition,
    Recurse(u32),
}

/// Where a frame goes on when something is handed back to it.
#[derive(Debug, Clone, Copy)]
enum Resume {
    /// The next branch of `(?:`, which is not the last.
    Branch,
    /// The next branch of a group.
    Group,
    BraZero,
    BraMinZero,
    Possessive {
        opening: usize,
        start: usize,
        matched: bool,
        zero: bool,
    },
    KetMin,
    KetMax,
    Recurse {
        branch: usize,
        number: u32,
    },
    Assert,
    AssertNot,
    Condition {
        branch: usize,
        positive: bool,
    },
    ConditionRepeated,
    Mark(u32),
    Commit,
    Prune,
    Skip,
    SkipArg(u32),
    Then(usize),
    Lazy {
        single: u32,
        count: u32,
        max: u32,
    },
    Greedy {
        single: u32,
        start: usize,
    },
    LazyRef {
        offset: u32,
        caseless: bool,
        count: u32,
        max: u32,
    },
    /// All repetitions of the reference are as long.
    GreedyRef {
        start: usize,
        length: usize,
    },
    GreedyRefUneven {
        offset: u32,
        caseless: bool,
        start: usize,
        min: u32,
        max: u32,
    },
}

#[derive(Debug, Clone, Copy)]
struct Frame {
    /// The state of the frame which made the next one.
    saved: State,
    resume: Resume,
    /// What the next frame was made for.
    kind: Kind,
    /// The captures which were changed since.
    trail: usize,
}

/// What `(*ACCEPT)` in an assertion keeps.
struct Accepted {
    groups: Vec<(usize, usize)>,
    top: u32,
    mark: u32,
}

/// What to do after an item.
enum Step {
    Go,
    Return(Rrc),
    Done,
}

/// What a search needs for going back, kept by each thread for the next one:
/// most searches take the same little.
#[derive(Default)]
struct Scratch {
    frames: Vec<Frame>,
    trail: Vec<(u32, (usize, usize))>,
    groups: Vec<(usize, usize)>,
}

/// The longest lists which are kept.
const MOST_KEPT: usize = 256;

thread_local! {
    static SCRATCH: Cell<Scratch> = Cell::default();
}

struct Machine<'a> {
    program: &'a Program,
    subject: &'a [u8],
    not_bol: bool,
    state: State,
    frames: Vec<Frame>,
    groups: Vec<(usize, usize)>,
    trail: Vec<(u32, (usize, usize))>,
    accepted: Accepted,
    calls: u32,
    /// What is left of the work this search may do, and whether it ran out.
    budget: u64,
    /// The places a match may still be tried at before this counts as out of
    /// work as well.
    places: u32,
    spent: bool,
    /// The most frames the memory allowed holds.
    capacity: u64,
    verb_pos: usize,
    verb_then: usize,
    verb_name: u32,
    verb_recurse: u32,
    skip_args: u32,
    ignore_skip_args: u32,
    end: usize,
}

impl Machine<'_> {
    fn op(&self, at: usize) -> Op {
        self.program.ops.get(at).copied().unwrap_or(Op::Fail)
    }

    fn open(&self, at: usize) -> Option<Open> {
        match self.op(at) {
            Op::Open(open) => Some(open),
            _ => None,
        }
    }

    fn link(&self, at: usize) -> usize {
        match self.op(at) {
            Op::Open(open) => at + open.next as usize,
            Op::Alt { next } => at + next as usize,
            _ => at,
        }
    }

    fn is_alt(&self, at: usize) -> bool {
        matches!(self.op(at), Op::Alt { .. })
    }

    /// The `Ket` of the group which has `at` as the start of a branch.
    fn ket(&self, mut at: usize) -> usize {
        loop {
            at = self.link(at);
            if !self.is_alt(at) {
                return at;
            }
        }
    }

    fn set(&mut self, number: u32, value: (usize, usize)) {
        let Some(group) = self.groups.get_mut(number as usize) else {
            return;
        };
        if !self.frames.is_empty() {
            self.trail.push((number, *group));
        }
        *group = value;
    }

    fn undo(&mut self, to: usize) {
        while self.trail.len() > to {
            let Some((number, value)) = self.trail.pop() else {
                return;
            };
            if let Some(group) = self.groups.get_mut(number as usize) {
                *group = value;
            }
        }
    }

    fn capture(&mut self, number: u32, value: (usize, usize)) {
        self.set(number, value);
        self.state.top = self.state.top.max(number);
    }

    fn group(&self, number: u32) -> Option<(usize, usize)> {
        if number > self.state.top {
            return None;
        }
        self.groups
            .get(number as usize)
            .copied()
            .filter(|&g| g != UNSET)
    }

    fn spend(&mut self, work: u64) -> Result<(), Abort> {
        match self.budget.checked_sub(work) {
            Some(left) => {
                self.budget = left;
                Ok(())
            }
            None => {
                self.spent = true;
                Err(Abort)
            }
        }
    }

    /// Counts the bytes a repeat took from `start`.
    fn took(&mut self, start: usize) -> Result<(), Abort> {
        self.spend((self.state.pos.abs_diff(start) / 8) as u64)
    }

    fn entered(&mut self) -> Result<(), Abort> {
        if self.calls >= self.program.match_limit {
            return Err(Abort);
        }
        self.calls += 1;
        self.spend(1)?;
        if self.state.depth >= self.program.depth_limit {
            return Err(Abort);
        }
        Ok(())
    }

    /// `RMATCH`: goes on at `ip` in a new frame.
    fn push(&mut self, resume: Resume, kind: Kind, ip: usize) -> Result<Step, Abort> {
        if u64::from(self.state.depth) + 1 >= self.capacity {
            return Err(Abort);
        }
        let index = u32::try_from(self.frames.len()).map_err(|_| Abort)?;
        self.frames.push(Frame {
            saved: self.state,
            resume,
            kind,
            trail: self.trail.len(),
        });
        self.state.ip = ip;
        self.state.depth += 1;
        match kind {
            Kind::None => {}
            Kind::Recurse(number) => {
                self.state.group = index;
                self.state.recurse = number;
            }
            _ => self.state.group = index,
        }
        self.entered()?;
        Ok(Step::Go)
    }

    /// The innermost noted group of a kind which `wanted` takes.
    fn find(&self, wanted: impl Fn(Kind) -> bool) -> Option<usize> {
        let mut at = self.state.group;
        while at != NONE {
            let frame = self.frames.get(at as usize)?;
            if wanted(frame.kind) {
                return Some(at as usize);
            }
            at = frame.saved.group;
        }
        None
    }

    fn byte(&self, at: usize) -> u8 {
        self.subject.get(at).copied().unwrap_or_default()
    }

    /// The character at `at` and its length (`GETCHARLEN`).
    fn char_at(&self, at: usize) -> (u32, usize) {
        let first = self.byte(at);
        if !self.program.utf || first < 0xc0 {
            return (u32::from(first), 1);
        }
        let more = match first {
            0xc0..=0xdf => 1,
            0xe0..=0xef => 2,
            _ => 3,
        };
        let mut c = u32::from(first) & (0x3f >> more);
        for i in 1..=more {
            c = (c << 6) | u32::from(self.byte(at + i) & 0x3f);
        }
        (c, 1 + more)
    }

    /// The start of the character before `at`.
    fn back(&self, at: usize) -> usize {
        let mut at = at.saturating_sub(1);
        if self.program.utf {
            while at > 0 && self.byte(at) & 0xc0 == 0x80 {
                at -= 1;
            }
        }
        at
    }

    /// The length of the newline at `at` (`IS_NEWLINE`).
    fn newline_at(&self, at: usize) -> Option<usize> {
        if at >= self.end {
            return None;
        }
        let pair = |a: u8, b: u8| self.byte(at) == a && at + 1 < self.end && self.byte(at + 1) == b;
        match self.program.newline {
            Newline::Cr => (self.byte(at) == 13).then_some(1),
            Newline::Lf => (self.byte(at) == 10).then_some(1),
            Newline::Nul => (self.byte(at) == 0).then_some(1),
            Newline::CrLf => pair(13, 10).then_some(2),
            newline @ (Newline::Any | Newline::AnyCrLf) => {
                let (c, len) = self.char_at(at);
                match c {
                    13 if pair(13, 10) => Some(2),
                    10 | 13 => Some(len),
                    11 | 12 | 0x85 | 0x2028 | 0x2029 if newline == Newline::Any => Some(len),
                    _ => None,
                }
            }
        }
    }

    /// Whether a newline ends at `at` (`WAS_NEWLINE`).
    fn newline_before(&self, at: usize) -> bool {
        match self.program.newline {
            Newline::Cr => at >= 1 && self.byte(at - 1) == 13,
            Newline::Lf => at >= 1 && self.byte(at - 1) == 10,
            Newline::Nul => at >= 1 && self.byte(at - 1) == 0,
            Newline::CrLf => at >= 2 && self.byte(at - 2) == 13 && self.byte(at - 1) == 10,
            newline @ (Newline::Any | Newline::AnyCrLf) => {
                at > 0
                    && match self.char_at(self.back(at)).0 {
                        10 | 13 => true,
                        11 | 12 | 0x85 | 0x2028 | 0x2029 => newline == Newline::Any,
                        _ => false,
                    }
            }
        }
    }

    /// Past the grapheme cluster which starts at `at`.
    fn cluster(&self, at: usize) -> usize {
        let (c, len) = self.char_at(at);
        let mut left = grapheme::class(c);
        let mut at = at + len;
        while at < self.end {
            let (c, len) = self.char_at(at);
            let right = grapheme::class(c);
            if !grapheme::joins(left, right) {
                break;
            }
            // Regional indicators go in pairs.
            if left == Break::RegionalIndicator && right == Break::RegionalIndicator {
                let mut before = self.back(at);
                let mut count = 0;
                while before > 0 {
                    before = self.back(before);
                    if grapheme::class(self.char_at(before).0) != Break::RegionalIndicator {
                        break;
                    }
                    count += 1;
                }
                if count % 2 != 0 {
                    break;
                }
            }
            if !(matches!(right, Break::Extend | Break::Zwj) && left == Break::Pictographic) {
                left = right;
            }
            at += len;
        }
        at.min(self.end)
    }

    /// Past what the item takes at `at`.
    fn take(&self, single: u32, at: usize) -> Option<usize> {
        if at >= self.end {
            return None;
        }
        let item = self.program.singles.get(single as usize)?;
        let (c, len) = self.char_at(at);
        let after = (at + len).min(self.end);
        // Past `\C` the place may be inside a character: `.` goes on to where
        // the next one starts, and no literal is found there.
        let past = || {
            let mut next = at + 1;
            while self.program.utf && next < self.end && self.byte(next) & 0xc0 == 0x80 {
                next += 1;
            }
            next
        };
        match item.atom {
            Atom::Type(Type::Any) => self.newline_at(at).is_none().then(past),
            Atom::Type(Type::AllAny) => Some(past()),
            Atom::Char { .. } if self.program.utf && self.byte(at) & 0xc0 == 0x80 => None,
            Atom::Type(Type::AnyByte) => Some(at + 1),
            Atom::Type(Type::Grapheme) => Some(self.cluster(at)),
            Atom::Type(Type::AnyNewline) if c == 13 => {
                Some(after + usize::from(after < self.end && self.byte(after) == 10))
            }
            _ => item.set.contains(c).then_some(after),
        }
    }

    /// Past the capture of `number`, taken again at `at`.
    fn again(&self, number: u32, caseless: bool, at: usize) -> Option<usize> {
        let (start, end) = self.group(number)?;
        let length = end.saturating_sub(start);
        if !caseless {
            let text = self.subject.get(start..start + length)?;
            let here = self.subject.get(at..at + length)?;
            return (text == here).then_some(at + length);
        }
        if !self.program.utf && !self.program.ucp {
            let text = self.subject.get(start..start + length)?;
            let here = self.subject.get(at..at + length)?;
            return text.eq_ignore_ascii_case(here).then_some(at + length);
        }
        let (mut from, mut at) = (start, at);
        while from < end {
            if at >= self.end {
                return None;
            }
            let (c, c_len) = self.char_at(from);
            let (d, d_len) = self.char_at(at);
            if c != d && !same_without_case(c, d) {
                return None;
            }
            from += c_len;
            at += d_len;
        }
        Some(at)
    }

    /// The group a reference is to: of a list, the first which has a capture.
    fn referred(&self, group: u32, list: bool) -> u32 {
        if !list {
            return group;
        }
        let numbers = self.program.lists.get(group as usize);
        let numbers = numbers.map_or(&[][..], Vec::as_slice);
        numbers
            .iter()
            .copied()
            .find(|&n| self.group(n).is_some())
            .or_else(|| numbers.first().copied())
            .unwrap_or_default()
    }

    fn is_word(&self, at: usize) -> bool {
        at < self.end && self.program.word.contains(self.char_at(at).0)
    }

    fn holds(&self, assert: Assert) -> bool {
        let pos = self.state.pos;
        let at_end_or_newline =
            || pos >= self.end || self.newline_at(pos).is_some_and(|n| pos + n == self.end);
        match assert {
            Assert::Circumflex { multiline: false } => pos == 0 && !self.not_bol,
            Assert::Circumflex { multiline: true } => {
                if pos == 0 {
                    !self.not_bol
                } else {
                    pos != self.end && self.newline_before(pos)
                }
            }
            Assert::Dollar { multiline: false } | Assert::EndOrNewline => at_end_or_newline(),
            Assert::Dollar { multiline: true } => pos >= self.end || self.newline_at(pos).is_some(),
            Assert::SubjectStart | Assert::MatchStart => pos == 0,
            Assert::End => pos >= self.end,
            Assert::Boundary { negated } => {
                let before = pos > 0 && self.is_word(self.back(pos));
                (before != self.is_word(pos)) != negated
            }
        }
    }

    /// Takes the items of a repeat which it takes at least, and goes on with
    /// the rest.
    fn repeat(&mut self, single: u32, repeat: Repeat) -> Result<Step, Abort> {
        let Repeat { min, max, greed } = repeat;
        let first = self.state.pos;
        for _ in 0..min {
            match self.take(single, self.state.pos) {
                Some(next) => self.state.pos = next,
                None => return Ok(Step::Return(Rrc::NoMatch)),
            }
        }
        self.took(first)?;
        let after = self.state.ip + 1;
        if min == max {
            self.state.ip = after;
            return Ok(Step::Go);
        }
        if greed == Greed::Lazy {
            let resume = Resume::Lazy {
                single,
                count: min,
                max,
            };
            return self.push(resume, Kind::None, after);
        }
        let start = self.state.pos;
        let mut count = min;
        // Most of the time of a search is in runs of plain bytes.
        if let Some(run) = self.bytes_of(single, max - min) {
            self.state.pos += run;
            count = max;
        }
        while count < max {
            match self.take(single, self.state.pos) {
                Some(next) => self.state.pos = next,
                None => break,
            }
            count += 1;
        }
        self.took(start)?;
        if greed == Greed::Possessive {
            self.state.ip = after;
            return Ok(Step::Go);
        }
        self.give_back(single, start)
    }

    /// How many of at most `most` bytes from here the item takes, if it takes
    /// each byte by itself and only by what it is.
    fn bytes_of(&self, single: u32, most: u32) -> Option<usize> {
        if self.program.utf {
            return None;
        }
        let item = self.program.singles.get(single as usize)?;
        let rest = self.subject.get(self.state.pos..self.end)?;
        let most = usize::try_from(most).unwrap_or(usize::MAX);
        match item.atom {
            // All but a newline, which where it is one byte is looked for as
            // one.
            Atom::Type(Type::Any) => {
                let newline = match self.program.newline {
                    Newline::Cr => 13,
                    Newline::Lf => 10,
                    Newline::Nul => 0,
                    Newline::CrLf | Newline::Any | Newline::AnyCrLf => return None,
                };
                let window = rest.get(..most.min(rest.len()))?;
                return Some(memchr::memchr(newline, window).unwrap_or(window.len()));
            }
            Atom::Type(Type::AllAny | Type::AnyByte) => return Some(most.min(rest.len())),
            Atom::Type(Type::Grapheme | Type::AnyNewline) => return None,
            _ => {}
        }
        let taken = rest
            .iter()
            .take(most)
            .take_while(|&&c| item.set.contains(u32::from(c)));
        Some(taken.count())
    }

    /// Tries what follows a greedy repeat at the place it got to.
    fn give_back(&mut self, single: u32, start: usize) -> Result<Step, Abort> {
        let after = self.state.ip + 1;
        let class = self
            .program
            .singles
            .get(single as usize)
            .is_some_and(|single| single.is_class());
        // At the start of the run, what is not a class needs no frame.
        if !class && self.state.pos <= start {
            self.state.ip = after;
            return Ok(Step::Go);
        }
        self.push(Resume::Greedy { single, start }, Kind::None, after)
    }

    fn reference(
        &mut self,
        number: u32,
        caseless: bool,
        repeat: Option<Repeat>,
    ) -> Result<Step, Abort> {
        let after = self.state.ip + 1;
        let go = |m: &mut Self| {
            m.state.ip = after;
            Ok(Step::Go)
        };
        let Some(Repeat { min, max, greed }) = repeat else {
            return match self.again(number, caseless, self.state.pos) {
                Some(next) => {
                    self.state.pos = next;
                    go(self)
                }
                None => Ok(Step::Return(Rrc::NoMatch)),
            };
        };
        match self.group(number) {
            Some((start, end)) if start == end => return go(self),
            None if min == 0 => return go(self),
            _ => {}
        }
        for _ in 0..min {
            match self.again(number, caseless, self.state.pos) {
                Some(next) => self.state.pos = next,
                None => return Ok(Step::Return(Rrc::NoMatch)),
            }
        }
        if min == max {
            return go(self);
        }
        if greed == Greed::Lazy {
            let resume = Resume::LazyRef {
                offset: number,
                caseless,
                count: min,
                max,
            };
            return self.push(resume, Kind::None, after);
        }
        let start = self.state.pos;
        let length = self.group(number).map_or(0, |(a, b)| b.saturating_sub(a));
        let (mut count, mut even) = (min, true);
        while count < max {
            let Some(next) = self.again(number, caseless, self.state.pos) else {
                break;
            };
            even &= next - self.state.pos == length;
            self.state.pos = next;
            count += 1;
        }
        self.took(start)?;
        if even {
            if self.state.pos < start {
                return Ok(Step::Return(Rrc::NoMatch));
            }
            self.push(Resume::GreedyRef { start, length }, Kind::None, after)
        } else {
            let resume = Resume::GreedyRefUneven {
                offset: number,
                caseless,
                start,
                min,
                max: count,
            };
            self.push(resume, Kind::None, after)
        }
    }

    /// The branches of an atomic group are done with: what was remembered
    /// inside it goes, and no other branch of it is tried.
    fn cut(&mut self, node: usize) {
        self.frames.truncate(node + 1);
        let Some(branch) = self.frames.get(node).map(|f| f.saved.ip) else {
            return;
        };
        let mut last = branch;
        while self.is_alt(self.link(last)) {
            last = self.link(last);
        }
        if let Some(frame) = self.frames.get_mut(node) {
            frame.saved.ip = last;
        }
    }

    fn script_run(&self, from: usize, to: usize) -> bool {
        let mut at = from;
        script::is_run(std::iter::from_fn(|| {
            (at < to).then(|| {
                let (c, len) = self.char_at(at);
                at += len;
                c
            })
        }))
    }

    fn close_of(&mut self) -> Result<Step, Abort> {
        let at = self.state.ip;
        let Op::Ket { kind, back } = self.op(at) else {
            return Err(Abort);
        };
        let opening = at - back as usize;
        let open = self.open(opening).ok_or(Abort)?;
        let noted = open.empty
            || open.possessive
            || !matches!(
                open.group,
                Group::Plain { capture: NONE } | Group::Condition
            );
        let mut entry = None;
        if noted {
            let node = self.state.group as usize;
            let frame = *self.frames.get(node).ok_or(Abort)?;
            self.state.group = frame.saved.group;
            entry = Some(frame.saved.pos);
            if frame.kind == Kind::Condition {
                self.answer(node);
                return Ok(Step::Return(Rrc::Match));
            }
            match open.group {
                Group::Look(look) if look.negated => return Ok(Step::Return(Rrc::Match)),
                Group::Look(look) => {
                    self.state.pos = frame.saved.pos;
                    if look.atomic {
                        self.cut(node);
                    }
                }
                Group::Atomic => self.cut(node),
                Group::Script => {
                    if !self.script_run(frame.saved.pos, self.state.pos) {
                        return Ok(Step::Return(Rrc::NoMatch));
                    }
                }
                Group::Plain { capture } if capture != NONE => {
                    if self.state.recurse == capture {
                        self.return_from(node);
                        return Ok(Step::Go);
                    }
                    self.capture(capture, (frame.saved.pos, self.state.pos));
                }
                _ => {}
            }
        }
        if kind == KetKind::Possessive {
            let node = self
                .frames
                .iter()
                .rposition(
                    |f| matches!(f.resume, Resume::Possessive { opening: o, .. } if o == opening),
                )
                .ok_or(Abort)?;
            self.frames.truncate(node + 1);
            let trail = self.trail.len();
            let frame = self.frames.get_mut(node).ok_or(Abort)?;
            frame.saved = State {
                ip: frame.saved.ip,
                depth: frame.saved.depth,
                ..self.state
            };
            frame.trail = trail;
            return Ok(Step::Return(Rrc::KetPossessive));
        }
        if kind != KetKind::Once && entry != Some(self.state.pos) {
            return if kind == KetKind::Min {
                self.push(Resume::KetMin, Kind::None, at + 1)
            } else {
                self.push(Resume::KetMax, Kind::None, opening)
            };
        }
        self.state.ip = at + 1;
        Ok(Step::Go)
    }

    /// An assertion which is a condition held: its captures and mark go to the
    /// frame of the condition.
    fn answer(&mut self, node: usize) {
        let top = self.state.top;
        let mark = self.state.mark;
        let found: Vec<(usize, usize)> =
            self.groups.iter().take(top as usize + 1).copied().collect();
        self.frames.truncate(node + 1);
        let Some(trail) = self.frames.get(node).map(|f| f.trail) else {
            return;
        };
        self.undo(trail);
        for (number, value) in (0u32..).zip(found).skip(1) {
            self.set(number, value);
        }
        let trail = self.trail.len();
        if let Some(frame) = self.frames.get_mut(node) {
            frame.saved.top = top;
            frame.saved.mark = mark;
            frame.trail = trail;
        }
    }

    /// The end of a group which was called: on after the call, with the
    /// captures of then.
    fn return_from(&mut self, node: usize) {
        let Some(&frame) = self.frames.get(node) else {
            return;
        };
        let then = frame.saved;
        let changed: Vec<(u32, (usize, usize))> = self
            .trail
            .get(frame.trail..)
            .unwrap_or_default()
            .iter()
            .rev()
            .copied()
            .filter(|&(number, _)| number <= then.top)
            .collect();
        for (number, value) in changed {
            self.set(number, value);
        }
        self.state.top = then.top;
        self.state.recurse = then.recurse;
        self.state.ip = then.ip + 1;
    }

    /// `OP_END` and `OP_ACCEPT`.
    fn finish(&mut self) -> Result<Step, Abort> {
        if self.state.recurse != NONE {
            let node = self.find(|k| matches!(k, Kind::Recurse(_))).ok_or(Abort)?;
            let frame = *self.frames.get(node).ok_or(Abort)?;
            self.frames.truncate(node);
            self.undo(frame.trail);
            self.state = State {
                ip: frame.saved.ip + 1,
                pos: self.state.pos,
                mark: self.state.mark,
                start_match: self.state.start_match,
                ..frame.saved
            };
            return Ok(Step::Go);
        }
        let State {
            pos, start_match, ..
        } = self.state;
        if pos == start_match
            && (self.program.not_empty || self.program.not_empty_at_start && start_match == 0)
        {
            return Ok(Step::Return(Rrc::NoMatch));
        }
        Ok(Step::Done)
    }

    fn recurse(&mut self, number: u32) -> Result<Step, Abort> {
        if self.state.recurse != NONE
            && let Some(node) = self.find(|k| k == Kind::Recurse(number))
            && self
                .frames
                .get(node)
                .is_some_and(|f| f.saved.pos == self.state.pos)
        {
            return Err(Abort);
        }
        let branch = *self.program.openings.get(number as usize).ok_or(Abort)? as usize;
        let resume = Resume::Recurse { branch, number };
        self.push(resume, Kind::Recurse(number), branch + 1)
    }

    fn condition(&mut self, open: Open) -> Result<Step, Abort> {
        let at = self.state.ip;
        let recursing = self.state.recurse;
        let listed = |m: &Self, list: u32, wanted: &dyn Fn(u32) -> bool| {
            m.program
                .lists
                .get(list as usize)
                .is_some_and(|l| l.iter().any(|&n| wanted(n)))
        };
        let holds = match self.op(at + 1) {
            Op::Test(Test::Group(n)) => self.group(n).is_some(),
            Op::Test(Test::AnyGroup(list)) => listed(self, list, &|n| self.group(n).is_some()),
            Op::Test(Test::Recursion(n)) => recursing != NONE && (n == NONE || n == recursing),
            Op::Test(Test::AnyRecursion(list)) => {
                recursing != NONE && listed(self, list, &|n| n == recursing)
            }
            Op::Test(Test::Always(holds)) => holds,
            Op::Fail => false,
            _ => {
                let positive = matches!(
                    self.open(at + 1),
                    Some(Open { group: Group::Look(l), .. }) if !l.negated
                );
                let resume = Resume::Condition {
                    branch: at + 1,
                    positive,
                };
                return self.push(resume, Kind::Condition, at + 2);
            }
        };
        self.choose(at, open, holds.then_some(at + 2))
    }

    /// Goes on with the branch of the condition which opens at `at`: `yes` is
    /// where the first starts, when the condition holds.
    fn choose(&mut self, at: usize, open: Open, yes: Option<usize>) -> Result<Step, Abort> {
        let to = match yes {
            Some(to) => to,
            None => {
                let second = self.link(at);
                if self.is_alt(second) {
                    second + 1
                } else {
                    second
                }
            }
        };
        if open.empty {
            return self.push(Resume::ConditionRepeated, Kind::NoCapture, to);
        }
        self.state.ip = to;
        Ok(Step::Go)
    }

    fn opened(&mut self, open: Open) -> Result<Step, Abort> {
        let at = self.state.ip;
        if open.possessive {
            return self.possessive(at, false);
        }
        match open.group {
            Group::Plain { capture: NONE } if !open.empty => {
                if self.program.has_then || self.state.depth == 0 {
                    self.push(Resume::Group, Kind::None, at + 1)
                } else if self.is_alt(self.link(at)) {
                    self.push(Resume::Branch, Kind::None, at + 1)
                } else {
                    self.state.ip = at + 1;
                    Ok(Step::Go)
                }
            }
            Group::Plain { capture } if capture != NONE => {
                self.push(Resume::Group, Kind::Capture(capture), at + 1)
            }
            Group::Plain { .. } | Group::Atomic | Group::Script => {
                self.push(Resume::Group, Kind::NoCapture, at + 1)
            }
            Group::Look(look) => {
                let resume = if look.negated {
                    Resume::AssertNot
                } else {
                    Resume::Assert
                };
                self.push(resume, Kind::NoCapture, at + 1)
            }
            Group::Condition => self.condition(open),
        }
    }

    /// A group which is repeated without giving back, one match at a time.
    fn possessive(&mut self, opening: usize, zero: bool) -> Result<Step, Abort> {
        let open = self.open(opening).ok_or(Abort)?;
        let kind = match open.group {
            Group::Plain { capture } if capture != NONE => Kind::Capture(capture),
            _ => Kind::NoCapture,
        };
        let resume = Resume::Possessive {
            opening,
            start: self.state.pos,
            matched: false,
            zero,
        };
        self.state.ip = opening;
        self.push(resume, kind, opening + 1)
    }

    fn verb(&mut self, name: u32, resume: Resume) -> Result<Step, Abort> {
        if name != NONE {
            self.state.mark = name;
        }
        let after = self.state.ip + 1;
        self.push(resume, Kind::None, after)
    }

    fn step(&mut self) -> Result<Step, Abort> {
        let at = self.state.ip;
        let after = at + 1;
        let go = |m: &mut Self| {
            m.state.ip = after;
            Ok(Step::Go)
        };
        let no = Ok(Step::Return(Rrc::NoMatch));
        match self.op(at) {
            Op::Open(open) => self.opened(open),
            Op::Alt { .. } => {
                self.state.ip = self.ket(at);
                Ok(Step::Go)
            }
            Op::Ket { .. } => self.close_of(),
            Op::BraZero { lazy: false } => self.push(Resume::BraZero, Kind::None, after),
            Op::BraZero { lazy: true } => {
                let past = self.ket(after) + 1;
                self.push(Resume::BraMinZero, Kind::None, past)
            }
            Op::PossessiveZero => self.possessive(after, true),
            Op::SkipZero => {
                self.state.ip = self.ket(after) + 1;
                Ok(Step::Go)
            }
            Op::Reverse(count) => {
                for _ in 0..count {
                    if self.state.pos == 0 {
                        return no;
                    }
                    self.state.pos = self.back(self.state.pos);
                }
                go(self)
            }
            Op::One(single) => match self.take(single, self.state.pos) {
                Some(next) => {
                    self.state.pos = next;
                    go(self)
                }
                None => no,
            },
            Op::Repeat(single, repeat) => self.repeat(single, repeat),
            Op::Ref {
                group,
                list,
                caseless,
                repeat,
            } => {
                let number = self.referred(group, list);
                self.reference(number, caseless, repeat)
            }
            Op::Recurse(number) => self.recurse(number),
            Op::Assert(assert) => {
                if self.holds(assert) {
                    go(self)
                } else {
                    no
                }
            }
            Op::KeepOut => {
                self.state.start_match = self.state.pos;
                go(self)
            }
            Op::Test(_) | Op::Fail => no,
            Op::Close(number) => {
                if self.state.recurse == NONE {
                    let node = self.find(|k| k == Kind::Capture(number)).ok_or(Abort)?;
                    let start = self.frames.get(node).ok_or(Abort)?.saved.pos;
                    self.capture(number, (start, self.state.pos));
                }
                go(self)
            }
            Op::AssertAccept => {
                self.accepted.groups.clear();
                let kept = self.groups.iter().take(self.state.top as usize + 1);
                self.accepted.groups.extend(kept);
                self.accepted.top = self.state.top;
                self.accepted.mark = self.state.mark;
                Ok(Step::Return(Rrc::Accept))
            }
            Op::Accept | Op::End => self.finish(),
            Op::Mark(name) => self.verb(name, Resume::Mark(name)),
            Op::Commit(name) => self.verb(name, Resume::Commit),
            Op::Prune(name) => self.verb(name, Resume::Prune),
            Op::Skip(NONE) => self.verb(NONE, Resume::Skip),
            Op::Skip(name) => {
                self.skip_args += 1;
                if self.skip_args <= self.ignore_skip_args {
                    go(self)
                } else {
                    self.push(Resume::SkipArg(name), Kind::None, after)
                }
            }
            Op::Then(name) => self.verb(name, Resume::Then(at)),
        }
    }

    /// Takes what `accepted` holds into the frame of an assertion.
    fn accept(&mut self, mark: bool) {
        let top = self.accepted.top;
        let groups = std::mem::take(&mut self.accepted.groups);
        for (number, &value) in (0u32..).zip(&groups).skip(1) {
            self.set(number, value);
        }
        self.accepted.groups = groups;
        self.state.top = top;
        if mark {
            self.state.mark = self.accepted.mark;
        }
    }

    /// A frame is gone back to with `rrc`.
    fn resume(&mut self, resume: Resume, kind: Kind, mut rrc: Rrc) -> Result<Step, Abort> {
        use Rrc::NoMatch;
        let at = self.state.ip;
        // `(*THEN)` in a branch of a group with several ends there.
        let then_here = |m: &Self, branch: usize| {
            let next = m.link(branch);
            m.verb_then < next && (m.is_alt(branch) || m.is_alt(next))
        };
        let pass = Ok(Step::Return(rrc));
        let no = Ok(Step::Return(NoMatch));
        let go = |m: &mut Self, ip: usize| {
            m.state.ip = ip;
            Ok(Step::Go)
        };
        match resume {
            Resume::Branch => {
                if rrc != NoMatch {
                    return pass;
                }
                let next = self.link(at);
                if self.is_alt(self.link(next)) {
                    self.state.ip = next;
                    self.push(Resume::Branch, Kind::None, next + 1)
                } else {
                    go(self, next + 1)
                }
            }
            Resume::Group => {
                if rrc == Rrc::Then && then_here(self, at) {
                    rrc = NoMatch;
                }
                if rrc != NoMatch {
                    return Ok(Step::Return(rrc));
                }
                let next = self.link(at);
                if !self.is_alt(next) {
                    return no;
                }
                self.state.ip = next;
                self.push(Resume::Group, kind, next + 1)
            }
            Resume::BraZero => {
                if rrc != NoMatch {
                    return pass;
                }
                let past = self.ket(at + 1) + 1;
                go(self, past)
            }
            Resume::BraMinZero => {
                if rrc != NoMatch {
                    return pass;
                }
                go(self, at + 1)
            }
            Resume::Possessive {
                opening,
                start,
                mut matched,
                zero,
            } => {
                let next = if rrc == Rrc::KetPossessive {
                    matched = true;
                    if self.state.pos == start {
                        let past = self.ket(at) + 1;
                        return go(self, past);
                    }
                    opening
                } else {
                    if rrc == Rrc::Then && then_here(self, at) {
                        rrc = NoMatch;
                    }
                    if rrc != NoMatch {
                        return Ok(Step::Return(rrc));
                    }
                    let next = self.link(at);
                    if !self.is_alt(next) {
                        return if matched || zero {
                            go(self, next + 1)
                        } else {
                            no
                        };
                    }
                    next
                };
                let resume = Resume::Possessive {
                    opening,
                    start: self.state.pos,
                    matched,
                    zero,
                };
                self.state.ip = next;
                self.push(resume, kind, next + 1)
            }
            Resume::KetMin => {
                if rrc != NoMatch {
                    return pass;
                }
                let Op::Ket { back, .. } = self.op(at) else {
                    return Err(Abort);
                };
                go(self, at - back as usize)
            }
            Resume::KetMax => {
                if rrc != NoMatch {
                    return pass;
                }
                go(self, at + 1)
            }
            Resume::Recurse { branch, number } => {
                let next = self.link(branch);
                if rrc.verb() && self.verb_recurse == number {
                    if rrc == Rrc::Then && then_here(self, branch) {
                        rrc = NoMatch;
                    } else {
                        return no;
                    }
                }
                if rrc != NoMatch {
                    return Ok(Step::Return(rrc));
                }
                if !self.is_alt(next) {
                    return no;
                }
                let resume = Resume::Recurse {
                    branch: next,
                    number,
                };
                self.push(resume, Kind::Recurse(number), next + 1)
            }
            Resume::Assert => match rrc {
                Rrc::Accept => {
                    self.accept(true);
                    let past = self.ket(at) + 1;
                    go(self, past)
                }
                NoMatch | Rrc::Then => {
                    let next = self.link(at);
                    if !self.is_alt(next) {
                        return no;
                    }
                    self.state.ip = next;
                    self.push(Resume::Assert, Kind::NoCapture, next + 1)
                }
                _ => pass,
            },
            Resume::AssertNot => match rrc {
                Rrc::Accept | Rrc::Match => no,
                NoMatch | Rrc::Then => {
                    let next = self.link(at);
                    if !self.is_alt(next) {
                        return go(self, next + 1);
                    }
                    self.state.ip = next;
                    self.push(Resume::AssertNot, Kind::NoCapture, next + 1)
                }
                Rrc::Commit | Rrc::Skip | Rrc::Prune => {
                    let past = self.ket(at) + 1;
                    go(self, past)
                }
                _ => pass,
            },
            Resume::Condition { branch, positive } => {
                let holds = match rrc {
                    Rrc::Accept => {
                        self.accept(false);
                        positive
                    }
                    Rrc::Match => positive,
                    NoMatch | Rrc::Then => {
                        let next = self.link(branch);
                        if self.is_alt(next) {
                            let resume = Resume::Condition {
                                branch: next,
                                positive,
                            };
                            return self.push(resume, Kind::Condition, next + 1);
                        }
                        !positive
                    }
                    Rrc::Commit | Rrc::Skip | Rrc::Prune => !positive,
                    _ => return pass,
                };
                let open = self.open(at).ok_or(Abort)?;
                let yes = holds.then(|| self.ket(at + 1) + 1);
                self.choose(at, open, yes)
            }
            Resume::ConditionRepeated => pass,
            Resume::Mark(name) => {
                let named = |n: u32| self.program.names.get(n as usize);
                if rrc == Rrc::SkipArg && named(name) == named(self.verb_name) {
                    self.verb_pos = self.state.pos;
                    return Ok(Step::Return(Rrc::Skip));
                }
                pass
            }
            Resume::Commit
            | Resume::Prune
            | Resume::Skip
            | Resume::SkipArg(_)
            | Resume::Then(_) => {
                if rrc != NoMatch {
                    return pass;
                }
                self.verb_recurse = self.state.recurse;
                Ok(Step::Return(match resume {
                    Resume::Commit => Rrc::Commit,
                    Resume::Prune => Rrc::Prune,
                    Resume::Skip => {
                        self.verb_pos = self.state.pos;
                        Rrc::Skip
                    }
                    Resume::SkipArg(name) => {
                        self.verb_name = name;
                        Rrc::SkipArg
                    }
                    Resume::Then(then) => {
                        self.verb_then = then;
                        Rrc::Then
                    }
                    _ => NoMatch,
                }))
            }
            Resume::Lazy { single, count, max } => {
                if rrc != NoMatch {
                    return pass;
                }
                if count >= max {
                    return no;
                }
                let Some(mut next) = self.take(single, self.state.pos) else {
                    return no;
                };
                // Where PCRE2 takes more of a lazy repeat in UTF mode it
                // reads a character, whatever the item then takes of it.
                if self.program.utf
                    && self
                        .program
                        .singles
                        .get(single as usize)
                        .is_some_and(|s| matches!(s.atom, Atom::Type(Type::AnyByte)))
                {
                    next = (self.state.pos + self.char_at(self.state.pos).1).min(self.end);
                }
                self.state.pos = next;
                let resume = Resume::Lazy {
                    single,
                    count: count + 1,
                    max,
                };
                self.push(resume, Kind::None, at + 1)
            }
            Resume::Greedy { single, start } => {
                if rrc != NoMatch {
                    return pass;
                }
                let item = self.program.singles.get(single as usize).ok_or(Abort)?;
                match item.atom {
                    Atom::Class { .. } | Atom::XClass { .. } => {
                        if self.state.pos <= start {
                            return no;
                        }
                        self.state.pos = self.back(self.state.pos);
                    }
                    Atom::Type(Type::Grapheme) => {
                        let mut pos = self.back(self.state.pos);
                        let mut right = grapheme::class(self.char_at(pos).0);
                        while pos > start {
                            let before = self.back(pos);
                            let left = grapheme::class(self.char_at(before).0);
                            if !grapheme::joins(left, right) {
                                break;
                            }
                            pos = before;
                            right = left;
                        }
                        self.state.pos = pos;
                    }
                    Atom::Type(Type::AnyNewline) => {
                        let mut pos = self.back(self.state.pos);
                        if pos > start && self.byte(pos) == 10 && self.byte(pos - 1) == 13 {
                            pos -= 1;
                        }
                        self.state.pos = pos;
                    }
                    _ => self.state.pos = self.back(self.state.pos),
                }
                self.give_back(single, start)
            }
            Resume::LazyRef {
                offset,
                caseless,
                count,
                max,
            } => {
                if rrc != NoMatch {
                    return pass;
                }
                if count >= max {
                    return no;
                }
                let Some(next) = self.again(offset, caseless, self.state.pos) else {
                    return no;
                };
                self.state.pos = next;
                let resume = Resume::LazyRef {
                    offset,
                    caseless,
                    count: count + 1,
                    max,
                };
                self.push(resume, Kind::None, at + 1)
            }
            Resume::GreedyRef { start, length } => {
                if rrc != NoMatch {
                    return pass;
                }
                match self.state.pos.checked_sub(length) {
                    Some(pos) if pos >= start => {
                        self.state.pos = pos;
                        self.push(resume, Kind::None, at + 1)
                    }
                    _ => no,
                }
            }
            Resume::GreedyRefUneven {
                offset,
                caseless,
                start,
                min,
                max,
            } => {
                if rrc != NoMatch {
                    return pass;
                }
                if self.state.pos == start || max == 0 {
                    return no;
                }
                self.state.pos = start;
                let max = max - 1;
                for _ in min..max {
                    let Some(next) = self.again(offset, caseless, self.state.pos) else {
                        break;
                    };
                    self.state.pos = next;
                }
                let resume = Resume::GreedyRefUneven {
                    offset,
                    caseless,
                    start,
                    min,
                    max,
                };
                self.push(resume, Kind::None, at + 1)
            }
        }
    }

    /// `match()`: one try at one start.
    fn attempt(&mut self, start: usize) -> Result<Rrc, Abort> {
        self.frames.clear();
        self.trail.clear();
        self.groups.fill(UNSET);
        self.state = State {
            ip: 0,
            pos: start,
            start_match: start,
            mark: NONE,
            group: NONE,
            recurse: NONE,
            top: 0,
            depth: 0,
        };
        self.calls = 0;
        self.skip_args = 0;
        if self.capacity == 0 {
            return Err(Abort);
        }
        self.entered()?;
        loop {
            let mut rrc = match self.step()? {
                Step::Go => continue,
                Step::Done => return Ok(Rrc::Match),
                Step::Return(rrc) => rrc,
            };
            loop {
                let Some(frame) = self.frames.pop() else {
                    return Ok(rrc);
                };
                self.undo(frame.trail);
                self.state = frame.saved;
                match self.resume(frame.resume, frame.kind, rrc)? {
                    Step::Go => break,
                    Step::Done => return Ok(Rrc::Match),
                    Step::Return(next) => rrc = next,
                }
            }
        }
    }

    /// The loop over the places a match may start at.
    fn search(&mut self) -> Result<Option<usize>, Abort> {
        let program = self.program;
        let found = &program.start;
        let end = self.end;
        let in_bits = |c: u8| {
            found.bits.as_ref().is_some_and(|b| {
                b.get(usize::from(c / 8))
                    .is_some_and(|b| b & (1 << (c % 8)) != 0)
            })
        };
        let is_first = |c: u8| found.first.is_some_and(|(a, b)| c == a || c == b);
        let position = |(a, b): (u8, u8), text: &[u8]| {
            if a == b {
                memchr::memchr(a, text)
            } else {
                memchr::memchr2(a, b, text)
            }
        };
        // Where the required byte was last seen.
        let mut required_at: Option<usize> = None;
        let mut start = self.state.start_match;
        loop {
            // The library takes these from the pattern whether or not it has
            // `(*NO_START_OPT)`, which only leaves them unfilled.
            if found.anchored {
                if (found.first.is_some() || found.bits.is_some())
                    && !(start < end && (is_first(self.byte(start)) || in_bits(self.byte(start))))
                {
                    return Ok(None);
                }
            } else if let Some(first) = found.first {
                let rest = self.subject.get(start..).unwrap_or_default();
                start += position(first, rest).unwrap_or(rest.len());
                if start >= end {
                    return Ok(None);
                }
            } else if found.start_of_line {
                if start > 0 {
                    while start < end && !self.newline_before(start) {
                        start += 1;
                        while program.utf && start < end && self.byte(start) & 0xc0 == 0x80 {
                            start += 1;
                        }
                    }
                    if self.byte(start - 1) == 13
                        && matches!(program.newline, Newline::Any | Newline::AnyCrLf)
                        && start < end
                        && self.byte(start) == 10
                    {
                        start += 1;
                    }
                }
            } else if found.bits.is_some() {
                while start < end && !in_bits(self.byte(start)) {
                    start += 1;
                }
                if start >= end {
                    return Ok(None);
                }
            }
            if end.saturating_sub(start) < found.min_length as usize {
                return Ok(None);
            }
            if let Some(required) = found.required {
                let from = start + usize::from(found.first.is_some());
                let left = end - start;
                if required_at.is_none_or(|at| from > at)
                    && (left < FAR || !found.anchored && left < FAR * 1000)
                {
                    let rest = self.subject.get(from..).unwrap_or_default();
                    match position(required, rest) {
                        Some(at) => required_at = Some(from + at),
                        None => return Ok(None),
                    }
                }
            }

            let mut next = start;
            self.spend(1)?;
            let Some(left) = self.places.checked_sub(1) else {
                self.spent = true;
                return Err(Abort);
            };
            self.places = left;
            match self.attempt(start)? {
                Rrc::Match => return Ok(Some(start)),
                Rrc::Commit => return Ok(None),
                Rrc::SkipArg => self.ignore_skip_args = self.skip_args,
                Rrc::Skip if self.verb_pos > start => next = self.verb_pos,
                _ => {
                    self.ignore_skip_args = 0;
                    next = start + 1;
                    while program.utf && next < end && self.byte(next) & 0xc0 == 0x80 {
                        next += 1;
                    }
                }
            }
            start = next;
            if found.anchored || start > end {
                return Ok(None);
            }
            // Past the LF of a CR LF, when the pattern names neither.
            if start > 0
                && start < end
                && self.byte(start - 1) == 13
                && self.byte(start) == 10
                && !program.has_cr_or_lf
                && matches!(
                    program.newline,
                    Newline::Any | Newline::AnyCrLf | Newline::CrLf
                )
            {
                start += 1;
            }
        }
    }
}

/// Whether two characters are cases of one another, by Unicode.
fn same_without_case(c: u32, d: u32) -> bool {
    use super::super::set::{self, Mode};
    let mode = Mode {
        utf: true,
        ucp: true,
    };
    mode.fold(set::one(c))
        .iter()
        .any(|r| (u32::from(r.start())..=u32::from(r.end())).contains(&d))
}

impl Program {
    /// Matches as `pcre2_match()` does; `not_bol` is `PCRE2_NOTBOL`. `None`
    /// also when a limit ends the search.
    pub(in super::super) fn find(&self, subject: &[u8], not_bol: bool) -> Option<Captures> {
        self.try_find(subject, not_bol, u64::MAX).flatten()
    }

    /// As [`Program::find`] if that takes no more work than `budget`, else
    /// `None`.
    pub(in super::super) fn try_find(
        &self,
        subject: &[u8],
        not_bol: bool,
        budget: u64,
    ) -> Option<Option<Captures>> {
        self.try_find_from(subject, not_bol, 0, u32::MAX, budget)
    }

    /// [`Program::try_find`] which tries a match at `from` and later only, and
    /// gives up also past `places` of them.
    pub(in super::super) fn try_find_from(
        &self,
        subject: &[u8],
        not_bol: bool,
        from: usize,
        places: u32,
        budget: u64,
    ) -> Option<Option<Captures>> {
        if self.utf && std::str::from_utf8(subject).is_err() {
            return Some(None);
        }
        // As the library lays its frames out.
        let frame = 128 + 16 * u64::from(self.groups);
        let Scratch {
            frames,
            trail,
            mut groups,
        } = SCRATCH.take();
        groups.clear();
        groups.resize(self.groups as usize + 1, UNSET);
        let mut machine = Machine {
            program: self,
            subject,
            not_bol,
            state: State {
                ip: 0,
                pos: 0,
                start_match: from,
                mark: NONE,
                group: NONE,
                recurse: NONE,
                top: 0,
                depth: 0,
            },
            frames,
            groups,
            trail,
            accepted: Accepted {
                groups: Vec::new(),
                top: 0,
                mark: NONE,
            },
            calls: 0,
            budget,
            places,
            spent: false,
            capacity: u64::from(self.heap_limit) * 1024 / frame,
            verb_pos: 0,
            verb_then: 0,
            verb_name: NONE,
            verb_recurse: NONE,
            skip_args: 0,
            ignore_skip_args: 0,
            end: subject.len(),
        };
        let found = match machine.search() {
            Ok(Some(_)) => {
                // The groups are what a match is made of.
                let mut captures: Captures = [None; MAX_MATCH];
                captures[0] = Some((machine.state.start_match, machine.state.pos));
                let set = machine.groups.iter().take(machine.state.top as usize + 1);
                for (entry, &group) in captures.iter_mut().zip(set).skip(1) {
                    *entry = (group != UNSET).then_some(group);
                }
                Some(Some(captures))
            }
            _ if machine.spent => None,
            _ => Some(None),
        };
        let (mut frames, mut trail, mut groups) = (machine.frames, machine.trail, machine.groups);
        if frames.capacity() <= MOST_KEPT
            && trail.capacity() <= MOST_KEPT
            && groups.capacity() <= MOST_KEPT
        {
            frames.clear();
            trail.clear();
            groups.clear();
            SCRATCH.set(Scratch {
                frames,
                trail,
                groups,
            });
        }
        found
    }
}
