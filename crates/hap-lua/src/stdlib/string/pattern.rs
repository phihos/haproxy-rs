//! Lua patterns and `find`, `match`, `gmatch` and `gsub`. The matcher backtracks in the order of `lstrlib.c` and has
//! its limits (32 captures, 200 nested calls), so a pattern that C gives up on is given up on here.

use std::sync::Arc;

use super::{give, start_position};
use crate::error::LuaError;
use crate::stdlib::buffer::Buffer;
use crate::stdlib::task::{self, Request, Task};
use crate::value::{Type, Value};
use crate::vm::{Action, Lua};

type Outcome = Result<Action, LuaError>;

const MAX_CAPTURES: usize = 32;
const MAX_DEPTH: u32 = 200;
/// Characters with a meaning in a pattern.
const SPECIALS: &[u8] = b"^$*+?.([%-";

#[derive(Debug)]
pub(crate) enum PatternError {
    TooComplex,
    EndsWithPercent,
    MissingBracket,
    MissingBalance,
    MissingFrontier,
    TooManyCaptures,
    BadClose,
    CaptureIndex(i64),
    Unfinished,
}

impl PatternError {
    fn message(&self) -> String {
        match self {
            PatternError::TooComplex => "pattern too complex".into(),
            PatternError::EndsWithPercent => "malformed pattern (ends with '%')".into(),
            PatternError::MissingBracket => "malformed pattern (missing ']')".into(),
            PatternError::MissingBalance => "malformed pattern (missing arguments to '%b')".into(),
            PatternError::MissingFrontier => "missing '[' after '%f' in pattern".into(),
            PatternError::TooManyCaptures => "too many captures".into(),
            PatternError::BadClose => "invalid pattern capture".into(),
            PatternError::CaptureIndex(i) => format!("invalid capture index %{i}"),
            PatternError::Unfinished => "unfinished capture".into(),
        }
    }
}

#[derive(Clone, Copy)]
enum Length {
    Open,
    Position,
    Closed(usize),
}

#[derive(Clone, Copy)]
struct Capture {
    start: usize,
    length: Length,
}

/// What a capture holds.
enum Captured {
    /// A range of the subject.
    Text(usize, usize),
    /// A position, from 1.
    Position(i64),
}

struct Matcher<'a> {
    src: &'a [u8],
    pat: &'a [u8],
    depth: u32,
    level: usize,
    captures: [Capture; MAX_CAPTURES],
    /// Bytes looked at, for the instruction count.
    steps: u64,
}

type Matched = Result<Option<usize>, PatternError>;

fn class_matches(c: u8, class: u8) -> bool {
    let found = match class.to_ascii_lowercase() {
        b'a' => c.is_ascii_alphabetic(),
        b'c' => c.is_ascii_control(),
        b'd' => c.is_ascii_digit(),
        b'g' => c.is_ascii_graphic(),
        b'l' => c.is_ascii_lowercase(),
        b'p' => c.is_ascii_punctuation(),
        b's' => matches!(c, b' ' | 9..=13),
        b'u' => c.is_ascii_uppercase(),
        b'w' => c.is_ascii_alphanumeric(),
        b'x' => c.is_ascii_hexdigit(),
        b'z' => c == 0,
        _ => return class == c,
    };
    if class.is_ascii_lowercase() {
        found
    } else {
        !found
    }
}

impl<'a> Matcher<'a> {
    fn new(src: &'a [u8], pat: &'a [u8]) -> Matcher<'a> {
        Matcher {
            src,
            pat,
            depth: MAX_DEPTH,
            level: 0,
            captures: [Capture {
                start: 0,
                length: Length::Open,
            }; MAX_CAPTURES],
            steps: 0,
        }
    }

    /// The pattern byte at `i`; 0 past the end, as C reads the terminator.
    fn p(&self, i: usize) -> u8 {
        self.pat.get(i).copied().unwrap_or(0)
    }

    fn s(&self, i: usize) -> u8 {
        self.src.get(i).copied().unwrap_or(0)
    }

    /// The position after the single class that starts at `p`.
    fn class_end(&self, mut p: usize) -> Result<usize, PatternError> {
        let end = self.pat.len();
        let c = self.p(p);
        p += 1;
        match c {
            b'%' => {
                if p == end {
                    return Err(PatternError::EndsWithPercent);
                }
                Ok(p + 1)
            }
            b'[' => {
                if self.p(p) == b'^' {
                    p += 1;
                }
                loop {
                    if p == end {
                        return Err(PatternError::MissingBracket);
                    }
                    let c = self.p(p);
                    p += 1;
                    if c == b'%' && p < end {
                        p += 1;
                    }
                    if self.p(p) == b']' {
                        return Ok(p + 1);
                    }
                }
            }
            _ => Ok(p),
        }
    }

    /// Whether `c` is in the set from the `[` at `p` to the `]` at `end`.
    fn bracket_matches(&self, c: u8, mut p: usize, end: usize) -> bool {
        let mut sense = true;
        if self.p(p + 1) == b'^' {
            sense = false;
            p += 1;
        }
        loop {
            p += 1;
            if p >= end {
                return !sense;
            }
            if self.p(p) == b'%' {
                p += 1;
                if class_matches(c, self.p(p)) {
                    return sense;
                }
            } else if self.p(p + 1) == b'-' && p + 2 < end {
                p += 2;
                if self.p(p - 2) <= c && c <= self.p(p) {
                    return sense;
                }
            } else if self.p(p) == c {
                return sense;
            }
        }
    }

    /// Whether the byte at `s` matches the class from `p` to `end`.
    fn single(&mut self, s: usize, p: usize, end: usize) -> bool {
        self.steps += 1;
        let Some(&c) = self.src.get(s) else {
            return false;
        };
        match self.p(p) {
            b'.' => true,
            b'%' => class_matches(c, self.p(p + 1)),
            b'[' => {
                self.steps += (end - p) as u64 / 8;
                self.bracket_matches(c, p, end - 1)
            }
            other => other == c,
        }
    }

    fn balance(&mut self, mut s: usize, p: usize) -> Matched {
        if p + 1 >= self.pat.len() {
            return Err(PatternError::MissingBalance);
        }
        if self.s(s) != self.p(p) {
            return Ok(None);
        }
        let (open, close) = (self.p(p), self.p(p + 1));
        let mut count = 1;
        loop {
            s += 1;
            if s >= self.src.len() {
                return Ok(None);
            }
            self.steps += 1;
            if self.src[s] == close {
                count -= 1;
                if count == 0 {
                    return Ok(Some(s + 1));
                }
            } else if self.src[s] == open {
                count += 1;
            }
        }
    }

    fn max_expand(&mut self, s: usize, p: usize, end: usize) -> Matched {
        let mut count = 0;
        while self.single(s + count, p, end) {
            count += 1;
        }
        loop {
            if let Some(found) = self.matches(s + count, end + 1)? {
                return Ok(Some(found));
            }
            if count == 0 {
                return Ok(None);
            }
            count -= 1;
        }
    }

    fn min_expand(&mut self, mut s: usize, p: usize, end: usize) -> Matched {
        loop {
            if let Some(found) = self.matches(s, end + 1)? {
                return Ok(Some(found));
            }
            if !self.single(s, p, end) {
                return Ok(None);
            }
            s += 1;
        }
    }

    fn start_capture(&mut self, s: usize, p: usize, length: Length) -> Matched {
        if self.level >= MAX_CAPTURES {
            return Err(PatternError::TooManyCaptures);
        }
        self.captures[self.level] = Capture { start: s, length };
        self.level += 1;
        let found = self.matches(s, p)?;
        if found.is_none() {
            self.level -= 1;
        }
        Ok(found)
    }

    fn end_capture(&mut self, s: usize, p: usize) -> Matched {
        let open = (0..self.level)
            .rev()
            .find(|&i| matches!(self.captures[i].length, Length::Open))
            .ok_or(PatternError::BadClose)?;
        self.captures[open].length = Length::Closed(s - self.captures[open].start);
        let found = self.matches(s, p)?;
        if found.is_none() {
            self.captures[open].length = Length::Open;
        }
        Ok(found)
    }

    /// `%1` and the like: the text of an earlier capture again.
    fn back_reference(&mut self, s: usize, digit: u8) -> Matched {
        let index = i64::from(digit) - i64::from(b'1');
        let capture = usize::try_from(index)
            .ok()
            .filter(|&i| i < self.level)
            .map(|i| self.captures[i]);
        let Some(capture) = capture.filter(|c| !matches!(c.length, Length::Open)) else {
            return Err(PatternError::CaptureIndex(index + 1));
        };
        // A position capture has a length of -2 in C: nothing is that long.
        let Length::Closed(length) = capture.length else {
            return Ok(None);
        };
        self.steps += length as u64 / 8;
        let fits = self.src.len() - s >= length;
        Ok(
            (fits && self.src[capture.start..capture.start + length] == self.src[s..s + length])
                .then_some(s + length),
        )
    }

    fn matches(&mut self, s: usize, p: usize) -> Matched {
        if self.depth == 0 {
            return Err(PatternError::TooComplex);
        }
        self.depth -= 1;
        let found = self.matches_here(s, p)?;
        self.depth += 1;
        Ok(found)
    }

    fn matches_here(&mut self, mut s: usize, mut p: usize) -> Matched {
        let pattern_end = self.pat.len();
        loop {
            self.steps += 1;
            if p == pattern_end {
                return Ok(Some(s));
            }
            match self.p(p) {
                b'(' => {
                    return if self.p(p + 1) == b')' {
                        self.start_capture(s, p + 2, Length::Position)
                    } else {
                        self.start_capture(s, p + 1, Length::Open)
                    };
                }
                b')' => return self.end_capture(s, p + 1),
                b'$' if p + 1 == pattern_end => {
                    return Ok((s == self.src.len()).then_some(s));
                }
                b'%' if self.p(p + 1) == b'b' => {
                    match self.balance(s, p + 2)? {
                        Some(after) => s = after,
                        None => return Ok(None),
                    }
                    p += 4;
                    continue;
                }
                b'%' if self.p(p + 1) == b'f' => {
                    p += 2;
                    if self.p(p) != b'[' {
                        return Err(PatternError::MissingFrontier);
                    }
                    let end = self.class_end(p)?;
                    let previous = if s == 0 { 0 } else { self.s(s - 1) };
                    if !self.bracket_matches(previous, p, end - 1)
                        && self.bracket_matches(self.s(s), p, end - 1)
                    {
                        p = end;
                        continue;
                    }
                    return Ok(None);
                }
                b'%' if self.p(p + 1).is_ascii_digit() => {
                    match self.back_reference(s, self.p(p + 1))? {
                        Some(after) => s = after,
                        None => return Ok(None),
                    }
                    p += 2;
                    continue;
                }
                _ => {}
            }
            let end = self.class_end(p)?;
            let suffix = self.p(end);
            if !self.single(s, p, end) {
                if matches!(suffix, b'*' | b'?' | b'-') {
                    p = end + 1;
                    continue;
                }
                return Ok(None);
            }
            match suffix {
                b'?' => {
                    if let Some(found) = self.matches(s + 1, end + 1)? {
                        return Ok(Some(found));
                    }
                    p = end + 1;
                }
                b'+' => return self.max_expand(s + 1, p, end),
                b'*' => return self.max_expand(s, p, end),
                b'-' => return self.min_expand(s, p, end),
                _ => {
                    s += 1;
                    p = end;
                }
            }
        }
    }

    /// A match starting at `s`; returns where it ends.
    fn attempt(&mut self, s: usize) -> Matched {
        self.level = 0;
        self.depth = MAX_DEPTH;
        self.matches(s, 0)
    }

    /// Capture `i` of the match from `s` to `e`; without captures, number 0 is the whole match.
    fn captured(&self, i: usize, s: usize, e: usize) -> Result<Captured, PatternError> {
        if i >= self.level {
            if i != 0 {
                return Err(PatternError::CaptureIndex(i as i64 + 1));
            }
            return Ok(Captured::Text(s, e));
        }
        let capture = self.captures[i];
        match capture.length {
            Length::Open => Err(PatternError::Unfinished),
            Length::Position => Ok(Captured::Position(capture.start as i64 + 1)),
            Length::Closed(n) => Ok(Captured::Text(capture.start, capture.start + n)),
        }
    }
}

fn pattern_error(lua: &mut Lua, error: PatternError) -> LuaError {
    lua.error_from_host(error.message())
}

/// The value of capture `i`, for the script.
fn capture_value(
    lua: &mut Lua,
    matcher: &Matcher,
    i: usize,
    s: usize,
    e: usize,
) -> Result<Value, LuaError> {
    match matcher.captured(i, s, e) {
        Ok(Captured::Text(from, to)) => {
            lua.work_bytes(to - from);
            lua.intern_collecting(&matcher.src[from..to])
        }
        Ok(Captured::Position(p)) => Ok(Value::Int(p)),
        Err(error) => Err(pattern_error(lua, error)),
    }
}

/// Pushes all captures, or the whole match from `whole` when there are none. Returns how many.
fn push_captures(
    lua: &mut Lua,
    matcher: &Matcher,
    whole: Option<(usize, usize)>,
) -> Result<usize, LuaError> {
    let count = match (matcher.level, whole) {
        (0, Some(_)) => 1,
        (n, _) => n,
    };
    lua.reserve_values(count)?;
    let (s, e) = whole.unwrap_or((0, 0));
    for i in 0..count {
        let value = capture_value(lua, matcher, i, s, e)?;
        lua.push(value)?;
    }
    Ok(count)
}

fn plain_find(s: &[u8], wanted: &[u8]) -> Option<usize> {
    if wanted.is_empty() {
        return Some(0);
    }
    let last = s.len().checked_sub(wanted.len())?;
    let first = wanted[0];
    let mut at = 0;
    while at <= last {
        at += s[at..=last].iter().position(|&c| c == first)?;
        if s[at..at + wanted.len()] == *wanted {
            return Some(at);
        }
        at += 1;
    }
    None
}

fn find_or_match(lua: &mut Lua, find: bool) -> Outcome {
    let s = lua.check_bytes(1)?;
    let p = lua.check_bytes(2)?;
    let init = lua.opt_integer(3, 1)?;
    let init = start_position(init, s.len()) - 1;
    if init > s.len() {
        return give(lua, Value::Nil);
    }
    if find && (lua.arg(4).truthy() || !p.iter().any(|c| SPECIALS.contains(c))) {
        lua.work_bytes(s.len() - init);
        if let Some(at) = plain_find(&s[init..], &p) {
            lua.push(Value::Int((init + at) as i64 + 1))?;
            lua.push(Value::Int((init + at + p.len()) as i64))?;
            return Ok(Action::Return(2));
        }
        return give(lua, Value::Nil);
    }
    let anchor = p.first() == Some(&b'^');
    let mut matcher = Matcher::new(&s, &p[usize::from(anchor)..]);
    let mut at = init;
    let found = loop {
        match matcher.attempt(at) {
            Ok(Some(end)) => break Some((at, end)),
            Ok(None) => {}
            Err(error) => {
                lua.work(matcher.steps / 16);
                return Err(pattern_error(lua, error));
            }
        }
        if at >= s.len() || anchor {
            break None;
        }
        at += 1;
    };
    lua.work(matcher.steps / 16);
    match found {
        Some((start, end)) if find => {
            lua.push(Value::Int(start as i64 + 1))?;
            lua.push(Value::Int(end as i64))?;
            let n = push_captures(lua, &matcher, None)?;
            Ok(Action::Return(n + 2))
        }
        Some(found) => {
            let n = push_captures(lua, &matcher, Some(found))?;
            Ok(Action::Return(n))
        }
        None => give(lua, Value::Nil),
    }
}

pub(super) fn find(lua: &mut Lua) -> Outcome {
    find_or_match(lua, true)
}

pub(super) fn str_match(lua: &mut Lua) -> Outcome {
    find_or_match(lua, false)
}

/// Where a `gmatch` iteration stands.
struct Iteration {
    position: usize,
    last_match: Option<usize>,
}

/// What C's `GMatchState` takes.
const ITERATION_BYTES: usize = 600;

/// Upvalues: the subject, the pattern and the [`Iteration`].
fn gmatch_step(lua: &mut Lua) -> Outcome {
    let s = super::shared(lua, lua.upvalue(1));
    let p = super::shared(lua, lua.upvalue(2));
    let state = lua.upvalue(3);
    let Some(iteration) = lua.userdata::<Iteration>(state) else {
        return Ok(Action::Return(0));
    };
    let (mut at, last) = (iteration.position, iteration.last_match);
    let mut matcher = Matcher::new(&s, &p);
    while at <= s.len() {
        match matcher.attempt(at) {
            Ok(Some(end)) if Some(end) != last => {
                lua.work(matcher.steps / 16);
                if let Some(iteration) = lua.userdata_mut::<Iteration>(state) {
                    iteration.position = end;
                    iteration.last_match = Some(end);
                }
                let n = push_captures(lua, &matcher, Some((at, end)))?;
                return Ok(Action::Return(n));
            }
            Ok(_) => {}
            Err(error) => return Err(pattern_error(lua, error)),
        }
        at += 1;
    }
    lua.work(matcher.steps / 16);
    Ok(Action::Return(0))
}

pub(super) fn gmatch(lua: &mut Lua) -> Outcome {
    let s = lua.check_bytes(1)?;
    lua.check_bytes(2)?;
    let init = lua.opt_integer(3, 1)?;
    let init = (start_position(init, s.len()) - 1).min(s.len() + 1);
    let iteration = Iteration {
        position: init,
        last_match: None,
    };
    let state = lua.create_userdata(iteration, ITERATION_BYTES)?;
    let (subject, pattern) = (lua.arg(1), lua.arg(2));
    let step = lua.create_function(vec![subject, pattern, state], gmatch_step)?;
    give(lua, step)
}

/// `gsub` under way. The arguments stay where they were.
struct Substitution {
    src: Arc<[u8]>,
    pat: Arc<[u8]>,
    anchor: bool,
    replacement: Type,
    max: i64,
    count: i64,
    changed: bool,
    position: usize,
    last_match: Option<usize>,
    out: Buffer,
    /// The match a function or table is being asked about.
    pending: Option<(usize, usize)>,
    done: bool,
}

impl Substitution {
    /// Appends the replacement string, with its `%` escapes.
    fn add_string(
        &mut self,
        lua: &mut Lua,
        matcher: &Matcher,
        template: &[u8],
        s: usize,
        e: usize,
    ) -> Result<(), LuaError> {
        let mut rest = template;
        while let Some(i) = rest.iter().position(|&c| c == b'%') {
            self.out.push(lua, &rest[..i])?;
            let c = rest.get(i + 1).copied().unwrap_or(0);
            match c {
                b'%' => self.out.push_byte(lua, c)?,
                b'0' => self.out.push(lua, &matcher.src[s..e])?,
                b'1'..=b'9' => match matcher.captured(usize::from(c - b'1'), s, e) {
                    Ok(Captured::Text(from, to)) => self.out.push(lua, &matcher.src[from..to])?,
                    Ok(Captured::Position(p)) => self.out.push(lua, p.to_string().as_bytes())?,
                    Err(error) => return Err(pattern_error(lua, error)),
                },
                _ => {
                    return Err(lua.error_from_host("invalid use of '%' in replacement string"));
                }
            }
            rest = &rest[(i + 2).min(rest.len())..];
        }
        self.out.push(lua, rest)
    }

    /// What a function or table gave for the match from `s` to `e`.
    fn add_answer(
        &mut self,
        lua: &mut Lua,
        answer: Value,
        s: usize,
        e: usize,
    ) -> Result<(), LuaError> {
        if !answer.truthy() {
            let src = self.src.clone();
            return self.out.push(lua, &src[s..e]);
        }
        let Some(text) = lua.string_like(answer).map(|t| t.into_owned()) else {
            let kind = answer.type_name();
            return Err(lua.error_from_host(format!("invalid replacement value (a {kind})")));
        };
        self.changed = true;
        self.out.push(lua, &text)
    }

    /// Goes past a match, or one byte; true when there is nothing left to try.
    fn advance(&mut self, lua: &mut Lua, matched: Option<usize>) -> Result<(), LuaError> {
        match matched {
            Some(end) => {
                self.position = end;
                self.last_match = Some(end);
            }
            None => match self.src.get(self.position) {
                Some(&c) => {
                    self.out.push_byte(lua, c)?;
                    self.position += 1;
                }
                None => self.done = true,
            },
        }
        if self.anchor {
            self.done = true;
        }
        Ok(())
    }
}

impl Task for Substitution {
    fn step(&mut self, lua: &mut Lua, answer: Value) -> Result<Request, LuaError> {
        if let Some((s, e)) = self.pending.take() {
            // Keep the answer while the buffer grows.
            lua.push(answer)?;
            self.add_answer(lua, answer, s, e)?;
            lua.pop();
            self.advance(lua, Some(e))?;
        }
        let (src, pat) = (self.src.clone(), self.pat.clone());
        let mut matcher = Matcher::new(&src, &pat[usize::from(self.anchor)..]);
        while !self.done && self.count < self.max {
            let s = self.position;
            let found = matcher.attempt(s);
            lua.work(1 + matcher.steps / 16);
            matcher.steps = 0;
            let end = match found {
                Ok(end) => end.filter(|&e| self.last_match != Some(e)),
                Err(error) => return Err(pattern_error(lua, error)),
            };
            let Some(e) = end else {
                self.advance(lua, None)?;
                continue;
            };
            self.count += 1;
            match self.replacement {
                Type::Function => {
                    self.out.hold(lua)?;
                    let function = lua.arg(3);
                    lua.push(function)?;
                    let n = push_captures(lua, &matcher, Some((s, e)))?;
                    self.pending = Some((s, e));
                    return Ok(Request::Call { args: n });
                }
                Type::Table => {
                    self.out.hold(lua)?;
                    let key = capture_value(lua, &matcher, 0, s, e)?;
                    self.pending = Some((s, e));
                    return Ok(Request::Get(lua.arg(3), key));
                }
                _ => {
                    let template = super::shared(lua, lua.arg(3));
                    self.add_string(lua, &matcher, &template, s, e)?;
                    self.changed = true;
                    self.advance(lua, Some(e))?;
                }
            }
        }
        lua.push(Value::Nil)?;
        if self.changed {
            let rest = src.get(self.position..).unwrap_or_default();
            self.out.push(lua, rest)?;
            let result = self.out.string(lua)?;
            lua.pop();
            lua.push(result)?;
        } else {
            lua.pop();
            let original = lua.arg(1);
            lua.push(original)?;
        }
        lua.push(Value::Int(self.count))?;
        Ok(Request::Done(2))
    }
}

pub(super) fn gsub(lua: &mut Lua) -> Outcome {
    let src = lua.check_bytes(1)?;
    let pat = lua.check_bytes(2)?;
    let replacement = lua.arg_type(3);
    let max = lua.opt_integer(4, src.len() as i64 + 1)?;
    let replacement = match replacement {
        Some(t @ (Type::Number | Type::String | Type::Function | Type::Table)) => t,
        _ => return Err(lua.arg_type_error(3, "string/function/table")),
    };
    if replacement == Type::Number {
        lua.check_bytes(3)?;
    }
    // Arguments beyond those four would be in the way of the buffer's slot.
    lua.set_top(lua.top().min(4))?;
    let out = Buffer::with_slot(lua)?;
    let substitution = Substitution {
        anchor: pat.first() == Some(&b'^'),
        src,
        pat,
        replacement,
        max,
        count: 0,
        changed: false,
        position: 0,
        last_match: None,
        out,
        pending: None,
        done: false,
    };
    task::run(lua, substitution)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(src: &str, pat: &str) -> Result<Option<usize>, String> {
        Matcher::new(src.as_bytes(), pat.as_bytes())
            .attempt(0)
            .map_err(|e| e.message())
    }

    #[test]
    fn classes_and_suffixes() {
        assert_eq!(run("abc123", "%a+"), Ok(Some(3)));
        assert_eq!(run("abc", "[^%d]-c"), Ok(Some(3)));
        assert_eq!(run("(a(b))x", "%b()"), Ok(Some(6)));
        assert_eq!(run("aXbX", "(a)X%1"), Ok(None));
    }

    #[test]
    fn limits() {
        assert_eq!(
            run(&"a".repeat(300), &"a?".repeat(300)),
            Err("pattern too complex".into())
        );
        assert_eq!(run("", &"()".repeat(33)), Err("too many captures".into()));
        assert_eq!(
            run("a", "%"),
            Err("malformed pattern (ends with '%')".into())
        );
    }
}
