//! Regular expressions as `regex_comp()` compiles them: PCRE2 syntax, matched
//! over bytes unless the pattern asks for UTF. The pattern is read as PCRE2
//! reads it. [`backtrack`] matches it as PCRE2 does, which is quick for most
//! searches. For those which take it long the pattern is written anew for
//! `regex-automata`, which takes linear time, where that means the same.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering::Relaxed};

use hap_core::msg;

mod backtrack;
mod compile;
mod errors;
mod literals;
#[cfg(test)]
mod matches;
mod parse;
#[cfg(test)]
mod recorded;
mod set;
mod translate;
mod tree;
mod ucd;
mod ucp;

pub use errors::Error;
use translate::Slot;

/// Capture groups that replacements can use (`MAX_MATCH`).
pub const MAX_MATCH: usize = 10;

/// `regex_comp()` as far as it is `pcre2_compile()`: reads `source` up to its
/// first NUL, with the options HAProxy sets.
fn pcre2_compile(source: &[u8], ignore_case: bool, captures: bool) -> Result<parse::Parsed, Error> {
    let mut options = 0;
    if ignore_case {
        options |= parse::CASELESS;
    }
    if !captures {
        options |= parse::NO_AUTO_CAPTURE;
    }
    let mut parsed = parse::parse(source, options)?;
    compile::check(source, &mut parsed)?;
    Ok(parsed)
}

/// What C says about the pattern `source`, if it refuses it.
pub fn check(source: &[u8], ignore_case: bool, captures: bool) -> Result<(), Error> {
    pcre2_compile(c_string(source), ignore_case, captures).map(|_| ())
}

/// `source` as C sees it, which ends at the first NUL.
fn c_string(source: &[u8]) -> &[u8] {
    source.split(|&c| c == 0).next().unwrap_or_default()
}

/// The offsets of a match and its first captures.
pub type Captures = [Option<(usize, usize)>; MAX_MATCH];

/// The spans of the whole match and of the written groups.
type Spans = Vec<Option<(usize, usize)>>;

/// A pattern written for the linear library, built.
#[derive(Debug, Clone)]
struct Linear {
    matcher: ::regex_automata::meta::Regex,
    slots: Vec<Slot>,
    utf: bool,
    skips_line_feed: bool,
}

/// The linear library's matcher, unless the pattern asks for what only going
/// back can find or is too large for it.
fn linear(parsed: &parse::Parsed, source: &[u8], inside: bool) -> Option<Linear> {
    use ::regex_automata::{meta, util::syntax};
    let program = translate::translate(source, parsed, inside)?;
    // One more engine is built for captures alone, which costs memory.
    let captures = program.slots.iter().any(|s| matches!(s, Slot::Capture(_)));
    let matcher = meta::Regex::builder()
        .configure(
            meta::Config::new()
                .onepass(captures)
                .utf8_empty(program.utf)
                .nfa_size_limit(Some(10 << 20))
                .hybrid_cache_capacity(2 << 20),
        )
        .syntax(
            syntax::Config::new()
                .unicode(program.utf)
                .utf8(false)
                .nest_limit(1000),
        )
        .build(&program.text)
        .ok()?;
    Some(Linear {
        matcher,
        slots: program.slots,
        utf: program.utf,
        skips_line_feed: program.skips_line_feed,
    })
}

impl Linear {
    /// The first match which starts at or after `from`, as the library gives
    /// it.
    fn search(&self, text: &[u8], from: usize) -> Option<Spans> {
        let mut found = self.matcher.create_captures();
        let input = ::regex_automata::Input::new(text).range(from..);
        self.matcher.captures(input, &mut found);
        found.get_match()?;
        let spans = (0..=self.slots.len()).map(|i| found.get_group(i));
        Some(spans.map(|s| s.map(|s| (s.start, s.end))).collect())
    }

    /// Where the first match is tried from: the start of the search which
    /// found it, which `\K` does not move.
    fn start(&self, text: &[u8]) -> Option<usize> {
        let mut from = 0;
        loop {
            let input = ::regex_automata::Input::new(text).range(from..);
            let start = self.matcher.search(&input)?.start();
            let between = self.skips_line_feed
                && start > 0
                && text.get(start - 1) == Some(&b'\r')
                && text.get(start) == Some(&b'\n');
            if !between {
                return Some(start);
            }
            from = start + 1;
        }
    }

    fn is_match(&self, text: &[u8]) -> bool {
        // Where the match is need not be found then.
        if !self.utf && !self.skips_line_feed {
            return self.matcher.is_match(text);
        }
        self.captures(text).is_some()
    }

    fn captures(&self, text: &[u8]) -> Option<Captures> {
        // C refuses a text which is not UTF-8 for such a pattern.
        if self.utf && std::str::from_utf8(text).is_err() {
            return None;
        }
        let mut spans = self.search(text, 0)?;
        // C does not start a match between CR and LF when it moves on.
        while self.skips_line_feed
            && let Some(Some((start, _))) = spans.first().copied()
            && start > 0
            && text.get(start - 1) == Some(&b'\r')
            && text.get(start) == Some(&b'\n')
        {
            spans = self.search(text, start + 1)?;
        }
        let (start, taken) = spans.first().copied().flatten()?;
        let mut end = taken;
        let mut kept = None;
        let written = self.slots.iter().zip(spans.iter().skip(1));
        for (&slot, &span) in written.clone() {
            match (slot, span) {
                (Slot::End, Some((at, _))) => end = end.min(at),
                (Slot::Keep, Some((at, _))) => kept = kept.max(Some(at)),
                _ => {}
            }
        }
        let mut out: Captures = [None; MAX_MATCH];
        out[0] = Some((kept.unwrap_or(start).min(end), end));
        for (&slot, &span) in written {
            if let (Slot::Capture(number), Some((a, b))) = (slot, span)
                && let Some(entry) = out.get_mut(number as usize)
            {
                // A lookahead captures past the end of the match, which
                // only a final newline taken for `$` must not.
                let limit = if end < taken { end } else { usize::MAX };
                let span = (a.min(limit), b.min(limit));
                if entry.is_none_or(|old| old.1 <= span.1) {
                    *entry = Some(span);
                }
            }
        }
        Some(out)
    }
}

/// The linear program costs some twenty kilobytes and a hundred times as long
/// to build as the other. It is several times as quick on most searches, so it
/// is built for the patterns which are searched first, up to this many.
const MOST_WARM: usize = 128;

/// The searches after which a pattern is one which is used.
const WARM: u32 = 16;

/// The places the matcher which goes back tries a match at, for captures,
/// before the linear program is asked where the match is: each costs it some
/// thirty times what a byte costs the other.
const FEW_PLACES: u32 = 4;

/// The linear programs which there are for being used.
static WARMED: AtomicUsize = AtomicUsize::new(0);

/// A compiled pattern.
#[derive(Debug, Clone)]
pub struct Regex {
    /// The pattern as it was read, to build the linear program from.
    source: Box<[u8]>,
    ignore_case: bool,
    captures: bool,
    /// Missing only if it could not be made, then the other is built at once.
    backtracking: Option<Box<backtrack::Program>>,
    /// The captures of the linear program are not those of PCRE2.
    own_captures: bool,
    /// Where the tables of PCRE2 let a repeat keep what follows it could
    /// take, or a group is skipped, only its own matcher gives the same.
    no_linear: bool,
    /// The pattern has a `^`, so a search inside a text takes another linear
    /// program.
    circumflex: bool,
    linear: OnceLock<Option<Box<Linear>>>,
    /// The searches made while there was none.
    searches: Searches,
    /// The literals of which a match needs one, each behind its length; none
    /// but for an expression of a list.
    literals: Box<[u8]>,
    /// The linear program for searches inside a text, if the pattern has a
    /// `^`: few expressions ever search there.
    inside: OnceLock<Option<Box<Linear>>>,
}

/// How often a pattern was searched, and whether it counts among the warmed.
#[derive(Debug, Default)]
struct Searches {
    made: AtomicU32,
    counted: AtomicBool,
}

impl Clone for Searches {
    fn clone(&self) -> Searches {
        let counted = self.counted.load(Relaxed);
        WARMED.fetch_add(usize::from(counted), Relaxed);
        Searches {
            made: AtomicU32::new(self.made.load(Relaxed)),
            counted: AtomicBool::new(counted),
        }
    }
}

impl Drop for Searches {
    fn drop(&mut self) {
        WARMED.fetch_sub(usize::from(*self.counted.get_mut()), Relaxed);
    }
}

impl Regex {
    /// Compiles `source`. The error is a complete message.
    pub fn new(source: &[u8], ignore_case: bool) -> Result<Regex, Vec<u8>> {
        Regex::compile(source, ignore_case, true, false)
    }

    /// As [`Regex::new`] where C asks for no captures (`PCRE2_NO_AUTO_CAPTURE`),
    /// with which plain parentheses cannot be referred to.
    pub fn without_captures(source: &[u8], ignore_case: bool) -> Result<Regex, Vec<u8>> {
        Regex::compile(source, ignore_case, false, false)
    }

    /// An expression of a list of patterns, without captures unless
    /// `captures`, which keeps what lets a long list leave it out
    /// ([`Regex::required_literals`]).
    pub fn in_list(source: &[u8], ignore_case: bool, captures: bool) -> Result<Regex, Vec<u8>> {
        Regex::compile(source, ignore_case, captures, true)
    }

    fn compile(
        source: &[u8],
        ignore_case: bool,
        captures: bool,
        listed: bool,
    ) -> Result<Regex, Vec<u8>> {
        let source = c_string(source);
        let invalid = |e: Error| {
            msg!(
                "regex '{}' is invalid (error={}, erroffset={})",
                source,
                e.text,
                e.offset
            )
        };
        let parsed = pcre2_compile(source, ignore_case, captures).map_err(invalid)?;
        let literals = if listed {
            packed(literals::required(&parsed))
        } else {
            Box::default()
        };
        let program = backtrack::compile(source, &parsed);
        let no_linear = program
            .as_ref()
            .is_some_and(|p| p.possessed_more() || p.skips_a_group());
        // Where a repeated group may match nothing, the two libraries stop at
        // different places.
        let own_captures = program
            .as_ref()
            .is_some_and(backtrack::Program::repeats_nothing);
        let circumflex = parsed
            .items
            .iter()
            .any(|i| matches!(i, parse::Item::Circumflex));
        let built = OnceLock::new();
        if program.is_none() {
            let linear = linear(&parsed, source, false).map(Box::new);
            // Not to be had: the size of a pattern which is taken is bounded.
            if linear.is_none() {
                return Err(msg!(
                    "regex '{}' is invalid (error=regular expression is too large, erroffset={})",
                    source,
                    source.len()
                ));
            }
            let _ = built.set(linear);
        }
        Ok(Regex {
            source: source.into(),
            ignore_case,
            captures,
            backtracking: program.map(Box::new),
            own_captures,
            no_linear,
            circumflex,
            linear: built,
            searches: Searches::default(),
            literals,
            inside: OnceLock::new(),
        })
    }

    /// The linear program, unless there is none; `inside` for a search inside
    /// a text.
    fn linear(&self, inside: bool) -> Option<&Linear> {
        if self.no_linear {
            return None;
        }
        let inside = inside && self.circumflex;
        let cell = if inside { &self.inside } else { &self.linear };
        cell.get_or_init(|| {
            let parsed = pcre2_compile(&self.source, self.ignore_case, self.captures).ok()?;
            linear(&parsed, &self.source, inside).map(Box::new)
        })
        .as_deref()
    }

    /// The linear program if there is one, or if the pattern has now been
    /// searched often enough to have one built.
    fn warmed(&self, inside: bool) -> Option<&Linear> {
        let inside = inside && self.circumflex;
        let cell = if inside { &self.inside } else { &self.linear };
        if let Some(built) = cell.get() {
            return built.as_deref();
        }
        if self.no_linear
            || WARMED.load(Relaxed) >= MOST_WARM
            || self.searches.made.fetch_add(1, Relaxed) < WARM
        {
            return None;
        }
        if !self.searches.counted.swap(true, Relaxed) {
            WARMED.fetch_add(1, Relaxed);
        }
        self.linear(inside)
    }

    /// Literals in lower case of which one is in every text the pattern
    /// matches, letters in either case; none if there is no such list, or the
    /// expression is not one of a list ([`Regex::in_list`]).
    pub fn required_literals(&self) -> impl Iterator<Item = &[u8]> {
        let mut rest = &self.literals[..];
        std::iter::from_fn(move || {
            let (&length, after) = rest.split_first()?;
            let (literal, after) = after.split_at_checked(usize::from(length))?;
            rest = after;
            Some(literal)
        })
    }

    pub fn is_match(&self, text: &[u8]) -> bool {
        let Some(program) = &self.backtracking else {
            return self.linear(false).is_some_and(|l| l.is_match(text));
        };
        // Where the match has to be verified, the linear program adds to the
        // time of a short search.
        let verified = program.may_give_up(text.len());
        if !verified && let Some(linear) = self.warmed(false) {
            return linear.is_match(text);
        }
        if let Some(found) = program.try_find(text, false, backtrack::budget(text.len())) {
            return found.is_some();
        }
        match self.linear(false) {
            // The linear library never gives up, so a match it finds with
            // such a pattern is one only if the other finds it too.
            Some(linear) if verified => {
                linear.is_match(text) && program.find(text, false).is_some()
            }
            Some(linear) => linear.is_match(text),
            None => program.find(text, false).is_some(),
        }
    }

    /// The first match in `text`.
    pub fn captures(&self, text: &[u8]) -> Option<Captures> {
        self.found(text, false, true)
    }

    /// The first match in `text`, which is the rest of a longer one: `^` does
    /// not match at its start (`REG_NOTBOL`).
    pub fn captures_inside(&self, text: &[u8]) -> Option<Captures> {
        self.found(text, true, true)
    }

    /// [`Regex::captures_inside`] where a match was found just before, as in a
    /// loop over all of them: that there is none is not asked first.
    pub fn captures_next(&self, text: &[u8]) -> Option<Captures> {
        self.found(text, true, false)
    }

    fn found(&self, text: &[u8], not_bol: bool, screen: bool) -> Option<Captures> {
        let Some(program) = &self.backtracking else {
            return self.linear(not_bol)?.captures(text);
        };
        let verified = program.may_give_up(text.len());
        // The linear program says quickest that there is no match. Where there
        // is one the other finds its captures sooner.
        if screen
            && !verified
            && let Some(linear) = self.warmed(not_bol)
            && !linear.is_match(text)
        {
            return None;
        }
        if let Some(found) = self.go_back(program, text, not_bol, verified) {
            return found;
        }
        if self.own_captures {
            return program.find(text, not_bol);
        }
        match self.linear(not_bol) {
            Some(linear) if !verified => linear.captures(text),
            Some(linear) if linear.is_match(text) => program.find(text, not_bol),
            Some(_) => None,
            None => program.find(text, not_bol),
        }
    }
}

impl Regex {
    /// The captures as the matcher which goes back finds them, or `None` if
    /// that takes it long.
    fn go_back(
        &self,
        program: &backtrack::Program,
        text: &[u8],
        not_bol: bool,
        verified: bool,
    ) -> Option<Option<Captures>> {
        let budget = backtrack::budget(text.len());
        // Where the linear program and this one could differ, it goes alone.
        if verified || self.own_captures || program.anchored() {
            return program.try_find(text, not_bol, budget);
        }
        // Most matches are near the start and short.
        let short = budget.min(64 + text.len() as u64 / 2);
        if let Some(found) = program.try_find_from(text, not_bol, 0, FEW_PLACES, short) {
            return Some(found);
        }
        // The linear program goes over the places before the match once, which
        // this one would try one by one.
        let Some(linear) = self.warmed(not_bol) else {
            return program.try_find(text, not_bol, budget);
        };
        match linear.start(text) {
            Some(from) => program.try_find_from(text, not_bol, from, u32::MAX, budget),
            None => Some(None),
        }
    }
}

/// Each literal behind its length.
fn packed(set: Option<Vec<Vec<u8>>>) -> Box<[u8]> {
    let mut packed = Vec::new();
    for literal in set.unwrap_or_default() {
        packed.push(literal.len() as u8);
        packed.extend(literal);
    }
    packed.into_boxed_slice()
}

/// What the group `number` of `found` took of `text`, if it is set. `\K` in a
/// lookaround may put the start of a match behind its end, which is taken as
/// empty.
pub fn group<'t>(found: &Captures, number: usize, text: &'t [u8]) -> Option<&'t [u8]> {
    let (from, to) = (*found.get(number)?)?;
    Some(text.get(from..to).unwrap_or_default())
}

/// `exp_replace()`: expands `\0`-`\9`, `\xNN` and other escapes of
/// `replacement` with the captures of `text`. `None` if the escape is truncated
/// or the result does not stay below `size`.
pub fn replace(replacement: &[u8], text: &[u8], found: &Captures, size: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    replace_into(&mut out, replacement, text, found, size).then_some(out)
}

/// [`replace`] at the end of `out`, which is left as it was where that fails.
pub fn replace_into(
    out: &mut Vec<u8>,
    replacement: &[u8],
    text: &[u8],
    found: &Captures,
    size: usize,
) -> bool {
    let base = out.len();
    let done = expand(out, replacement, text, found, base.saturating_add(size));
    if done.is_none() {
        out.truncate(base);
    }
    done.is_some()
}

fn expand(
    out: &mut Vec<u8>,
    replacement: &[u8],
    text: &[u8],
    found: &Captures,
    end: usize,
) -> Option<()> {
    let mut rest = replacement.iter().copied();
    while let Some(c) = rest.next() {
        if c == 0 {
            break;
        }
        let byte = if c != b'\\' {
            c
        } else {
            match rest.next().filter(|&c| c != 0)? {
                d @ b'0'..=b'9' => {
                    if let Some(part) = group(found, usize::from(d - b'0'), text) {
                        if out.len() + part.len() >= end {
                            return None;
                        }
                        out.extend_from_slice(part);
                    }
                    continue;
                }
                b'x' => {
                    let mut digit = || {
                        let c = rest.next().filter(|&c| c != 0)?;
                        let mut v = c.to_ascii_uppercase().wrapping_sub(b'0');
                        if v > 9 {
                            v = v.wrapping_sub(b'A' - b'9' - 1);
                        }
                        Some(v)
                    };
                    let high = digit()?;
                    let low = digit()?;
                    (high << 4).wrapping_add(low)
                }
                other => other,
            }
        };
        if out.len() >= end {
            return None;
        }
        out.push(byte);
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replacements() {
        let r = Regex::new(b"(a+)(b)?", false).expect("regex");
        let found = r.captures(b"xaay").expect("match");
        assert_eq!(
            replace(b"<\\1\\2\\x41\\->", b"xaay", &found, 64),
            Some(b"<aaA->".to_vec())
        );
        assert_eq!(replace(b"a\\", b"", &found, 64), None);
        assert_eq!(replace(b"abc", b"", &found, 2), None);
        assert!(
            Regex::new(b"(?=a)a", false)
                .expect("lookahead")
                .is_match(b"a")
        );
        assert!(Regex::new(b"(", false).is_err());
    }

    #[test]
    fn a_match_which_starts_behind_its_end_is_empty() {
        let r = Regex::new(b"(?(DEFINE)(?<k>ab\\K))(?=(?&k))", false).expect("regex");
        let found = r.captures(b"xabyab").expect("match");
        assert_eq!(found[0], Some((3, 1)));
        assert_eq!(
            replace(b"<\\0>", b"xabyab", &found, 64),
            Some(b"<>".to_vec())
        );
    }

    #[test]
    fn whatever_c_takes_runs() {
        for pattern in ["(*sr:a)b", "\\p{bc=AL}", "\\X(*SKIP)x|(?R)"] {
            let r = Regex::new(pattern.as_bytes(), false).expect("C takes it");
            assert!(r.backtracking.is_some(), "{pattern}");
        }
        let outside = Regex::new(b"(*UTF)\\P{xuc}", false).expect("regex");
        assert!(!outside.is_match("\u{d7ff}\u{e000}".as_bytes()));
    }

    #[test]
    fn matches_as_recorded() {
        let mut wrong = Vec::new();
        for &(pattern, ignore_case, text, inside, expected) in matches::CASES {
            let r = Regex::new(pattern, ignore_case).expect("regex");
            let found = if inside {
                r.captures_inside(text)
            } else {
                r.captures(text)
            };
            let spans = found.map_or_else(
                || "-".to_string(),
                |found| {
                    let shown = found.map(|m| m.map_or("u".into(), |(a, b)| format!("{a}:{b}")));
                    let last = found.iter().rposition(Option::is_some).unwrap_or(0);
                    shown[..=last].join(",")
                },
            );
            if spans != expected {
                let text = String::from_utf8_lossy(text);
                wrong.push((String::from_utf8_lossy(pattern), text, spans, expected));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// Where PCRE2 has no match because of a limit, or of where `\C` left it.
    /// Pattern, subject and whether there is a match.
    #[test]
    fn frames_and_characters_as_pcre2_counts_them() {
        let thousand = [b"a".repeat(1000).as_slice(), b"b"].concat();
        let marks = format!("a*a*{}c|b", "(*MARK:m)".repeat(25));
        let cases: [(&str, &[u8], bool); 9] = [
            (&marks, &thousand, false),
            ("(*LIMIT_DEPTH=2)c*(?m:$)", b"c", false),
            ("(*LIMIT_DEPTH=2)c*$", b"c", true),
            ("(*UTF)(*LIMIT_DEPTH=2)(*UCP)\\p{Xuc}*#", b"@#", false),
            ("(*UTF)(*LIMIT_DEPTH=2)a*\\p{bc:L}", b"a@", false),
            ("(x|\\A){0}./", b"\nb/", false),
            ("(*UTF)\\C\\p{Any}$", "\u{2028}".as_bytes(), true),
            ("(*UTF)\\C+?\\x80", "\u{2028}".as_bytes(), false),
            ("(*UTF)\\C??_", "$\u{2028}_".as_bytes(), true),
        ];
        for (pattern, text, matches) in cases {
            let r = Regex::new(pattern.as_bytes(), false).expect("C takes it");
            assert_eq!(r.is_match(text), matches, "{pattern}");
            assert_eq!(r.captures(text).is_some(), matches, "{pattern}");
        }
    }

    /// Both ways to the answer: the matcher which goes back, and past its bound
    /// the linear one.
    #[test]
    fn long_searches_answer_as_short_ones() {
        let r = Regex::new(b"(a|b)*?c([0-9]+)$", false).expect("regex");
        for length in [0, 1, 100, 10_000] {
            let text = [b"a".repeat(length).as_slice(), b"c42"].concat();
            let found = r.captures(&text).expect("match");
            assert_eq!(found[0], Some((0, length + 3)));
            assert_eq!(found[2], Some((length + 1, length + 3)));
            assert!(r.is_match(&text));
            assert!(!r.is_match(&text[..length + 1]));
        }
    }

    /// The place the linear program names is the one the other would have
    /// found, going there one place at a time.
    #[test]
    fn matches_far_in_are_found_as_near_ones() {
        let patterns = [
            "([a-z]+)/",
            "/([a-z]+)/([^/]+)$",
            "x\\K([0-9]+)",
            "\\bab([0-9]*)\\b",
            "(?m)^ab(c)?",
            "(*ANYCRLF)\\n?ab",
            "(a|ab)(c|bcd)(d*)",
        ];
        let filler = b"q1-/ Q.\r\n9_";
        for pattern in patterns {
            let r = Regex::new(pattern.as_bytes(), false).expect("regex");
            for _ in 0..=WARM {
                r.captures(b"");
            }
            let program = r.backtracking.as_ref().expect("program");
            for end in ["ab/cd", "abcd", "x42", "\r\nabc", " ab7 ", "/ab/c9", ""] {
                for length in [0, 3, 40, 500] {
                    let mut text: Vec<u8> = filler.iter().copied().cycle().take(length).collect();
                    text.extend_from_slice(end.as_bytes());
                    for inside in [false, true] {
                        let alone = program.find(&text, inside);
                        let found = r.found(&text, inside, true);
                        assert_eq!(found, alone, "{pattern} {end:?} after {length}");
                    }
                }
            }
        }
    }

    /// A subject comes from the network: its depth is on the heap, and the
    /// limits of PCRE2 end what would not end soon.
    #[test]
    fn long_subjects() {
        let text = [b"a".repeat(100_000), b"b".repeat(100_000)].concat();
        let nested = Regex::new(b"^(a(?1)?b)$", false).expect("regex");
        assert!(nested.is_match(&text));
        assert!(!nested.is_match(&text[1..]));
        // Nothing but the limit on frames ends this one.
        let grows = Regex::new(b"(*NO_START_OPT)(a+)+b", false).expect("regex");
        assert!(!grows.is_match(&text[..100_000]));
        let calls = Regex::new(b"((?1)(?1)){30}x", false).expect("regex");
        assert!(!calls.is_match(&text[..100]));
    }

    #[test]
    fn bytes_above_127() {
        let matches = |pattern: &[u8], text: &[u8]| {
            let r = Regex::new(pattern, true).expect("regex");
            r.captures(text).and_then(|c| c[0])
        };
        // a raw byte, and a character that is two bytes
        assert_eq!(matches(b"a\xe9", b"xA\xe9"), Some((1, 3)));
        assert_eq!(
            matches("[\u{e9}]x".as_bytes(), "\u{e9}x".as_bytes()),
            Some((1, 3))
        );
        for prefix in ["", "(?=.)"] {
            let pattern = |p: &str| [prefix.as_bytes(), p.as_bytes()].concat();
            assert_eq!(matches(&pattern("\\xe9\\w"), b"\xc9a\xe9b"), Some((2, 4)));
            assert_eq!(matches(&pattern("\\w|\\s"), b"\xc3\xa0\x85"), None);
            assert_eq!(
                matches(&pattern("[\\x80-\\xff]{2}"), b"a\xc3\xa9"),
                Some((1, 3))
            );
        }
    }
}
