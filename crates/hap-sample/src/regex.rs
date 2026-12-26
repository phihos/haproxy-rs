//! Regular expressions as `regex_comp()` compiles them: PCRE2 syntax, matched
//! over bytes unless the pattern asks for UTF. The pattern is read as PCRE2
//! reads it and written anew for `regex-automata`, which takes linear time;
//! what only going back can find is matched by [`backtrack`], as PCRE2 does it.

use std::sync::OnceLock;

use hap_core::msg;

mod backtrack;
mod compile;
mod errors;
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

/// The captures of a match of the program which goes back.
fn backtracked(program: &backtrack::Program, text: &[u8], not_bol: bool) -> Option<Captures> {
    let found = program.find(text, not_bol)?;
    let mut out: Captures = [None; MAX_MATCH];
    for (number, entry) in (0u32..).zip(out.iter_mut()) {
        *entry = found.group(number);
    }
    Some(out)
}

#[derive(Debug, Clone)]
pub struct Regex {
    /// Answers what the other would answer otherwise than PCRE2, or cannot be
    /// asked. With neither the pattern is one C takes and this cannot run: it
    /// matches nothing, so whoever compiles one has to ask
    /// [`Regex::unrunnable`].
    backtracking: Option<Box<backtrack::Program>>,
    /// The captures of the linear program are not those of PCRE2.
    own_captures: bool,
    linear: Option<Linear>,
    /// For searches inside a text, if the linear program differs: the pattern
    /// has a `^`.
    inside: Option<Box<Inside>>,
}

/// What builds the second linear program when it is first needed: few
/// expressions ever search inside a text.
#[derive(Debug, Clone)]
struct Inside {
    source: Vec<u8>,
    ignore_case: bool,
    captures: bool,
    built: OnceLock<(Option<Linear>, Option<backtrack::Program>)>,
}

impl Inside {
    /// The linear program for a search inside a text, or what matches there if
    /// there is none.
    fn built(&self) -> &(Option<Linear>, Option<backtrack::Program>) {
        self.built.get_or_init(|| {
            let Ok(parsed) = pcre2_compile(&self.source, self.ignore_case, self.captures) else {
                return (None, None);
            };
            match linear(&parsed, &self.source, true) {
                Some(built) => (Some(built), None),
                None => (None, backtrack::compile(&self.source, &parsed)),
            }
        })
    }
}

impl Regex {
    /// Compiles `source`. The error is a complete message.
    pub fn new(source: &[u8], ignore_case: bool) -> Result<Regex, Vec<u8>> {
        Regex::compile(source, ignore_case, true)
    }

    /// As [`Regex::new`] where C asks for no captures (`PCRE2_NO_AUTO_CAPTURE`),
    /// with which plain parentheses cannot be referred to.
    pub fn without_captures(source: &[u8], ignore_case: bool) -> Result<Regex, Vec<u8>> {
        Regex::compile(source, ignore_case, false)
    }

    fn compile(source: &[u8], ignore_case: bool, captures: bool) -> Result<Regex, Vec<u8>> {
        let source = c_string(source);
        let parsed = pcre2_compile(source, ignore_case, captures).map_err(|e| {
            msg!(
                "regex '{}' is invalid (error={}, erroffset={})",
                source,
                e.text,
                e.offset
            )
        })?;
        let program = backtrack::compile(source, &parsed);
        // Where the tables of PCRE2 let a repeat keep what follows it could
        // take, only its own matcher gives the same.
        let kept = program
            .as_ref()
            .is_some_and(backtrack::Program::possessed_more);
        let linear = (!kept).then(|| linear(&parsed, source, false)).flatten();
        // Where a repeated group may match nothing, the two libraries stop at
        // different places.
        let own_captures = program
            .as_ref()
            .is_some_and(backtrack::Program::repeats_nothing);
        let backtracking = program.filter(|program| {
            linear.is_none() || program.repeats_nothing() || program.can_give_up()
        });
        let circumflex = parsed
            .items
            .iter()
            .any(|i| matches!(i, parse::Item::Circumflex));
        let inside = (circumflex && linear.is_some()).then(|| {
            Box::new(Inside {
                source: source.to_vec(),
                ignore_case,
                captures,
                built: OnceLock::new(),
            })
        });
        Ok(Regex {
            backtracking: backtracking.map(Box::new),
            own_captures,
            linear,
            inside,
        })
    }

    /// Whether the pattern is valid but cannot be run here. A start has to
    /// refuse a configuration with one, and a runtime request has to fail.
    pub fn unrunnable(&self) -> bool {
        self.linear.is_none() && self.backtracking.is_none()
    }

    pub fn is_match(&self, text: &[u8]) -> bool {
        match (&self.linear, &self.backtracking) {
            (Some(linear), Some(program)) if program.may_give_up(text.len()) => {
                linear.is_match(text) && program.find(text, false).is_some()
            }
            (Some(linear), _) => linear.is_match(text),
            (None, Some(program)) => program.find(text, false).is_some(),
            (None, None) => false,
        }
    }

    /// The first match in `text`.
    pub fn captures(&self, text: &[u8]) -> Option<Captures> {
        self.found(text, self.linear.as_ref(), false)
    }

    /// The match of the linear program, where it answers as PCRE2 does.
    fn found(&self, text: &[u8], linear: Option<&Linear>, not_bol: bool) -> Option<Captures> {
        match (linear, &self.backtracking) {
            (Some(linear), Some(program)) if !self.own_captures => {
                if !program.may_give_up(text.len()) {
                    linear.captures(text)
                } else if linear.is_match(text) {
                    backtracked(program, text, not_bol)
                } else {
                    None
                }
            }
            (_, Some(program)) => backtracked(program, text, not_bol),
            (linear, None) => linear?.captures(text),
        }
    }

    /// The first match in `text`, which is the rest of a longer one: `^` does
    /// not match at its start (`REG_NOTBOL`).
    pub fn captures_inside(&self, text: &[u8]) -> Option<Captures> {
        match &self.inside {
            Some(inside) if !self.own_captures => match inside.built() {
                (Some(linear), _) => self.found(text, Some(linear), true),
                (None, program) => {
                    let program = self.backtracking.as_deref().or(program.as_ref())?;
                    backtracked(program, text, true)
                }
            },
            _ => self.found(text, self.linear.as_ref(), true),
        }
    }
}

/// `exp_replace()`: expands `\0`-`\9`, `\xNN` and other escapes of
/// `replacement` with the captures of `text`. `None` if the escape is truncated
/// or the result does not stay below `size`.
pub fn replace(replacement: &[u8], text: &[u8], found: &Captures, size: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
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
                    if let Some((from, to)) = found[usize::from(d - b'0')] {
                        if out.len() + (to - from) >= size {
                            return None;
                        }
                        out.extend_from_slice(&text[from..to]);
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
        if out.len() >= size {
            return None;
        }
        out.push(byte);
    }
    Some(out)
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
    fn whatever_c_takes_runs() {
        for pattern in ["(*sr:a)b", "\\p{bc=AL}", "\\X(*SKIP)x|(?R)"] {
            let r = Regex::new(pattern.as_bytes(), false).expect("C takes it");
            assert!(!r.unrunnable(), "{pattern}");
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
            if spans != expected || r.unrunnable() {
                let text = String::from_utf8_lossy(text);
                wrong.push((String::from_utf8_lossy(pattern), text, spans, expected));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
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
