//! Regular expressions as `regex_comp()` compiles them: PCRE2 syntax, matched
//! over bytes unless the pattern asks for UTF. The pattern is read as PCRE2
//! reads it and written anew for the libraries: `regex-automata`, which takes
//! linear time, and `fancy-regex` for what only going back can find.

use std::sync::OnceLock;

use hap_core::msg;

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
mod ucp;

pub use errors::Error;
use translate::{Program, Slot};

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

/// How much one search may go back before it is given up, which C does at the
/// match limit of PCRE2: nothing matched.
const BACKTRACK_LIMIT: usize = 1_000_000;

#[derive(Debug, Clone)]
enum Matcher {
    Linear(::regex_automata::meta::Regex),
    /// Works on text, so without UTF pattern and subject are given one
    /// character per byte.
    Backtracking(Box<fancy_regex::Regex>),
}

/// The spans of the whole match and of the written groups.
type Spans = Vec<Option<(usize, usize)>>;

/// A written pattern, built.
#[derive(Debug, Clone)]
struct Engine {
    matcher: Matcher,
    slots: Vec<Slot>,
    utf: bool,
    skips_line_feed: bool,
}

/// A search of the backtracking library, which a fault in it must not take the
/// connection with: nothing matched.
fn guarded<T>(search: impl FnOnce() -> Option<T>) -> Option<T> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(search)).ok()?
}

/// The linear library's matcher, unless the pattern is too large for it.
fn linear(program: &Program) -> Option<Matcher> {
    use ::regex_automata::{meta, util::syntax};
    // One more engine is built for captures alone, which costs memory.
    let captures = program.slots.iter().any(|s| matches!(s, Slot::Capture(_)));
    meta::Regex::builder()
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
        .ok()
        .map(Matcher::Linear)
}

impl Engine {
    fn new(parsed: &parse::Parsed, source: &[u8], inside: bool) -> Option<Engine> {
        let mut program = translate::translate(source, parsed, inside, false)?;
        let built = (!program.backtracks).then(|| linear(&program)).flatten();
        let matcher = match built {
            Some(matcher) => matcher,
            None => {
                // The linear library has a limit on size which the other may
                // not come to.
                if !program.backtracks {
                    program = translate::translate(source, parsed, inside, true)?;
                }
                let built = fancy_regex::RegexBuilder::new(&program.text)
                    .backtrack_limit(BACKTRACK_LIMIT)
                    .build()
                    .ok()?;
                Matcher::Backtracking(Box::new(built))
            }
        };
        Some(Engine {
            matcher,
            slots: program.slots,
            utf: program.utf,
            skips_line_feed: program.skips_line_feed,
        })
    }

    /// The first match which starts at or after `from`, as the libraries give
    /// it.
    fn search(&self, text: &[u8], from: usize) -> Option<Spans> {
        match &self.matcher {
            Matcher::Linear(r) => {
                let mut found = r.create_captures();
                let input = ::regex_automata::Input::new(text).range(from..);
                r.captures(input, &mut found);
                found.get_match()?;
                let spans = (0..=self.slots.len()).map(|i| found.get_group(i));
                Some(spans.map(|s| s.map(|s| (s.start, s.end))).collect())
            }
            Matcher::Backtracking(r) if self.utf => {
                let text = std::str::from_utf8(text).ok()?;
                let found = guarded(|| r.captures_from_pos(text, from).ok()?)?;
                let spans = (0..=self.slots.len()).map(|i| found.get(i));
                Some(spans.map(|m| m.map(|m| (m.start(), m.end()))).collect())
            }
            Matcher::Backtracking(r) => {
                let mut mapped = String::with_capacity(text.len());
                // where each byte starts in the mapped text
                let mut starts = Vec::with_capacity(text.len() + 1);
                for &b in text {
                    starts.push(mapped.len());
                    mapped.push(set::stand_in(b));
                }
                starts.push(mapped.len());
                let at = *starts.get(from)?;
                let found = guarded(|| r.captures_from_pos(&mapped, at).ok()?)?;
                let back = |at: usize| starts.partition_point(|&s| s < at);
                let spans = (0..=self.slots.len()).map(|i| found.get(i));
                Some(
                    spans
                        .map(|m| m.map(|m| (back(m.start()), back(m.end()))))
                        .collect(),
                )
            }
        }
    }

    fn is_match(&self, text: &[u8]) -> bool {
        match &self.matcher {
            // Where the match is need not be found then.
            Matcher::Linear(r) if !self.utf && !self.skips_line_feed => r.is_match(text),
            _ => self.captures(text).is_some(),
        }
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

#[derive(Debug, Clone)]
pub struct Regex {
    /// `None` for a pattern C takes and neither library can run. It matches
    /// nothing, so whoever compiles one has to ask [`Regex::unrunnable`].
    engine: Option<Engine>,
    /// For searches inside a text, if they differ: the pattern has a `^`.
    inside: Option<Box<Inside>>,
}

/// What builds the second engine when it is first needed: few expressions ever
/// search inside a text.
#[derive(Debug, Clone)]
struct Inside {
    source: Vec<u8>,
    ignore_case: bool,
    captures: bool,
    engine: OnceLock<Option<Engine>>,
}

impl Inside {
    fn engine(&self) -> Option<&Engine> {
        let build = || {
            let parsed = pcre2_compile(&self.source, self.ignore_case, self.captures).ok()?;
            Engine::new(&parsed, &self.source, true)
        };
        self.engine.get_or_init(build).as_ref()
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
        let engine = Engine::new(&parsed, source, false);
        let circumflex = parsed
            .items
            .iter()
            .any(|i| matches!(i, parse::Item::Circumflex));
        let inside = (circumflex && engine.is_some()).then(|| {
            Box::new(Inside {
                source: source.to_vec(),
                ignore_case,
                captures,
                engine: OnceLock::new(),
            })
        });
        Ok(Regex { engine, inside })
    }

    /// Whether the pattern is valid but cannot be run here. A start has to
    /// refuse a configuration with one, and a runtime request has to fail.
    pub fn unrunnable(&self) -> bool {
        self.engine.is_none()
    }

    pub fn is_match(&self, text: &[u8]) -> bool {
        self.engine.as_ref().is_some_and(|e| e.is_match(text))
    }

    /// The first match in `text`.
    pub fn captures(&self, text: &[u8]) -> Option<Captures> {
        self.engine.as_ref()?.captures(text)
    }

    /// The first match in `text`, which is the rest of a longer one: `^` does
    /// not match at its start (`REG_NOTBOL`).
    pub fn captures_inside(&self, text: &[u8]) -> Option<Captures> {
        match &self.inside {
            Some(inside) => inside.engine()?.captures(text),
            None => self.captures(text),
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
    fn valid_patterns_nothing_can_run() {
        let r = Regex::new(b"a(*SKIP)b", false).expect("C takes it");
        assert!(r.unrunnable() && !r.is_match(b"x"));
        assert!(!Regex::new(b"a(?=b)", false).expect("regex").unrunnable());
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
