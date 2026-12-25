//! Regular expressions as `regex_comp()` compiles them: leftmost-first, over
//! bytes, with ASCII classes and case folding. PCRE syntax is used by the C build; the `regex` crate covers it except
//! for lookaround and backreferences, which `fancy-regex` adds.

use hap_core::msg;

mod compile;
mod errors;
mod parse;
#[cfg(test)]
mod recorded;
mod ucp;

pub use errors::Error;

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

#[derive(Debug, Clone)]
enum Engine {
    Plain(::regex::bytes::Regex),
    /// Works on text, so pattern and subject are given one character per byte.
    Fancy(Box<fancy_regex::Regex>),
    /// A pattern C takes and neither library builds. It matches nothing, so
    /// whoever compiles one has to ask [`Regex::unrunnable`].
    Unrunnable,
}

#[derive(Debug, Clone)]
pub struct Regex {
    engine: Engine,
    anchored: bool,
}

/// The character that stands for a byte in the text engine. Bytes above 127 go
/// to the private use area: no letters, digits or spaces and without case, as
/// PCRE sees them without UTF.
fn stand_in(byte: u8) -> char {
    if byte.is_ascii() {
        char::from(byte)
    } else {
        char::from_u32(0xE000 + u32::from(byte)).unwrap_or_default()
    }
}

/// The value of a `\x` escape that follows `\x`, and its length.
fn hex_escape(rest: &[u8]) -> Option<(u8, usize)> {
    let (digits, len) = match rest.first() {
        Some(b'{') => {
            let end = rest.iter().position(|&c| c == b'}')?;
            (&rest[1..end], end + 1)
        }
        _ => {
            let len = rest
                .iter()
                .take(2)
                .take_while(|c| c.is_ascii_hexdigit())
                .count();
            (&rest[..len], len)
        }
    };
    let value = u8::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok()?;
    Some((value, len))
}

/// Rewrites a byte pattern as an ASCII one, with `high` naming bytes above 127.
/// PCRE compiles without UTF: each byte of a character is one of its own.
fn translate(source: &[u8], high: fn(u8) -> String) -> String {
    let mut out = String::new();
    let mut i = 0;
    while let Some(&c) = source.get(i) {
        i += 1;
        if !c.is_ascii() {
            out.push_str(&high(c));
            continue;
        }
        if c != b'\\' {
            out.push(char::from(c));
            continue;
        }
        match source.get(i) {
            // an escaped byte that is not alphanumeric stands for itself
            Some(&next) if !next.is_ascii() => {
                out.push_str(&high(next));
                i += 1;
            }
            Some(b'x') => match hex_escape(&source[i + 1..]) {
                Some((value, len)) if !value.is_ascii() => {
                    out.push_str(&high(value));
                    i += 1 + len;
                }
                _ => {
                    out.push_str("\\x");
                    i += 1;
                }
            },
            Some(&next) => {
                out.push('\\');
                out.push(char::from(next));
                i += 1;
            }
            None => out.push('\\'),
        }
    }
    out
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
        pcre2_compile(source, ignore_case, captures).map_err(|e| {
            msg!(
                "regex '{}' is invalid (error={}, erroffset={})",
                source,
                e.text,
                e.offset
            )
        })?;
        let plain =
            ::regex::bytes::RegexBuilder::new(&translate(source, |b| format!("\\x{b:02X}")))
                .case_insensitive(ignore_case)
                .unicode(false)
                .build();
        // a `^` that is not the negation of a class
        let anchored = source
            .iter()
            .enumerate()
            .any(|(i, &c)| c == b'^' && (i == 0 || !matches!(source[i - 1], b'[' | b'\\')));
        let with = |engine| Regex { engine, anchored };
        if let Ok(r) = plain {
            return Ok(with(Engine::Plain(r)));
        }
        let text = translate(source, |b| format!("\\x{{{:X}}}", u32::from(stand_in(b))));
        let mut fancy = fancy_regex::RegexBuilder::new(&text);
        fancy.case_insensitive(ignore_case);
        Ok(with(match fancy.build() {
            Ok(r) => Engine::Fancy(Box::new(r)),
            Err(_) => Engine::Unrunnable,
        }))
    }

    /// Whether the pattern is valid but cannot be run here. A start has to
    /// refuse a configuration with one, and a runtime request has to fail.
    pub fn unrunnable(&self) -> bool {
        matches!(self.engine, Engine::Unrunnable)
    }

    /// Whether the expression cares where the text begins.
    pub fn anchored(&self) -> bool {
        self.anchored
    }

    pub fn is_match(&self, text: &[u8]) -> bool {
        self.captures_at(text, 0).is_some()
    }

    /// The first match starting at or after `from`.
    pub fn captures_at(&self, text: &[u8], from: usize) -> Option<Captures> {
        let mut out: Captures = [None; MAX_MATCH];
        match &self.engine {
            Engine::Unrunnable => return None,
            Engine::Plain(r) => {
                let found = r.captures_at(text, from)?;
                for (slot, m) in out.iter_mut().zip(found.iter()) {
                    *slot = m.map(|m| (m.start(), m.end()));
                }
            }
            Engine::Fancy(r) => {
                let mut mapped = String::with_capacity(text.len());
                // where each byte starts in the mapped text
                let mut starts = Vec::with_capacity(text.len() + 1);
                for &b in text {
                    starts.push(mapped.len());
                    mapped.push(stand_in(b));
                }
                starts.push(mapped.len());
                let found = r.captures_from_pos(&mapped, *starts.get(from)?).ok()??;
                let back = |at: usize| starts.partition_point(|&s| s < at);
                for (i, slot) in out.iter_mut().enumerate() {
                    *slot = found.get(i).map(|m| (back(m.start()), back(m.end())));
                }
            }
        }
        Some(out)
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
        let found = r.captures_at(b"xaay", 0).expect("match");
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
        let r = Regex::new(b"(*MARK:x)(*F)", false).expect("C takes it");
        assert!(r.unrunnable() && !r.is_match(b"x"));
        assert!(!Regex::new(b"a(?=b)", false).expect("regex").unrunnable());
    }

    #[test]
    fn bytes_above_127() {
        let matches = |pattern: &[u8], text: &[u8]| {
            let r = Regex::new(pattern, true).expect("regex");
            r.captures_at(text, 0).and_then(|c| c[0])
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
