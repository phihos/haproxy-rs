//! Regular expressions as `regex_comp()` compiles them: leftmost-first, over
//! bytes. PCRE syntax is used by the C build; the `regex` crate covers it except
//! for lookaround and backreferences, which `fancy-regex` adds.

/// Capture groups that replacements can use (`MAX_MATCH`).
pub const MAX_MATCH: usize = 10;

/// The offsets of a match and its first captures.
pub type Captures = [Option<(usize, usize)>; MAX_MATCH];

#[derive(Debug, Clone)]
enum Engine {
    Plain(::regex::bytes::Regex),
    Fancy(Box<fancy_regex::Regex>),
}

#[derive(Debug, Clone)]
pub struct Regex {
    engine: Engine,
    anchored: bool,
}

impl Regex {
    /// Compiles `source`. The error is a complete message.
    pub fn new(source: &[u8], ignore_case: bool) -> Result<Regex, String> {
        let shown = String::from_utf8_lossy(source);
        let text = std::str::from_utf8(source)
            .map_err(|_| format!("regex '{shown}' is invalid (error=not UTF-8, erroffset=0)"))?;
        let plain = ::regex::bytes::RegexBuilder::new(text)
            .case_insensitive(ignore_case)
            .unicode(false)
            .build();
        // a `^` that is not the negation of a class
        let anchored = source
            .iter()
            .enumerate()
            .any(|(i, &c)| c == b'^' && (i == 0 || !matches!(source[i - 1], b'[' | b'\\')));
        let with = |engine| Regex { engine, anchored };
        let error = match plain {
            Ok(r) => return Ok(with(Engine::Plain(r))),
            Err(e) => e,
        };
        let mut fancy = fancy_regex::RegexBuilder::new(text);
        fancy.case_insensitive(ignore_case);
        match fancy.build() {
            Ok(r) => Ok(with(Engine::Fancy(Box::new(r)))),
            Err(_) => {
                let why = error.to_string();
                let why = why.lines().last().unwrap_or_default();
                let why = why.strip_prefix("error: ").unwrap_or(why);
                Err(format!(
                    "regex '{shown}' is invalid (error={why}, erroffset=0)"
                ))
            }
        }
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
            Engine::Plain(r) => {
                let found = r.captures_at(text, from)?;
                for (slot, m) in out.iter_mut().zip(found.iter()) {
                    *slot = m.map(|m| (m.start(), m.end()));
                }
            }
            Engine::Fancy(r) => {
                // Works on text; anything else does not match.
                let text = std::str::from_utf8(text).ok()?;
                if !text.is_char_boundary(from) {
                    return None;
                }
                let found = r.captures_from_pos(text, from).ok().flatten()?;
                for (i, slot) in out.iter_mut().enumerate() {
                    *slot = found.get(i).map(|m| (m.start(), m.end()));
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
}
