//! Sets of characters: what an item of a pattern takes, as PCRE2 10.42 with the
//! tables of the "C" locale has it. Without UTF a character is a byte.

use regex_syntax::hir::{Class, ClassUnicode, ClassUnicodeRange, HirKind};

use super::parse::{Esc, Property};
use super::ucd;
use super::ucp::{SCRIPTS, SCRIPTS_WITH_EXTENSIONS};

pub(super) type Set = ClassUnicode;

fn ranges(list: &[(u32, u32)]) -> Set {
    Set::new(list.iter().filter_map(|&(a, b)| {
        Some(ClassUnicodeRange::new(
            char::from_u32(a)?,
            char::from_u32(b)?,
        ))
    }))
}

pub(super) fn empty() -> Set {
    Set::empty()
}

pub(super) fn one(c: u32) -> Set {
    ranges(&[(c, c)])
}

/// The characters from `a` to `b`, neither of which is a surrogate. A range
/// over the surrogates stays one: `negate` cannot take two which meet there.
pub(super) fn span(a: u32, b: u32) -> Set {
    ranges(&[(a, b)])
}

pub(super) fn contains(set: &Set, c: u32) -> bool {
    set.iter()
        .any(|r| u32::from(r.start()) <= c && c <= u32::from(r.end()))
}

pub(super) fn disjoint(a: &Set, b: &Set) -> bool {
    let mut both = a.clone();
    both.intersect(b);
    both.ranges().is_empty()
}

/// What can be matched at all, and how case and classes are read.
#[derive(Debug, Clone, Copy)]
pub(super) struct Mode {
    pub utf: bool,
    pub ucp: bool,
}

impl Mode {
    fn all(self) -> Set {
        if self.utf {
            span(0, 0x10ffff)
        } else {
            span(0, 0xff)
        }
    }

    fn clip(self, mut set: Set) -> Set {
        set.intersect(&self.all());
        set
    }

    pub(super) fn negate(self, set: Set) -> Set {
        // Not `Set::negate`, which makes a range of the gap between two ranges
        // that meet at the surrogates.
        let mut rest = self.all();
        rest.difference(&set);
        rest
    }

    /// The other cases of what `set` holds.
    pub(super) fn fold(self, mut set: Set) -> Set {
        if self.utf || self.ucp {
            // Folding cannot fail: the tables are built in.
            let _ = set.try_case_fold_simple();
            return self.clip(set);
        }
        let mut other = Vec::new();
        for r in set.iter() {
            let (a, b) = (u32::from(r.start()), u32::from(r.end()));
            for (low, high, to) in [(65, 90, 97), (97, 122, 65)] {
                let (x, y) = (a.max(low), b.min(high));
                if x <= y {
                    other.push((x - low + to, y - low + to));
                }
            }
        }
        set.union(&ranges(&other));
        set
    }

    pub(super) fn hspace(self) -> Set {
        self.clip(ranges(&[
            (9, 9),
            (32, 32),
            (0xa0, 0xa0),
            (0x1680, 0x1680),
            (0x180e, 0x180e),
            (0x2000, 0x200a),
            (0x202f, 0x202f),
            (0x205f, 0x205f),
            (0x3000, 0x3000),
        ]))
    }

    pub(super) fn vspace(self) -> Set {
        self.clip(ranges(&[(10, 13), (0x85, 0x85), (0x2028, 0x2029)]))
    }

    /// `\d`, `\s`, `\w`, `\h`, `\v` and their negations.
    pub(super) fn escape(self, escape: Esc) -> Option<Set> {
        use Esc::*;
        let set = match escape {
            Digit | NotDigit => span(48, 57),
            Space | NotSpace => ranges(&[(9, 13), (32, 32)]),
            Word | NotWord => ranges(&[(48, 57), (65, 90), (95, 95), (97, 122)]),
            Hspace | NotHspace => self.hspace(),
            Vspace | NotVspace => self.vspace(),
            _ => return None,
        };
        let negated = matches!(
            escape,
            NotDigit | NotSpace | NotWord | NotHspace | NotVspace
        );
        Some(if negated { self.negate(set) } else { set })
    }

    /// A POSIX class, by its number in `POSIX_NAMES`.
    pub(super) fn posix(self, class: u8, caseless: bool) -> Set {
        // With case ignored `lower` and `upper` are `alpha`.
        let class = if caseless && class <= 2 { 0 } else { class };
        let list: &[(u32, u32)] = match class {
            0 => &[(65, 90), (97, 122)],
            1 => &[(97, 122)],
            2 => &[(65, 90)],
            3 => &[(48, 57), (65, 90), (97, 122)],
            4 => &[(0, 127)],
            5 => &[(9, 9), (32, 32)],
            6 => &[(0, 31), (127, 127)],
            7 => &[(48, 57)],
            8 => &[(33, 126)],
            9 => &[(32, 126)],
            10 => &[(33, 47), (58, 64), (91, 96), (123, 126)],
            11 => &[(9, 13), (32, 32)],
            12 => &[(48, 57), (65, 90), (95, 95), (97, 122)],
            _ => &[(48, 57), (65, 70), (97, 102)],
        };
        ranges(list)
    }

    /// `[:graph:]`, `[:print:]` and `[:punct:]` with `(*UCP)`, which are not
    /// properties of their own.
    pub(super) fn ucp_posix(self, class: u8) -> Option<Set> {
        let text = match class {
            8 => r"[[\p{L}\p{M}\p{N}\p{P}\p{S}\p{Cf}]--[\x{61c}\x{180e}\x{2066}-\x{2069}]]",
            9 => r"[[\p{L}\p{M}\p{N}\p{P}\p{S}\p{Cf}\p{Zs}]--[\x{61c}\x{2066}-\x{2069}]]",
            _ => r"[\p{P}$+<=>^`|~]",
        };
        match regex_syntax::Parser::new().parse(text).ok()?.into_kind() {
            HirKind::Class(Class::Unicode(mut set)) => {
                if let Some((added, removed)) = ucd::changes(
                    ["graph", "print", "punct"][usize::from(class.clamp(8, 10) - 8)],
                    false,
                ) {
                    set.union(&ranges(added));
                    set.difference(&ranges(removed));
                }
                Some(self.clip(set))
            }
            _ => None,
        }
    }

    /// `\p`, or `None` if the tables at hand do not have the property.
    pub(super) fn property(self, property: Property) -> Option<Set> {
        let key = match property {
            Property::Digit => "nd",
            // `\h`, `\v` and the separators.
            Property::Space => "xsp",
            Property::Word => "xwd",
            Property::Alnum => "xan",
            Property::Letter => "l",
            Property::Lower => "ll",
            Property::Upper => "lu",
            Property::Control => "cc",
            Property::Named(name) | Property::ScriptOnly(name) => name,
        };
        match key {
            "any" => return Some(self.all()),
            // Surrogates are no characters.
            "cs" => return Some(empty()),
            _ => {}
        }
        // Only for a script with extensions does `sc:` say something else.
        let narrow = matches!(property, Property::ScriptOnly(_))
            && SCRIPTS_WITH_EXTENSIONS.split(' ').any(|n| n == key);
        let class = match key {
            "xps" | "xsp" => r"[\p{Z}\t\n\x0b\x0c\r\x{85}\x{180e}]".to_string(),
            "unknown" | "zzzz" => r"\p{Cn}".to_string(),
            "l&" | "lc" => r"[\p{Lu}\p{Ll}\p{Lt}]".to_string(),
            "xan" => r"[\p{L}\p{N}]".to_string(),
            "xwd" => r"[\p{L}\p{N}_]".to_string(),
            "xuc" => r"[$@`\x{a0}-\x{d7ff}\x{e000}-\x{10ffff}]".to_string(),
            _ if !narrow && SCRIPTS_WITH_EXTENSIONS.split(' ').any(|n| n == key) => {
                format!(r"\p{{scx={key}}}")
            }
            _ if narrow || SCRIPTS.split(' ').any(|n| n == key) => format!(r"\p{{sc={key}}}"),
            _ => format!(r"\p{{{key}}}"),
        };
        let hir = regex_syntax::Parser::new().parse(&class).ok();
        let base = hir.and_then(|hir| match hir.into_kind() {
            HirKind::Class(Class::Unicode(set)) => Some(set),
            HirKind::Literal(l) => {
                let c = std::str::from_utf8(&l.0).ok()?.chars().next()?;
                Some(one(u32::from(c)))
            }
            _ => None,
        });
        // The reference's tables are those of an older Unicode version.
        let set = match ucd::changes(key, narrow) {
            Some((added, removed)) => {
                let mut set = base.unwrap_or_else(empty);
                set.union(&ranges(added));
                set.difference(&ranges(removed));
                set
            }
            None => base?,
        };
        Some(self.clip(set))
    }
}

/// How one character is written for the library which gets the pattern.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Alphabet {
    /// Bytes, for the linear library.
    Bytes,
    /// The characters of a UTF pattern.
    Unicode,
}

impl Alphabet {
    fn write(self, c: u32, out: &mut String) {
        use std::fmt::Write;
        match u8::try_from(c) {
            Ok(b) if b.is_ascii_alphanumeric() => out.push(char::from(b)),
            Ok(b) if self == Alphabet::Bytes => {
                let _ = write!(out, "\\x{b:02X}");
            }
            _ => {
                let _ = write!(out, "\\x{{{c:X}}}");
            }
        }
    }

    /// Writes a pattern which takes one character of `set`.
    pub(super) fn set(self, set: &Set, out: &mut String) {
        let list: Vec<(u32, u32)> = set
            .iter()
            .map(|r| (u32::from(r.start()), u32::from(r.end())))
            .collect();
        if let [(a, b)] = list[..]
            && a == b
        {
            return self.write(a, out);
        }
        if list.is_empty() {
            // Nothing at all.
            out.push_str(if self == Alphabet::Bytes {
                "[^\\x00-\\xFF]"
            } else {
                "[^\\x{0}-\\x{10FFFF}]"
            });
            return;
        }
        out.push('[');
        for (a, b) in list {
            self.write(a, out);
            if b > a {
                out.push('-');
                self.write(b, out);
            }
        }
        out.push(']');
    }
}
