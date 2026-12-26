//! `_pcre2_script_run()`: whether characters are of one script, or of the
//! scripts which are written together, with the digits of one set.

use std::sync::OnceLock;

use super::super::parse::Property;
use super::super::set::{self, Mode, Set};
use super::super::ucp::{SCRIPTS, SCRIPTS_WITH_EXTENSIONS};

/// Which scripts, one bit each.
type Map = [u64; 4];

/// The scripts which are written with Han.
const WITH_HAN: [&str; 5] = ["han", "hiragana", "katakana", "bopomofo", "hangul"];
const HAN: usize = 0;
const HIRAGANA: usize = 1;
const KATAKANA: usize = 2;
const BOPOMOFO: usize = 3;
const HANGUL: usize = 4;

struct Tables {
    /// For each script the characters which have it, and those which are
    /// used with it. The first are those of `WITH_HAN`.
    scripts: Vec<(Set, Set)>,
    /// Characters of no script of their own.
    neutral: Set,
    digits: Set,
}

fn class(property: Property) -> Option<Set> {
    let mode = Mode {
        utf: true,
        ucp: false,
    };
    mode.property(property)
}

fn tables() -> &'static Tables {
    static TABLES: OnceLock<Tables> = OnceLock::new();
    TABLES.get_or_init(|| {
        let names = WITH_HAN.into_iter().chain(
            [SCRIPTS_WITH_EXTENSIONS, SCRIPTS]
                .into_iter()
                .flat_map(str::split_ascii_whitespace),
        );
        let mut scripts: Vec<(Set, Set)> = Vec::new();
        for name in names {
            if matches!(
                name,
                "common" | "zyyy" | "inherited" | "zinh" | "qaai" | "unknown" | "zzzz"
            ) {
                continue;
            }
            let own = class(Property::ScriptOnly(name));
            let used = class(Property::Named(name));
            if let (Some(own), Some(used)) = (own, used)
                && !scripts.iter().any(|s| s.0 == own)
            {
                scripts.push((own, used));
            }
        }
        let mut neutral = class(Property::ScriptOnly("common")).unwrap_or_else(set::empty);
        neutral.union(&class(Property::ScriptOnly("inherited")).unwrap_or_else(set::empty));
        Tables {
            scripts,
            neutral,
            digits: class(Property::Named("nd")).unwrap_or_else(set::empty),
        }
    })
}

/// Where the range of `set` which has `c` starts.
fn range(set: &Set, c: u32) -> Option<u32> {
    let ranges = set.ranges();
    let at = ranges.partition_point(|r| u32::from(r.end()) < c);
    let start = u32::from(ranges.get(at)?.start());
    (start <= c).then_some(start)
}

fn has(map: &Map, script: usize) -> bool {
    map.get(script / 64)
        .is_some_and(|w| w & (1 << (script % 64)) != 0)
}

#[derive(Clone, Copy)]
enum Required {
    Nothing,
    OneOf(Map),
    /// Only Han so far.
    Han,
    HanKana,
    HanBopomofo,
    HanHangul,
}

/// Whether `text`, characters or bytes as the pattern has them, is a script
/// run.
pub(super) fn is_run(mut text: impl Iterator<Item = u32>) -> bool {
    let (Some(first), Some(second)) = (text.next(), text.next()) else {
        return true;
    };
    let tables = tables();
    let mut required = Required::Nothing;
    let mut digits = None;
    for c in [first, second].into_iter().chain(text) {
        let mut own = None;
        let mut map = Map::default();
        for (at, (of, used)) in tables.scripts.iter().enumerate() {
            let is = range(of, c).is_some();
            if is {
                own = Some(at);
            }
            if (is || range(used, c).is_some())
                && let Some(word) = map.get_mut(at / 64)
            {
                *word |= 1 << (at % 64);
            }
        }
        if own.is_none() && range(&tables.neutral, c).is_none() {
            return false;
        }
        if map != Map::default() {
            let by_own = match own {
                Some(HAN) => Required::Han,
                Some(HIRAGANA | KATAKANA) => Required::HanKana,
                Some(BOPOMOFO) => Required::HanBopomofo,
                Some(HANGUL) => Required::HanHangul,
                _ => Required::OneOf(map),
            };
            required = match required {
                Required::Nothing => by_own,
                Required::Han if own == Some(HAN) => Required::Han,
                Required::Han => {
                    let kana = (has(&map, HIRAGANA), has(&map, KATAKANA));
                    match (has(&map, BOPOMOFO), kana, has(&map, HANGUL)) {
                        (false, (false, false), false) => return false,
                        (true, (false, false), false) => Required::HanBopomofo,
                        (false, (true, true), false) => Required::HanKana,
                        _ => Required::Han,
                    }
                }
                Required::HanKana => {
                    if ![HAN, HIRAGANA, KATAKANA].iter().any(|&s| has(&map, s)) {
                        return false;
                    }
                    required
                }
                Required::HanBopomofo => {
                    if !has(&map, HAN) && !has(&map, BOPOMOFO) {
                        return false;
                    }
                    required
                }
                Required::HanHangul => {
                    if !has(&map, HAN) && !has(&map, HANGUL) {
                        return false;
                    }
                    required
                }
                Required::OneOf(mut wanted) => {
                    if wanted.iter().zip(map).all(|(a, b)| a & b == 0) {
                        return false;
                    }
                    match by_own {
                        Required::OneOf(_) => {
                            wanted.iter_mut().zip(map).for_each(|(a, b)| *a &= b);
                            Required::OneOf(wanted)
                        }
                        other => other,
                    }
                }
            };
        }
        // Every set of ten digits starts at its zero.
        if let Some(start) = range(&tables.digits, c) {
            let zero = c - (c - start) % 10;
            if *digits.get_or_insert(zero) != zero {
                return false;
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::is_run;

    fn run(text: &str) -> bool {
        is_run(text.chars().map(u32::from))
    }

    #[test]
    fn scripts_and_digits() {
        assert!(run("") && run("\u{378}") && run("abc 12."));
        assert!(run("\u{6f22}\u{3042}\u{30a2}") && run("\u{6f22}\u{d55c}"));
        assert!(!run("a\u{3b1}") && !run("\u{3042}\u{d55c}") && !run("a\u{378}"));
        assert!(!run("1\u{661}") && run("\u{661}\u{662}") && !run("\u{1d7d7}\u{1d7d8}"));
    }
}
