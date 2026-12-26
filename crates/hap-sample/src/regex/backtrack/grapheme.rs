//! `\X`: an extended grapheme cluster, as `_pcre2_extuni()` finds its end,
//! and the shorter rules by which the matcher goes back over one.

use std::sync::LazyLock;

use regex_syntax::hir::{Class, HirKind};

use super::CharSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Break {
    Cr,
    Lf,
    Control,
    Extend,
    Prepend,
    SpacingMark,
    L,
    V,
    T,
    Lv,
    Lvt,
    RegionalIndicator,
    Other,
    Zwj,
    Pictographic,
}

static CLASSES: LazyLock<Vec<(Break, CharSet)>> = LazyLock::new(|| {
    [
        (Break::Control, r"\p{gcb=Control}"),
        (Break::Extend, r"\p{gcb=Extend}"),
        (Break::Prepend, r"\p{gcb=Prepend}"),
        (Break::SpacingMark, r"\p{gcb=SpacingMark}"),
        (Break::L, r"\p{gcb=L}"),
        (Break::V, r"\p{gcb=V}"),
        (Break::T, r"\p{gcb=T}"),
        (Break::Lv, r"\p{gcb=LV}"),
        (Break::Lvt, r"\p{gcb=LVT}"),
        (Break::RegionalIndicator, r"\p{gcb=Regional_Indicator}"),
        (Break::Pictographic, r"\p{Extended_Pictographic}"),
    ]
    .into_iter()
    .filter_map(|(class, text)| {
        // The reference's tables are those of Unicode 14, where what was not
        // assigned yet breaks as any other character. What is reserved as a
        // control or as pictographic was so already.
        let text = match class {
            Break::Control | Break::Pictographic => text.to_string(),
            _ => format!(r"[{text}&&\p{{age=14.0}}]"),
        };
        let hir = regex_syntax::parse(&text).ok()?;
        match hir.kind() {
            HirKind::Class(Class::Unicode(set)) => Some((class, CharSet::new(set))),
            _ => None,
        }
    })
    .collect()
});

pub(super) fn class(c: u32) -> Break {
    // The classes of one character.
    match c {
        13 => return Break::Cr,
        10 => return Break::Lf,
        0x200d => return Break::Zwj,
        _ => {}
    }
    CLASSES
        .iter()
        .find(|(_, set)| set.contains(c))
        .map_or(Break::Other, |&(class, _)| class)
}

/// `ucp_gbtable`: whether there is no break between the two.
pub(super) fn joins(left: Break, right: Break) -> bool {
    use Break::*;
    let mark = matches!(right, Extend | SpacingMark | Zwj);
    match left {
        Cr => right == Lf,
        Lf | Control => false,
        Extend | SpacingMark | Other | Zwj => mark,
        Prepend => {
            mark || matches!(
                right,
                Prepend | L | V | T | Lv | Lvt | Other | RegionalIndicator
            )
        }
        L => mark || matches!(right, L | V | Lv | Lvt),
        V | Lv => mark || matches!(right, V | T),
        T | Lvt => mark || right == T,
        RegionalIndicator => right == RegionalIndicator,
        Pictographic => mark || right == Pictographic,
    }
}
