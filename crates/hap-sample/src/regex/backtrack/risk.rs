//! Which patterns PCRE2 may give up on a subject of a given length. The linear
//! library never does, so a match it finds with such a pattern is one only if
//! the matcher which goes back finds it too.

use super::{Greed, KetKind, NONE, Op, Program};

/// Estimated frames from which on a limit of ten million counts, with a margin.
const MANY: u64 = 1 << 21;

/// With choices inside a repeated group the frames grow with a power of the
/// length. Below this they stay far from the limits.
const SHORT: usize = 20;

/// The places of a program where more than one way can be taken.
#[derive(Debug, Clone, Default)]
pub(super) struct Choices {
    nested: bool,
    /// How many ways each has; [`NONE`] for as many as the subject is long.
    ways: Vec<u32>,
}

impl Choices {
    pub(super) fn of(ops: &[Op]) -> Choices {
        let mut found = Choices::default();
        // How many choices there were where each open group started.
        let mut open = Vec::new();
        for op in ops {
            match *op {
                Op::Open(_) => open.push(found.ways.len()),
                Op::Alt { .. } | Op::BraZero { .. } | Op::PossessiveZero => found.ways.push(2),
                Op::Ket { kind, .. } => {
                    let start = open.pop().unwrap_or_default();
                    if matches!(kind, KetKind::Max | KetKind::Min) {
                        found.nested |= found.ways.len() > start;
                        found.ways.push(NONE);
                    }
                }
                Op::Repeat(_, repeat)
                | Op::Ref {
                    repeat: Some(repeat),
                    ..
                } if repeat.max > repeat.min && repeat.greed != Greed::Possessive => {
                    found.ways.push(match repeat.max {
                        NONE => NONE,
                        max => (max - repeat.min).saturating_add(1),
                    });
                }
                Op::Recurse(_) => found.nested = true,
                _ => {}
            }
        }
        found
    }

    fn reach(&self, length: usize) -> bool {
        if self.nested {
            return length >= SHORT;
        }
        let length = u64::try_from(length).unwrap_or(u64::MAX).saturating_add(1);
        let mut frames = 1u64;
        self.ways.iter().any(|&ways| {
            frames = frames.saturating_mul(u64::from(ways).min(length));
            frames >= MANY
        })
    }
}

impl Program {
    /// Whether a limit could end a search of `length` bytes.
    pub(in super::super) fn may_give_up(&self, length: usize) -> bool {
        self.choices.reach(length)
    }

    /// Whether that can be for any length.
    pub(in super::super) fn can_give_up(&self) -> bool {
        self.may_give_up(u32::MAX as usize)
    }
}
