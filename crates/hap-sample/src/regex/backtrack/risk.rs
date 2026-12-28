//! Which patterns PCRE2 may give up on a subject of a given length. The linear
//! library never does, so a match it finds with such a pattern is one only if
//! the matcher which goes back finds it too.

use super::{Greed, KetKind, NONE, Op, Program};

/// Estimated frames from which on a limit of ten million counts, with a margin.
const MANY: u64 = 1 << 22;

/// The places of a program where more than one way can be taken, and where a
/// frame is made.
#[derive(Debug, Clone, Default)]
pub(super) struct Choices {
    /// A repeated group with choices inside, or a call: no bound is tried.
    nested: bool,
    /// How many ways each has; [`NONE`] for as many as the subject is long.
    ways: Vec<u32>,
    /// The most frames one way through the pattern makes: a group and a verb
    /// make one each, whether there is a choice or not.
    frames: u32,
    /// The shortest subject for which a limit could end a search, which every
    /// search asks for.
    from: usize,
}

impl Choices {
    pub(super) fn of(ops: &[Op]) -> Choices {
        let mut found = Choices::default();
        // How many choices there were where each open group started.
        let mut open = Vec::new();
        for op in ops {
            match *op {
                Op::Open(_) => {
                    open.push(found.ways.len());
                    found.frames += 1;
                }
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
                Op::Mark(_) | Op::Commit(_) | Op::Prune(_) | Op::Skip(_) | Op::Then(_) => {
                    found.frames += 1;
                }
                _ => {}
            }
        }
        found.frames = found
            .frames
            .saturating_add(u32::try_from(found.ways.len()).unwrap_or(NONE));
        // What holds for a length holds for all longer ones.
        let (mut low, mut high) = (0, NONE as usize);
        while low < high {
            let middle = low + (high - low) / 2;
            if found.reach(middle) {
                high = middle;
            } else {
                low = middle + 1;
            }
        }
        found.from = if found.reach(low) { low } else { usize::MAX };
        found.ways = Vec::new();
        found
    }

    fn reach(&self, length: usize) -> bool {
        if self.nested {
            return true;
        }
        let length = u64::try_from(length).unwrap_or(u64::MAX).saturating_add(1);
        let mut frames = u64::from(self.frames);
        frames >= MANY
            || self.ways.iter().any(|&ways| {
                frames = frames.saturating_mul(u64::from(ways).min(length));
                frames >= MANY
            })
    }
}

impl Program {
    /// Whether a limit could end a search of `length` bytes.
    pub(in super::super) fn may_give_up(&self, length: usize) -> bool {
        length >= self.choices.from
    }
}
