//! What can follow an item, which decides how `$`, possessive repeats and
//! PCRE2's own possessive repeats are written.

use super::super::parse::Greed;
use super::super::set::{self, Set};
use super::super::tree::{self, Assert, Kind, Node};

/// What can come after an item.
#[derive(Clone)]
pub(super) struct Follow {
    /// The characters which may be taken next.
    pub(super) first: Set,
    /// How what may take them was written, one bit for each `Kind`.
    pub(super) kinds: u8,
    /// Something which looks at the place in another way than `$` does.
    pub(super) unknown: bool,
    /// A character has to be taken.
    pub(super) must_take: bool,
    /// A character may be taken.
    pub(super) takes: bool,
    /// Anything at all may be left to do.
    pub(super) more: bool,
    /// A group ends before it.
    pub(super) past_group: bool,
}

impl Follow {
    pub(super) fn end() -> Follow {
        Follow {
            first: set::empty(),
            kinds: 0,
            unknown: false,
            must_take: false,
            takes: false,
            more: false,
            past_group: false,
        }
    }

    pub(super) fn or(mut self, other: &Follow) -> Follow {
        self.first.union(&other.first);
        self.kinds |= other.kinds;
        self.unknown |= other.unknown;
        self.must_take &= other.must_take;
        self.takes |= other.takes;
        self.more |= other.more;
        self.past_group |= other.past_group;
        self
    }

    /// What can happen from before `node` on, when `self` comes after it.
    pub(super) fn before(&self, node: &Node) -> Follow {
        let mut result = match node {
            Node::Char(set, kind) => Follow {
                first: set.clone(),
                kinds: 1 << *kind as u8,
                unknown: false,
                must_take: true,
                takes: true,
                more: true,
                past_group: false,
            },
            // As `.` with another newline.
            Node::NotCrLf => Follow {
                first: set::span(0, 0x10ffff),
                kinds: 1 << Kind::NotNewline as u8,
                unknown: false,
                must_take: true,
                takes: true,
                more: true,
                past_group: false,
            },
            Node::AnyNewline(set) => {
                let mut first = set.clone();
                first.union(&set::one(13));
                Follow {
                    first,
                    kinds: 1 << Kind::AnyNewline as u8,
                    unknown: false,
                    must_take: true,
                    takes: true,
                    more: true,
                    past_group: false,
                }
            }
            // After these only an end or a newline can follow. `\z` does not
            // let a `$` before it take that newline.
            Node::Assert(assert @ (Assert::Dollar { .. } | Assert::End)) => {
                let mut ends = Follow::end();
                ends.takes = self.takes || *assert == Assert::End;
                // Then an item before `$` may take what comes after it.
                if ends.takes {
                    ends.first = set::span(0, 0x10ffff);
                }
                if matches!(assert, Assert::Dollar { .. }) {
                    ends.kinds = DOLLAR;
                }
                ends
            }
            Node::Group(g) => self.before_branches(&g.branches),
            Node::Repeat { node, min, .. } => {
                let once = self.before(node);
                if *min == 0 { once.or(self) } else { once }
            }
            Node::Accept => self.clone(),
            // C does not look past `\K` for what a repeat may take.
            Node::KeepOut => {
                let mut kept = self.clone();
                kept.kinds = 1 << Kind::Other as u8;
                kept
            }
            _ => {
                let mut unknown = self.clone();
                unknown.unknown = true;
                unknown.takes = true;
                unknown.must_take = false;
                unknown
            }
        };
        result.more = true;
        result
    }

    pub(super) fn before_sequence(&self, nodes: &[Node]) -> Follow {
        nodes
            .iter()
            .rev()
            .fold(self.clone(), |follow, node| follow.before(node))
    }

    pub(super) fn before_branches(&self, branches: &[Vec<Node>]) -> Follow {
        let mut all = None;
        for branch in branches {
            let one = self.before_sequence(branch);
            all = Some(match all {
                None => one,
                Some(all) => one.or(&all),
            });
        }
        all.unwrap_or_else(|| self.clone())
    }
}

/// Whether there is only one way to match, so that nothing is gained by
/// going back.
pub(super) fn one_way(node: &Node) -> bool {
    match node {
        Node::Char(..) | Node::Assert(_) | Node::KeepOut => true,
        Node::Group(g) => g.branches.len() == 1 && g.branches.iter().flatten().all(one_way),
        Node::Repeat { node, min, max, .. } => Some(*min) == *max && one_way(node),
        _ => false,
    }
}

/// Whether giving back characters of a repeat can never help what follows it.
pub(super) fn keeps_all(node: &Node, follow: &Follow) -> bool {
    match node {
        Node::Repeat { node, min, max, .. } => match &**node {
            Node::Char(set, _) => {
                Some(*min) == *max || (!follow.unknown && set::disjoint(set, &follow.first))
            }
            _ => false,
        },
        _ => false,
    }
}

/// The bit of `Follow::kinds` for `$` and `\Z`.
pub(super) const DOLLAR: u8 = 1 << 7;

/// The kind of an item, if PCRE2 knows it by that, and its set where it has
/// one.
pub(super) fn kind_of(body: &Node) -> Option<(Kind, Option<&Set>)> {
    match body {
        Node::Char(set, kind) if *kind != Kind::Other => Some((*kind, Some(set))),
        Node::AnyNewline(set) => Some((Kind::AnyNewline, Some(set))),
        Node::NotCrLf => Some((Kind::NotNewline, None)),
        _ => None,
    }
}

/// What C makes of a repeat because of what alone can follow it.
pub(super) fn possessed(body: &Node, follow: &Follow) -> bool {
    const KINDS: [Kind; 7] = [
        Kind::Other,
        Kind::Space,
        Kind::NotSpace,
        Kind::Hspace,
        Kind::Vspace,
        Kind::NotNewline,
        Kind::AnyNewline,
    ];
    let Some((kind, _)) = kind_of(body) else {
        return false;
    };
    !follow.unknown
        && follow.must_take
        && follow.kinds != 0
        && KINDS.iter().all(|&next| {
            follow.kinds & (1 << next as u8) == 0 || tree::taken_as_disjoint(kind, next)
        })
}

/// Writes a repeat without a limit which C makes possessive, and the item right
/// after it, as what takes the same without going back: the item loses what
/// the repeat takes.
pub(super) fn narrowed(nodes: &[Node]) -> Vec<Node> {
    let mut nodes = nodes.to_vec();
    let mut at = 0;
    while at + 1 < nodes.len() {
        let (before, after) = nodes.split_at_mut(at + 1);
        at += 1;
        let Some(Node::Repeat {
            node,
            max: None,
            greed: greed @ (Greed::Greedy | Greed::Lazy),
            ..
        }) = before.last_mut()
        else {
            continue;
        };
        let Some((kind, Some(taken))) = kind_of(node) else {
            continue;
        };
        let (item, rest) = match &after[0] {
            Node::Repeat {
                node,
                min,
                max,
                greed,
            } if *min > 0 => {
                let rest = Node::Repeat {
                    node: node.clone(),
                    min: min - 1,
                    max: max.map(|m| m - 1),
                    greed: *greed,
                };
                (&**node, Some(rest))
            }
            item => (item, None),
        };
        let Some((next, Some(set))) = kind_of(item) else {
            continue;
        };
        if !tree::taken_as_disjoint(kind, next) {
            continue;
        }
        let mut left = set.clone();
        left.difference(taken);
        // A CR LF can still be taken if a CR can.
        after[0] = if next == Kind::AnyNewline && !set::contains(taken, 13) {
            Node::AnyNewline(left)
        } else {
            Node::Char(left, Kind::Other)
        };
        *greed = Greed::Greedy;
        if let Some(rest) = rest {
            nodes.insert(at + 1, rest);
        }
    }
    nodes
}
