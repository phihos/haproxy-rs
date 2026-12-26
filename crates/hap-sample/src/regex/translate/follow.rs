//! What can follow an item, which decides how `$` and possessive repeats are
//! written.

use super::super::parse::Greed;
use super::super::set::{self, Set};
use super::super::tree::{Assert, Node};

/// What can come after an item.
#[derive(Clone)]
pub(super) struct Follow {
    /// The characters which may be taken next.
    pub(super) first: Set,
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
            unknown: false,
            must_take: false,
            takes: false,
            more: false,
            past_group: false,
        }
    }

    pub(super) fn or(mut self, other: &Follow) -> Follow {
        self.first.union(&other.first);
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
            Node::Char(set) => Follow {
                first: set.clone(),
                unknown: false,
                must_take: true,
                takes: true,
                more: true,
                past_group: false,
            },
            // As `.` with another newline.
            Node::NotCrLf => Follow {
                first: set::span(0, 0x10ffff),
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
                // As it may with `(?m)`, where a line ends inside the text.
                if ends.takes || matches!(assert, Assert::Dollar { multiline: true }) {
                    ends.first = set::span(0, 0x10ffff);
                }
                ends
            }
            Node::Group(g) => self.before_branches(&g.branches),
            Node::Repeat { node, min, .. } => {
                let once = self.before(node);
                if *min == 0 { once.or(self) } else { once }
            }
            Node::Accept => self.clone(),
            Node::KeepOut => self.clone(),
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
        Node::Char(_) | Node::Assert(_) | Node::KeepOut => true,
        Node::Group(g) => g.branches.len() == 1 && g.branches.iter().flatten().all(one_way),
        Node::Repeat { node, min, max, .. } => Some(*min) == *max && one_way(node),
        _ => false,
    }
}

/// Whether giving back characters of a repeat can never help what follows it.
pub(super) fn keeps_all(node: &Node, follow: &Follow) -> bool {
    match node {
        Node::Repeat {
            node,
            min,
            max,
            greed,
        } => match &**node {
            // A lazy one keeps as little as it may, not all.
            Node::Char(set) => {
                Some(*min) == *max
                    || (*greed != Greed::Lazy
                        && !follow.unknown
                        && set::disjoint(set, &follow.first))
            }
            _ => false,
        },
        _ => false,
    }
}
