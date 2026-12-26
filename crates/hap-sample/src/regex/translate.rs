//! Writes the tree of a pattern as one the libraries run with the same
//! meaning. Only sets of characters written out and assertions are left, so
//! that no library reads case, classes or dots its own way.
//!
//! The linear library has no lookaround. Where `$`, atomic groups and
//! possessive repeats mean the same without it, they are written without it;
//! what cannot be written is left to the matcher which goes back.

mod follow;

use follow::{DOLLAR, Follow, keeps_all, kind_of, narrowed, one_way, possessed};
use std::fmt::Write;

use super::parse::{Esc, Greed, Item, Newline, Parsed, UCP, UNLIMITED, UTF};
use super::set::{self, Alphabet, Mode};
use super::tree::{self, Assert, Group, Kind, Node};

/// What a group of the written pattern is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Slot {
    /// A group of the pattern.
    Capture(u32),
    /// Where `\K` was passed.
    Keep,
    /// Where `$` was passed before a final newline.
    End,
}

#[derive(Debug)]
pub(super) struct Program {
    pub text: String,
    /// What the groups after the whole match are for.
    pub slots: Vec<Slot>,
    pub utf: bool,
    /// C does not start a match between CR and LF.
    pub skips_line_feed: bool,
}

/// The longest pattern handed to a library.
const MOST_TEXT: usize = 1 << 18;

struct Writer {
    alphabet: Alphabet,
    newline: Newline,
    mode: Mode,
    /// The search is inside a text, where `^` does not match.
    inside: bool,
    slots: Vec<Slot>,
    out: String,
}

impl Writer {
    fn newline(&self, out: &mut String) {
        match self.newline {
            Newline::Cr => self.alphabet.set(&set::one(13), out),
            Newline::Lf => self.alphabet.set(&set::one(10), out),
            Newline::Nul => self.alphabet.set(&set::one(0), out),
            Newline::CrLf => {
                self.alphabet.set(&set::one(13), out);
                self.alphabet.set(&set::one(10), out);
            }
            Newline::AnyCrLf | Newline::Any => {
                let set = if self.newline == Newline::Any {
                    self.mode.vspace()
                } else {
                    let mut set = set::one(10);
                    set.union(&set::one(13));
                    set
                };
                out.push_str("(?:");
                self.alphabet.set(&set::one(13), out);
                self.alphabet.set(&set::one(10), out);
                out.push('|');
                self.alphabet.set(&set, out);
                out.push(')');
            }
        }
    }

    fn line_end(&self) -> String {
        let mut out = String::new();
        self.newline(&mut out);
        out
    }

    fn group(&mut self, slot: Slot) -> usize {
        self.slots.push(slot);
        self.out.push('(');
        self.slots.len()
    }

    fn marker(&mut self, slot: Slot) {
        self.group(slot);
        self.out.push(')');
    }

    fn assert(&mut self, assert: Assert, follow: &Follow) -> Option<()> {
        let never = |w: &mut Writer| w.alphabet.set(&set::empty(), &mut w.out);
        match assert {
            Assert::Start => self.out.push_str("\\A"),
            Assert::End => self.out.push_str("\\z"),
            Assert::Circumflex { multiline: false } => {
                if self.inside {
                    never(self);
                } else {
                    self.out.push_str("\\A");
                }
            }
            // At the start of a line, but not after a newline which ends the
            // text.
            Assert::Circumflex { multiline: true } => {
                if !follow.must_take || self.newline != Newline::Lf || self.inside {
                    return None;
                }
                self.out.push_str("(?m:^)");
            }
            Assert::Dollar { multiline: false } => {
                if follow.takes {
                    return None;
                }
                // Nothing is left but to see the end, so the newline may be
                // taken and the marker says where it was.
                let end = self.line_end();
                self.out.push_str("(?:");
                self.marker(Slot::End);
                let _ = write!(self.out, "{end})?\\z");
            }
            Assert::Dollar { multiline: true } => {
                if self.newline != Newline::Lf {
                    return None;
                }
                self.out.push_str("(?m:$)");
            }
            // Words are of ASCII letters, unless with `(*UCP)`.
            Assert::Boundary { negated } => {
                if self.mode.ucp {
                    return None;
                }
                self.out
                    .push_str(if negated { "(?-u:\\B)" } else { "(?-u:\\b)" });
            }
        }
        Some(())
    }

    fn branches(&mut self, branches: &[Vec<Node>], follow: &Follow) -> Option<()> {
        for (at, branch) in branches.iter().enumerate() {
            if at > 0 {
                self.out.push('|');
            }
            self.sequence(branch, follow)?;
        }
        Some(())
    }

    fn sequence(&mut self, nodes: &[Node], follow: &Follow) -> Option<()> {
        let nodes = &narrowed(nodes);
        // What comes after each node, from the last one.
        let mut after = Vec::with_capacity(nodes.len());
        let mut next = follow.clone();
        for node in nodes.iter().rev() {
            after.push(next.clone());
            next = next.before(node);
        }
        for (node, follow) in nodes.iter().zip(after.into_iter().rev()) {
            self.node(node, &follow)?;
            if self.out.len() > MOST_TEXT {
                return None;
            }
        }
        Some(())
    }

    fn node(&mut self, node: &Node, follow: &Follow) -> Option<()> {
        match node {
            Node::Char(set, _) => self.alphabet.set(set, &mut self.out),
            Node::NotCrLf => return None,
            Node::AnyNewline(set) => {
                // A CR which is given back would let a following item take
                // the LF.
                if follow.unknown || set::contains(&follow.first, 10) {
                    return None;
                }
                self.out.push_str("(?:");
                self.alphabet.set(&set::one(13), &mut self.out);
                self.alphabet.set(&set::one(10), &mut self.out);
                self.out.push('|');
                self.alphabet.set(set, &mut self.out);
                self.out.push(')');
            }
            Node::Assert(assert) => self.assert(*assert, follow)?,
            Node::KeepOut => self.marker(Slot::Keep),
            // At the very end there is nothing it could leave out.
            Node::Accept => {
                if follow.more {
                    return None;
                }
            }
            Node::Group(g) => self.write_group(g, follow)?,
            Node::Repeat {
                node: body,
                min,
                max,
                greed,
            } => self.repeat(node, body, (*min, *max), *greed, follow)?,
            // Calls and conditions have been replaced.
            Node::Call(_) | Node::Condition { .. } => return None,
        }
        Some(())
    }

    fn write_group(&mut self, g: &Group, follow: &Follow) -> Option<()> {
        let atomic = g.atomic && {
            let plain = g.branches.len() == 1
                && match g.branches[0].as_slice() {
                    [node] if keeps_all(node, follow) => true,
                    nodes => nodes.iter().all(one_way),
                };
            !plain
        };
        if atomic {
            return None;
        }
        match g.capture {
            Some(number) => {
                self.group(Slot::Capture(number));
            }
            None => self.out.push_str("(?:"),
        }
        let mut after = follow.clone();
        // `(*ACCEPT)` leaves it with the pattern.
        after.more = follow.more;
        after.past_group = true;
        let inner = &after;
        self.branches(&g.branches, inner)?;
        self.out.push(')');
        Some(())
    }

    fn repeat(
        &mut self,
        whole: &Node,
        body: &Node,
        (min, max): (u32, Option<u32>),
        greed: Greed,
        follow: &Follow,
    ) -> Option<()> {
        // An assertion holds as often as it is asked, or need not be asked.
        if matches!(body, Node::Assert(_)) {
            if min > 0 {
                return self.node(body, follow);
            }
            if max != Some(0) {
                self.out.push_str("(?:");
                if greed == Greed::Lazy {
                    self.out.push('|');
                }
                self.node(body, follow)?;
                if greed != Greed::Lazy {
                    self.out.push('|');
                }
                self.out.push(')');
            }
            return Some(());
        }
        // Past the end of a group C only does this for a greedy one.
        let looked_at = greed != Greed::Lazy || !follow.past_group;
        // C makes a repeat of `\S` before `$` possessive with `(*ANY)`.
        let past_dollar = self.newline == Newline::Any
            && follow.kinds == DOLLAR
            && looked_at
            && matches!(kind_of(body), Some((Kind::NotSpace, _)));
        let greed = if Some(min) != max && (past_dollar || looked_at && possessed(body, follow)) {
            Greed::Possessive
        } else {
            greed
        };
        if greed == Greed::Possessive && (past_dollar || !keeps_all(whole, follow)) {
            return None;
        }
        // The body may be followed by itself.
        let mut inner = if max == Some(1) {
            follow.clone()
        } else {
            follow.before(body).or(follow)
        };
        inner.past_group = true;
        self.out.push_str("(?:");
        self.node(body, &inner)?;
        self.out.push(')');
        match (min, max) {
            (0, None) => self.out.push('*'),
            (1, None) => self.out.push('+'),
            (0, Some(1)) => self.out.push('?'),
            (_, None) => {
                let _ = write!(self.out, "{{{min},}}");
            }
            (_, Some(max)) if max == min => {
                let _ = write!(self.out, "{{{min}}}");
            }
            (_, Some(max)) => {
                let _ = write!(self.out, "{{{min},{max}}}");
            }
        }
        if greed == Greed::Lazy && Some(min) != max {
            self.out.push('?');
        }
        Some(())
    }
}

/// Whether the pattern itself names a CR or a LF.
fn names_line_end(parsed: &Parsed) -> bool {
    parsed
        .items
        .iter()
        .any(|i| matches!(i, Item::Literal(10 | 13)))
}

/// Whether the pattern starts with `.*` or the like, in groups or not.
fn starts_with_any(items: &[Item]) -> bool {
    let mut items = items
        .iter()
        .skip_while(|i| matches!(i, Item::Capture(_) | Item::NoCapture));
    matches!(
        (items.next(), items.next()),
        (
            Some(Item::Dot | Item::Escape(Esc::NotNewline)),
            Some(Item::Repeat { max: UNLIMITED, .. })
        )
    )
}

/// Writes the pattern read as `parsed`; `inside` for a search which starts
/// inside a text. `None` if the linear library cannot run it.
pub(super) fn translate(pattern: &[u8], parsed: &Parsed, inside: bool) -> Option<Program> {
    // What a pattern asks of the matching as a whole.
    if parsed.settings.not_empty
        || parsed.settings.not_empty_at_start
        || parsed.settings.limit_heap.is_some()
        || parsed.settings.limit_match.is_some()
        || parsed.settings.limit_depth.is_some()
    {
        return None;
    }
    let mode = Mode {
        utf: parsed.options & UTF != 0,
        ucp: parsed.options & UCP != 0,
    };
    let branches = tree::build(pattern, parsed, mode)?;
    // C starts a leading `.*` only at the start of a line, which shows where
    // the newline is more than LF and the pattern takes parts of it.
    let many_newlines = matches!(parsed.settings.newline, Newline::CrLf | Newline::Any);
    if many_newlines && names_line_end(parsed) && starts_with_any(&parsed.items) {
        return None;
    }
    let alphabet = if mode.utf {
        Alphabet::Unicode
    } else {
        Alphabet::Bytes
    };
    let mut writer = Writer {
        alphabet,
        newline: parsed.settings.newline,
        mode,
        inside,
        slots: Vec::new(),
        out: String::new(),
    };
    writer.branches(&branches, &Follow::end())?;
    let skips_line_feed = matches!(
        parsed.settings.newline,
        Newline::CrLf | Newline::Any | Newline::AnyCrLf
    ) && !names_line_end(parsed);
    Some(Program {
        text: writer.out,
        slots: writer.slots,
        utf: mode.utf,
        skips_line_feed,
    })
}
