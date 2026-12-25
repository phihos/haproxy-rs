//! Writes the tree of a pattern as one the libraries run with the same
//! meaning. Only sets of characters written out and assertions are left, so
//! that no library reads case, classes or dots its own way.
//!
//! The linear library has no lookaround. Where `$`, atomic groups and
//! possessive repeats mean the same without it, they are written without it.

mod follow;

use follow::{DOLLAR, Follow, keeps_all, kind_of, narrowed, one_way, possessed};
use std::fmt::Write;

use super::parse::{Esc, Greed, Item, Newline, Parsed, UCP, UNLIMITED, UTF};
use super::set::{self, Alphabet, Mode};
use super::tree::{self, Assert, Group, Kind, Node, Test};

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
    pub backtracks: bool,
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
    /// Lookaround and the like may be used.
    backtracks: bool,
    /// The search is inside a text, where `^` does not match.
    inside: bool,
    /// Something needs the other library.
    wants_backtracking: bool,
    slots: Vec<Slot>,
    /// The written groups of each group of the pattern.
    numbers: Vec<(u32, usize)>,
    /// The groups of the pattern which are being written.
    open: Vec<u32>,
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

    fn need(&mut self) {
        self.wants_backtracking = true;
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

    /// The written group which `\n` or `(?(n)` names.
    fn written(&self, number: u32) -> Option<usize> {
        // The library takes a group which is open to have matched.
        if self.open.contains(&number) {
            return None;
        }
        let mut found = self.numbers.iter().filter(|(n, _)| *n == number);
        let at = found.next()?.1;
        found.next().is_none().then_some(at)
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
                if follow.must_take && self.newline == Newline::Lf && !self.inside {
                    self.out.push_str("(?m:^)");
                } else {
                    self.need();
                    let mut ends = match self.newline {
                        Newline::AnyCrLf | Newline::Any => {
                            let mut set = if self.newline == Newline::Any {
                                self.mode.vspace()
                            } else {
                                set::one(10)
                            };
                            set.union(&set::one(13));
                            let mut out = String::new();
                            self.alphabet.set(&set, &mut out);
                            out
                        }
                        _ => self.line_end(),
                    };
                    ends = format!("(?<={ends})(?!\\z)");
                    if self.inside {
                        self.out.push_str(&ends);
                    } else {
                        let _ = write!(self.out, "(?:\\A|{ends})");
                    }
                }
            }
            Assert::Dollar { multiline: false } => {
                let end = self.line_end();
                if follow.takes || self.backtracks {
                    self.need();
                    let _ = write!(self.out, "(?=(?:{end})?\\z)");
                } else {
                    // Nothing is left but to see the end, so the newline may
                    // be taken and the marker says where it was.
                    self.out.push_str("(?:");
                    self.marker(Slot::End);
                    let _ = write!(self.out, "{end})?\\z");
                }
            }
            Assert::Dollar { multiline: true } => {
                if self.newline == Newline::Lf {
                    self.out.push_str("(?m:$)");
                } else {
                    self.need();
                    let end = self.line_end();
                    let _ = write!(self.out, "(?={end}|\\z)");
                }
            }
            Assert::Boundary { negated } => {
                if !self.mode.ucp && !self.backtracks {
                    // Words are of ASCII letters.
                    self.out
                        .push_str(if negated { "(?-u:\\B)" } else { "(?-u:\\b)" });
                } else if self.mode.ucp {
                    self.need();
                    let mut word = String::new();
                    let set = self.mode.property(super::parse::Property::Word)?;
                    self.alphabet.set(&set, &mut word);
                    let (a, b) = if negated { ("=", "!") } else { ("!", "=") };
                    let _ = write!(
                        self.out,
                        "(?:(?<={word})(?{a}{word})|(?<!{word})(?{b}{word}))"
                    );
                } else if self.mode.utf {
                    self.need();
                    let word = "[0-9A-Z_a-z]";
                    let (a, b) = if negated { ("=", "!") } else { ("!", "=") };
                    let _ = write!(
                        self.out,
                        "(?:(?<={word})(?{a}{word})|(?<!{word})(?{b}{word}))"
                    );
                } else {
                    // No stand-in is a letter to the library.
                    self.out.push_str(if negated { "\\B" } else { "\\b" });
                }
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
            Node::NotCrLf => {
                self.need();
                let end = self.line_end();
                let all = self.mode.negate(set::empty());
                let _ = write!(self.out, "(?:(?!{end})");
                self.alphabet.set(&all, &mut self.out);
                self.out.push(')');
            }
            Node::AnyNewline(set) => {
                // A CR which is given back would let a following item take
                // the LF.
                let atomic = follow.unknown || set::contains(&follow.first, 10);
                if atomic {
                    self.need();
                }
                self.out.push_str(if atomic { "(?>" } else { "(?:" });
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
            Node::Look {
                behind,
                negated,
                branches,
            } => {
                self.need();
                let inner = Follow::end();
                if !behind {
                    self.out.push_str(if *negated { "(?!" } else { "(?=" });
                    self.branches(branches, &inner)?;
                    self.out.push(')');
                } else {
                    // Each branch has a length of its own.
                    if !negated {
                        self.out.push_str("(?:");
                    }
                    for (at, branch) in branches.iter().enumerate() {
                        if at > 0 && !negated {
                            self.out.push('|');
                        }
                        self.out.push_str(if *negated { "(?<!" } else { "(?<=" });
                        self.sequence(branch, &inner)?;
                        self.out.push(')');
                    }
                    if !negated {
                        self.out.push(')');
                    }
                }
            }
            Node::Repeat {
                node: body,
                min,
                max,
                greed,
            } => self.repeat(node, body, (*min, *max), *greed, follow)?,
            Node::Backref { group, caseless } => {
                self.need();
                let at = self.written(*group)?;
                let flags = if *caseless { "i" } else { "" };
                let _ = write!(self.out, "(?{flags}:\\{at})");
            }
            // Calls have been replaced.
            Node::Call(_) => return None,
            Node::Condition { test, yes, no } => {
                self.need();
                match test {
                    Test::Group(number) => {
                        let at = self.written(*number)?;
                        let _ = write!(self.out, "(?({at})");
                        self.sequence(yes, follow)?;
                        self.out.push('|');
                        self.sequence(no, follow)?;
                        self.out.push(')');
                    }
                    Test::Look(look) => {
                        let Node::Look {
                            behind,
                            negated,
                            branches,
                        } = &**look
                        else {
                            return None;
                        };
                        // Written twice, so what it captures cannot be kept.
                        let slots = self.slots.len();
                        let opposite = Node::Look {
                            behind: *behind,
                            negated: !negated,
                            branches: branches.clone(),
                        };
                        self.out.push_str("(?:");
                        self.node(look, follow)?;
                        self.sequence(yes, follow)?;
                        self.out.push('|');
                        let inner = self.slots.len();
                        self.node(&opposite, follow)?;
                        if self.slots[slots..inner]
                            .iter()
                            .any(|s| matches!(s, Slot::Capture(_)))
                        {
                            return None;
                        }
                        self.sequence(no, follow)?;
                        self.out.push(')');
                    }
                    // Replaced with the calls.
                    Test::Always(_) | Test::Recursion(_) => return None,
                }
            }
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
            self.need();
            self.out.push_str("(?>");
        }
        match g.capture {
            Some(number) => {
                let at = self.group(Slot::Capture(number));
                self.numbers.push((number, at));
                self.open.push(number);
            }
            None => self.out.push_str("(?:"),
        }
        // Inside an atomic group the first way to its end is the one.
        let mut after = if atomic {
            Follow::end()
        } else {
            follow.clone()
        };
        // `(*ACCEPT)` leaves it with the pattern.
        after.more = follow.more;
        after.past_group = true;
        let inner = &after;
        self.branches(&g.branches, inner)?;
        if g.capture.is_some() {
            self.open.pop();
        }
        self.out.push(')');
        if atomic {
            self.out.push(')');
        }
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
        if matches!(body, Node::Look { .. } | Node::Assert(_)) {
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
        let possessive = greed == Greed::Possessive && (past_dollar || !keeps_all(whole, follow));
        if possessive {
            self.need();
            self.out.push_str("(?>");
        }
        // The body may be followed by itself.
        let mut inner = if max == Some(1) {
            follow.clone()
        } else {
            follow.before(body).or(follow)
        };
        inner.past_group = true;
        // What is inside an atomic group is followed by itself alone.
        let alone = if max == Some(1) {
            Follow::end()
        } else {
            Follow::end().before(body).or(&Follow::end())
        };
        let inner = if possessive { &alone } else { &inner };
        self.out.push_str("(?:");
        self.node(body, inner)?;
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
        if possessive {
            self.out.push(')');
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
/// inside a text, `backtracks` for the library which works on text even where
/// the linear one would do. `None` if neither library can run it.
pub(super) fn translate(
    pattern: &[u8],
    parsed: &Parsed,
    inside: bool,
    backtracks: bool,
) -> Option<Program> {
    // What a pattern asks of the matching as a whole.
    if parsed.settings.not_empty || parsed.settings.limited {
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
    let alphabet = match (mode.utf, backtracks) {
        (true, _) => Alphabet::Unicode,
        (false, false) => Alphabet::Bytes,
        (false, true) => Alphabet::StandIns,
    };
    let mut writer = Writer {
        alphabet,
        newline: parsed.settings.newline,
        mode,
        backtracks,
        inside,
        wants_backtracking: false,
        slots: Vec::new(),
        numbers: Vec::new(),
        open: Vec::new(),
        out: String::new(),
    };
    writer.branches(&branches, &Follow::end())?;
    if writer.wants_backtracking && !writer.backtracks {
        return translate(pattern, parsed, inside, true);
    }
    let skips_line_feed = matches!(
        parsed.settings.newline,
        Newline::CrLf | Newline::Any | Newline::AnyCrLf
    ) && !names_line_end(parsed);
    Some(Program {
        text: writer.out,
        slots: writer.slots,
        backtracks,
        utf: mode.utf,
        skips_line_feed,
    })
}
