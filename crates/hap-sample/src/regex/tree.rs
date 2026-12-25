//! The items of a pattern as a tree, with the options in force at each place
//! already applied: every item which takes a character is the set of the
//! characters it takes. `None` stands for what neither library can do.

use super::parse::{
    CASELESS, Condition, DOTALL, Esc, Greed, Item, Look, MULTILINE, Name, Newline, Parsed,
    UNGREEDY, Verb,
};
use super::set::{self, Mode, Set};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Assert {
    /// `^`.
    Circumflex {
        multiline: bool,
    },
    /// `$` and `\Z`.
    Dollar {
        multiline: bool,
    },
    /// `\A` and `\G`: a search starts where its text does.
    Start,
    /// `\z`.
    End,
    Boundary {
        negated: bool,
    },
}

#[derive(Debug, Clone)]
pub(super) struct Group {
    /// The number it captures into.
    pub capture: Option<u32>,
    pub atomic: bool,
    pub branches: Vec<Vec<Node>>,
}

#[derive(Debug, Clone)]
pub(super) enum Test {
    Group(u32),
    Always(bool),
    /// Whether this is a call of the group, or of any with `None`.
    Recursion(Option<u32>),
    /// The assertion.
    Look(Box<Node>),
}

/// How an item was written, where PCRE2 decides by that alone whether a
/// repeat before it can give anything back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Other,
    Space,
    NotSpace,
    Hspace,
    Vspace,
    /// `.` and `\N`.
    NotNewline,
    /// `\R`.
    AnyNewline,
}

/// Whether PCRE2 takes a repeat of `before` followed by `after` to have nothing
/// in common (`autoposstab`). The repeat then keeps all it took.
pub(super) fn taken_as_disjoint(before: Kind, after: Kind) -> bool {
    use Kind::*;
    matches!(
        (before, after),
        (NotSpace, Hspace | Vspace | AnyNewline)
            | (Hspace | Vspace, NotSpace)
            | (AnyNewline, Space | NotNewline)
            | (NotNewline, AnyNewline)
    )
}

#[derive(Debug, Clone)]
pub(super) enum Node {
    Char(Set, Kind),
    /// `.` where only CR LF ends a line.
    NotCrLf,
    /// `\R`: CR LF, or one of the set, and no way back into it.
    AnyNewline(Set),
    Assert(Assert),
    KeepOut,
    Accept,
    Group(Group),
    Look {
        behind: bool,
        negated: bool,
        branches: Vec<Vec<Node>>,
    },
    Repeat {
        node: Box<Node>,
        min: u32,
        max: Option<u32>,
        greed: Greed,
    },
    Backref {
        group: u32,
        caseless: bool,
    },
    Call(u32),
    Condition {
        test: Test,
        yes: Vec<Node>,
        no: Vec<Node>,
    },
}

/// What an open parenthesis stands for.
enum Open {
    Top,
    Group { capture: Option<u32>, atomic: bool },
    Look { behind: bool, negated: bool },
    Condition(Option<Test>),
}

struct Frame {
    open: Open,
    options: u32,
    branches: Vec<Vec<Node>>,
}

impl Frame {
    fn new(open: Open, options: u32) -> Frame {
        Frame {
            open,
            options,
            branches: vec![Vec::new()],
        }
    }

    fn push(&mut self, node: Node) {
        if let Open::Condition(test @ None) = &mut self.open {
            *test = Some(Test::Look(Box::new(node)));
        } else if let Some(branch) = self.branches.last_mut() {
            branch.push(node);
        }
    }
}

/// Whether `node` is a group of alternatives of which one is a `^`.
fn alternative_circumflex(node: &Node) -> bool {
    let Node::Group(g) = node else {
        return false;
    };
    let circumflex =
        |b: &Vec<Node>| matches!(b.first(), Some(Node::Assert(Assert::Circumflex { .. })));
    g.branches.len() > 1 && g.branches.iter().any(circumflex)
}

struct Builder<'a> {
    pattern: &'a [u8],
    parsed: &'a Parsed,
    mode: Mode,
}

impl Builder<'_> {
    /// The number of the only group with this name.
    fn named(&self, name: Name) -> Option<u32> {
        let text = |n: Name| self.pattern.get(n.offset..n.offset + n.len);
        let mut found = self
            .parsed
            .names
            .iter()
            .filter(|n| text(n.name) == text(name));
        let number = found.next()?.number;
        found.next().is_none().then_some(number)
    }

    fn newlines(&self) -> Set {
        match self.parsed.settings.newline {
            Newline::Cr => set::one(13),
            Newline::Lf | Newline::CrLf => set::one(10),
            Newline::Nul => set::one(0),
            Newline::AnyCrLf => {
                let mut set = set::one(10);
                set.union(&set::one(13));
                set
            }
            Newline::Any => self.mode.vspace(),
        }
    }

    fn kind(&self, kind: Kind) -> Kind {
        if self.parsed.settings.no_auto_possess || self.mode.ucp {
            Kind::Other
        } else {
            kind
        }
    }

    /// `.` without `(?s)`, and `\N`.
    fn not_newline(&self) -> Node {
        if self.parsed.settings.newline == Newline::CrLf {
            Node::NotCrLf
        } else {
            let set = self.mode.negate(self.newlines());
            Node::Char(set, self.kind(Kind::NotNewline))
        }
    }

    fn character(&self, c: u32, caseless: bool) -> Set {
        let set = set::one(c);
        if caseless { self.mode.fold(set) } else { set }
    }

    /// The items of a class, after its opening.
    fn class<'i>(
        &self,
        items: &mut impl Iterator<Item = &'i Item>,
        negated: bool,
        caseless: bool,
    ) -> Option<Set> {
        let mut all = set::empty();
        // Without UCP, what a negated escape or POSIX class takes above 255 is
        // forgotten when a plain POSIX class follows it, as C compiles it.
        let mut wide = false;
        // A negated class with a property keeps to what is listed above 255.
        let mut property_listed = false;
        let narrow = |mut set: Set, wide: bool| {
            if wide && self.mode.utf && !self.mode.ucp {
                set.intersect(&set::span(0, 0xff));
            }
            set
        };
        let mut last = None;
        let mut range = false;
        for item in items {
            let add = match *item {
                Item::ClassEnd => break,
                Item::Range => {
                    range = true;
                    continue;
                }
                Item::Literal(c) => {
                    let mut add = if range {
                        set::span(last?, c)
                    } else {
                        set::one(c)
                    };
                    last = Some(c);
                    range = false;
                    if caseless {
                        add = self.mode.fold(add);
                    }
                    add
                }
                Item::Escape(escape) => {
                    let set = self.mode.escape(escape)?;
                    let negated = matches!(escape, Esc::NotDigit | Esc::NotSpace | Esc::NotWord);
                    wide |= negated;
                    narrow(set, negated)
                }
                Item::Posix { negated, class } => {
                    let set = if self.mode.ucp && (8..=10).contains(&class) {
                        self.mode.ucp_posix(class)?
                    } else {
                        self.mode.posix(class, caseless)
                    };
                    wide = negated;
                    if negated {
                        narrow(self.mode.negate(set), true)
                    } else {
                        set
                    }
                }
                Item::Property { negated, property } => {
                    property_listed = true;
                    let set = self.mode.property(property)?;
                    if negated { self.mode.negate(set) } else { set }
                }
                Item::Callout { .. } | Item::Options(_) => continue,
                _ => return None,
            };
            all.union(&add);
        }
        let dropped = negated && property_listed;
        if wide && self.mode.utf && !self.mode.ucp && !dropped {
            all.union(&set::span(0x100, 0x10ffff));
        }
        Some(if negated { self.mode.negate(all) } else { all })
    }

    fn build(&self) -> Option<Vec<Vec<Node>>> {
        let mut options = self.parsed.options;
        let mut stack = vec![Frame::new(Open::Top, options)];
        let mut items = self.parsed.items.iter();
        while let Some(item) = items.next() {
            let caseless = options & CASELESS != 0;
            let multiline = options & MULTILINE != 0;
            let node = match *item {
                Item::Literal(c) => Node::Char(self.character(c, caseless), Kind::Other),
                Item::Alt { .. } => {
                    stack.last_mut()?.branches.push(Vec::new());
                    continue;
                }
                Item::Ket => {
                    let frame = stack.pop()?;
                    options = frame.options;
                    let branches = frame.branches;
                    let node = match frame.open {
                        Open::Top => return None,
                        Open::Group { capture, atomic } => Node::Group(Group {
                            capture,
                            atomic,
                            branches,
                        }),
                        Open::Look { behind, negated } => Node::Look {
                            behind,
                            negated,
                            branches,
                        },
                        Open::Condition(test) => {
                            let mut branches = branches.into_iter();
                            Node::Condition {
                                test: test?,
                                yes: branches.next().unwrap_or_default(),
                                no: branches.next().unwrap_or_default(),
                            }
                        }
                    };
                    stack.last_mut()?.push(node);
                    continue;
                }
                Item::Capture(number) => {
                    let open = Open::Group {
                        capture: Some(number),
                        atomic: false,
                    };
                    stack.push(Frame::new(open, options));
                    continue;
                }
                Item::NoCapture | Item::Atomic => {
                    let open = Open::Group {
                        capture: None,
                        atomic: matches!(item, Item::Atomic),
                    };
                    stack.push(Frame::new(open, options));
                    continue;
                }
                Item::Look { look, .. } => {
                    let (behind, negated) = match look {
                        Look::Ahead => (false, false),
                        Look::AheadNot => (false, true),
                        Look::Behind => (true, false),
                        Look::BehindNot => (true, true),
                        Look::AheadNonAtomic | Look::BehindNonAtomic => return None,
                    };
                    let open = Open::Look { behind, negated };
                    stack.push(Frame::new(open, options));
                    continue;
                }
                Item::Conditional(condition) => {
                    let test = match condition {
                        Condition::Assert => None,
                        Condition::Define { .. } => Some(Test::Always(false)),
                        Condition::Version(holds) => Some(Test::Always(holds)),
                        Condition::Number { group, .. } => Some(Test::Group(group)),
                        Condition::Named(name) => Some(Test::Group(self.named(name)?)),
                        Condition::RecursionNamed(name) => {
                            Some(Test::Recursion(Some(self.named(name)?)))
                        }
                        Condition::RecursionNumber(name) => {
                            let text = self.pattern.get(name.offset..name.offset + name.len)?;
                            let number = std::str::from_utf8(text.get(1..)?).ok()?;
                            let group = if number.is_empty() {
                                None
                            } else {
                                Some(number.parse().ok()?)
                            };
                            Some(Test::Recursion(group))
                        }
                    };
                    stack.push(Frame::new(Open::Condition(test), options));
                    continue;
                }
                Item::Circumflex => Node::Assert(Assert::Circumflex { multiline }),
                Item::Dollar => Node::Assert(Assert::Dollar { multiline }),
                Item::Dot => {
                    if options & DOTALL != 0 {
                        Node::Char(self.mode.negate(set::empty()), Kind::Other)
                    } else {
                        self.not_newline()
                    }
                }
                Item::Class { negated } => {
                    Node::Char(self.class(&mut items, negated, caseless)?, Kind::Other)
                }
                Item::Escape(escape) => match escape {
                    Esc::StartSubject | Esc::StartMatch => Node::Assert(Assert::Start),
                    Esc::End => Node::Assert(Assert::End),
                    Esc::EndOrNewline => Node::Assert(Assert::Dollar { multiline: false }),
                    Esc::Boundary | Esc::NotBoundary => Node::Assert(Assert::Boundary {
                        negated: escape == Esc::NotBoundary,
                    }),
                    Esc::KeepOut => Node::KeepOut,
                    Esc::NotNewline => self.not_newline(),
                    // One code unit, which in a UTF pattern is not a character.
                    Esc::CodeUnit if !self.mode.utf => {
                        Node::Char(self.mode.negate(set::empty()), Kind::Other)
                    }
                    Esc::AnyNewline => {
                        let set = if self.parsed.settings.bsr_anycrlf {
                            let mut set = set::one(10);
                            set.union(&set::one(13));
                            set
                        } else {
                            self.mode.vspace()
                        };
                        Node::AnyNewline(set)
                    }
                    _ => {
                        let kind = match escape {
                            Esc::Space => Kind::Space,
                            Esc::NotSpace => Kind::NotSpace,
                            Esc::Hspace => Kind::Hspace,
                            Esc::Vspace => Kind::Vspace,
                            _ => Kind::Other,
                        };
                        Node::Char(self.mode.escape(escape)?, self.kind(kind))
                    }
                },
                Item::Property { negated, property } => {
                    let set = self.mode.property(property)?;
                    let set = if negated { self.mode.negate(set) } else { set };
                    Node::Char(set, Kind::Other)
                }
                Item::Backref { group, .. } => Node::Backref { group, caseless },
                Item::BackrefNamed(name) => Node::Backref {
                    group: self.named(name)?,
                    caseless,
                },
                Item::Recurse { group, .. } => Node::Call(group),
                Item::RecurseNamed(name) => {
                    let text = |n: Name| self.pattern.get(n.offset..n.offset + n.len);
                    let named = self.parsed.names.iter();
                    let first = named
                        .filter(|n| text(n.name) == text(name))
                        .map(|n| n.number);
                    Node::Call(first.min()?)
                }
                Item::Repeat {
                    min, max, greed, ..
                } => {
                    let node = stack.last_mut()?.branches.last_mut()?.pop()?;
                    // C can take a pattern to be anchored by a `^` which is
                    // never tried.
                    if max == 0 && alternative_circumflex(&node) {
                        return None;
                    }
                    let greed = match greed {
                        Greed::Possessive => Greed::Possessive,
                        greed if options & UNGREEDY == 0 => greed,
                        Greed::Greedy => Greed::Lazy,
                        Greed::Lazy => Greed::Greedy,
                    };
                    Node::Repeat {
                        node: Box::new(node),
                        min,
                        max: (max != super::parse::UNLIMITED).then_some(max),
                        greed,
                    }
                }
                Item::Verb { verb, .. } => match verb {
                    // A name alone only matters to `(*SKIP)`.
                    Verb::Mark => continue,
                    Verb::Accept => Node::Accept,
                    Verb::Fail => Node::Char(set::empty(), Kind::Other),
                    Verb::Commit | Verb::Prune | Verb::Skip | Verb::Then => return None,
                },
                Item::Options(new) => {
                    options = new;
                    continue;
                }
                // Nothing asks to be called.
                Item::Callout { .. } => continue,
                Item::ScriptRun | Item::ClassEnd | Item::Range | Item::Posix { .. } => return None,
            };
            stack.last_mut()?.push(node);
        }
        let top = stack.pop()?;
        stack.is_empty().then_some(top.branches)
    }
}

/// How many nodes calls of groups may add.
const MOST_NODES: usize = 20_000;
/// How deep calls may be inside each other.
const MOST_CALLS: usize = 32;

/// Puts a copy of the group where it is called.
struct Calls<'a> {
    pattern: &'a [Vec<Node>],
    left: usize,
    active: Vec<u32>,
}

fn find(branches: &[Vec<Node>], number: u32) -> Option<&Group> {
    branches.iter().flatten().find_map(|n| find_in(n, number))
}

fn find_in(node: &Node, number: u32) -> Option<&Group> {
    match node {
        Node::Group(g) if g.capture == Some(number) => Some(g),
        Node::Group(g) => find(&g.branches, number),
        Node::Look { branches, .. } => find(branches, number),
        Node::Repeat { node, .. } => find_in(node, number),
        Node::Condition { test, yes, no } => {
            let test = match test {
                Test::Look(node) => find_in(node, number),
                _ => None,
            };
            test.or_else(|| yes.iter().chain(no).find_map(|n| find_in(n, number)))
        }
        _ => None,
    }
}

impl Calls<'_> {
    fn branches(&mut self, branches: &[Vec<Node>]) -> Option<Vec<Vec<Node>>> {
        branches.iter().map(|b| self.sequence(b)).collect()
    }

    fn sequence(&mut self, nodes: &[Node]) -> Option<Vec<Node>> {
        nodes.iter().map(|n| self.node(n)).collect()
    }

    fn node(&mut self, node: &Node) -> Option<Node> {
        let called = !self.active.is_empty();
        if called {
            self.left = self.left.checked_sub(1)?;
        }
        Some(match node {
            Node::Call(number) => {
                // A call of the whole pattern, or of a group being called.
                if *number == 0 || self.active.len() >= MOST_CALLS || self.active.contains(number) {
                    return None;
                }
                let group = find(self.pattern, *number)?;
                self.active.push(*number);
                let branches = self.branches(&group.branches);
                self.active.pop();
                Node::Group(Group {
                    capture: None,
                    atomic: false,
                    branches: branches?,
                })
            }
            Node::Group(g) => Node::Group(Group {
                // What a call captures is forgotten when it returns.
                capture: g.capture.filter(|_| !called),
                atomic: g.atomic,
                branches: self.branches(&g.branches)?,
            }),
            // Which may look at what the call itself captures.
            Node::Backref { .. } if called => return None,
            Node::Look {
                behind,
                negated,
                branches,
            } => Node::Look {
                behind: *behind,
                negated: *negated,
                branches: self.branches(branches)?,
            },
            Node::Repeat {
                node,
                min,
                max,
                greed,
            } => Node::Repeat {
                node: Box::new(self.node(node)?),
                min: *min,
                max: *max,
                greed: *greed,
            },
            Node::Condition { test, yes, no } => match test {
                Test::Always(holds) => Node::Group(Group {
                    capture: None,
                    atomic: false,
                    branches: vec![self.sequence(if *holds { yes } else { no })?],
                }),
                Test::Recursion(group) => {
                    let holds = match group {
                        None => called,
                        Some(n) => self.active.last() == Some(n),
                    };
                    Node::Group(Group {
                        capture: None,
                        atomic: false,
                        branches: vec![self.sequence(if holds { yes } else { no })?],
                    })
                }
                Test::Group(n) if !called => Node::Condition {
                    test: Test::Group(*n),
                    yes: self.sequence(yes)?,
                    no: self.sequence(no)?,
                },
                Test::Group(_) => return None,
                Test::Look(look) => Node::Condition {
                    test: Test::Look(Box::new(self.node(look)?)),
                    yes: self.sequence(yes)?,
                    no: self.sequence(no)?,
                },
            },
            other => other.clone(),
        })
    }
}

/// The branches of the whole pattern.
pub(super) fn build(pattern: &[u8], parsed: &Parsed, mode: Mode) -> Option<Vec<Vec<Node>>> {
    let builder = Builder {
        pattern,
        parsed,
        mode,
    };
    let tree = builder.build()?;
    let mut calls = Calls {
        pattern: &tree,
        left: MOST_NODES,
        active: Vec::new(),
    };
    calls.branches(&tree)
}
