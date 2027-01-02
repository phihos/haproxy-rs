//! Literal bytes that every match of a pattern has to go through, by which a
//! list of patterns leaves out those which cannot match a text. A set names
//! the literals of which one is in every text the pattern matches, letters in
//! either case. Where nothing of the kind can be said there is no set, and the
//! pattern is matched as any other.

use super::parse::{Item, Parsed, UCP, UTF, Verb};
use super::set::{Mode, Set};
use super::tree::{self, Node};

/// Literals shorter than this say too little about a text.
const SHORTEST: usize = 2;
/// A longer literal is cut: any part of it is required as well.
const LONGEST: usize = 16;
/// The most literals one pattern is known by.
const MOST: usize = 256;

type Literals = Vec<Vec<u8>>;

/// The set of `pattern`, in lower case.
pub(super) fn required(pattern: &[u8], parsed: &Parsed) -> Option<Literals> {
    // A match which `(*ACCEPT)` ends needs nothing of what follows.
    let accepts = parsed.items.iter().any(|item| {
        matches!(
            item,
            Item::Verb {
                verb: Verb::Accept,
                ..
            }
        )
    });
    if accepts {
        return None;
    }
    let mode = Mode {
        utf: parsed.options & UTF != 0,
        ucp: parsed.options & UCP != 0,
    };
    one_of(&tree::build(pattern, parsed, mode)?, mode.utf)
}

/// Every branch has to name its own.
fn one_of(branches: &[Vec<Node>], utf: bool) -> Option<Literals> {
    let mut all = Literals::new();
    for branch in branches {
        all.append(&mut sequence(branch, utf)?);
        if all.len() > MOST {
            return None;
        }
    }
    all.sort_unstable();
    all.dedup();
    (!all.is_empty()).then_some(all)
}

/// The bytes which `set` stands for, if it is one character or one letter in
/// both cases: in lower case.
fn literal(set: &Set, utf: bool, out: &mut Vec<u8>) -> bool {
    let mut ranges = set.iter().map(|r| (r.start(), r.end()));
    let (Some((a, b)), second, None) = (ranges.next(), ranges.next(), ranges.next()) else {
        return false;
    };
    match second {
        None if a == b => {
            if utf {
                let mut buffer = [0; 4];
                let bytes = a.encode_utf8(&mut buffer);
                out.extend(bytes.bytes().map(|c| c.to_ascii_lowercase()));
            } else {
                let Ok(byte) = u8::try_from(u32::from(a)) else {
                    return false;
                };
                out.push(byte.to_ascii_lowercase());
            }
        }
        Some((c, d))
            if a == b && c == d && a.is_ascii_uppercase() && a.to_ascii_lowercase() == c =>
        {
            out.push(c as u8);
        }
        _ => return false,
    }
    true
}

/// The best of what the parts of a sequence require: the longer the shortest
/// literal, and then the fewer of them, the better.
#[derive(Default)]
struct Best {
    found: Option<Literals>,
    run: Vec<u8>,
}

impl Best {
    fn offer(&mut self, set: Literals) {
        let score = |set: &Literals| {
            let shortest = set.iter().map(Vec::len).min().unwrap_or(0);
            (shortest, MOST - set.len().min(MOST))
        };
        if set.iter().all(|l| l.len() >= SHORTEST)
            && self
                .found
                .as_ref()
                .is_none_or(|old| score(old) < score(&set))
        {
            self.found = Some(set);
        }
    }

    /// What was next to each other ends here.
    fn cut(&mut self) {
        let mut run = std::mem::take(&mut self.run);
        run.truncate(LONGEST);
        self.offer(vec![run]);
    }

    fn node(&mut self, node: &Node, utf: bool) {
        match node {
            Node::Char(set) => {
                if !literal(set, utf, &mut self.run) {
                    self.cut();
                }
            }
            // These take nothing: what is around them stays together.
            Node::Assert(_) | Node::KeepOut => {}
            Node::Group(group) => {
                // A group of one branch is part of the sequence.
                if let [branch] = &group.branches[..] {
                    for node in branch {
                        self.node(node, utf);
                    }
                } else {
                    self.cut();
                    if let Some(set) = one_of(&group.branches, utf) {
                        self.offer(set);
                    }
                }
            }
            Node::Repeat { node, min, max, .. } => {
                let mut one = Vec::new();
                match &**node {
                    Node::Char(set) if *min > 0 && literal(set, utf, &mut one) => {
                        let times = (*min as usize).min(LONGEST);
                        self.run.extend(one.repeat(times));
                        if *max != Some(*min) || times < *min as usize {
                            // The last of them is next to what follows.
                            self.cut();
                            self.run = one;
                        }
                    }
                    node => {
                        self.cut();
                        if *min > 0
                            && let Node::Group(group) = node
                            && let Some(set) = one_of(&group.branches, utf)
                        {
                            self.offer(set);
                        }
                    }
                }
            }
            Node::NotCrLf
            | Node::AnyNewline(_)
            | Node::Accept
            | Node::Call(_)
            | Node::Condition { .. } => self.cut(),
        }
    }
}

fn sequence(nodes: &[Node], utf: bool) -> Option<Literals> {
    let mut best = Best::default();
    for node in nodes {
        best.node(node, utf);
    }
    best.cut();
    best.found
}

#[cfg(test)]
mod tests {
    use crate::regex::Regex;

    fn of(pattern: &str, ignore_case: bool) -> Option<Vec<String>> {
        let regex = Regex::in_list(pattern.as_bytes(), ignore_case, true).expect(pattern);
        let set = regex.required_literals();
        let text = |l: &[u8]| String::from_utf8_lossy(l).into_owned();
        let all: Vec<String> = set.map(text).collect();
        (!all.is_empty()).then_some(all)
    }

    #[test]
    fn what_every_match_goes_through() {
        let cases: [(&str, bool, &[&str]); 13] = [
            ("^/Admin/[a-z]+$", false, &["/admin/"]),
            (r"union\s+select", true, &["select"]),
            (r"\.(php|asp|jsp)$", true, &["asp", "jsp", "php"]),
            ("(?:Google|Bing)bot/", true, &["bot/"]),
            ("(?:wget|curl)-", true, &["curl", "wget"]),
            ("ab+cd", false, &["bcd"]),
            ("x(?:yz){2,}w", false, &["yz"]),
            (r"a\bbc(*MARK:m)d", false, &["abcd"]),
            ("foo|barbaz", false, &["barbaz", "foo"]),
            ("(?i)Wp-(?=x)|y", false, &[]),
            ("ab(*ACCEPT)cdef", false, &[]),
            ("abc|.", false, &[]),
            ("[ab]c?d{0}", false, &[]),
        ];
        for (pattern, ignore_case, expected) in cases {
            let mut expected: Vec<String> = expected.iter().map(|s| s.to_string()).collect();
            expected.sort();
            let expected = (!expected.is_empty()).then_some(expected);
            assert_eq!(of(pattern, ignore_case), expected, "{pattern}");
        }
        // A letter with a third case is none of the two.
        assert_eq!(of("(*UTF)ask", true), None);
        assert_eq!(of("(*UTF)cd\u{e9}", false), Some(vec!["cd\u{e9}".into()]));
    }
}
