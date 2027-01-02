//! Literal bytes that every match of a pattern has to go through, by which a
//! list of patterns leaves out those which cannot match a text. A set names
//! the literals of which one is in every text the pattern matches, letters in
//! either case. Where nothing of the kind can be said there is no set, and the
//! pattern is matched as any other.

use super::parse::{CASELESS, Esc, Item, Parsed, UCP, UTF, Verb};

/// Literals shorter than this say too little about a text.
const SHORTEST: usize = 2;
/// A longer literal is cut: any part of it is required as well.
const LONGEST: usize = 16;
/// The most literals one pattern is known by.
const MOST: usize = 256;

type Literals = Vec<Vec<u8>>;

/// What the items of a pattern are to this: much less than the tree which is
/// built to run it, and quicker to have, which the loading of a long list
/// shows.
#[derive(Debug)]
enum Part {
    /// One character which is taken as it is, in lower case.
    Char(char),
    /// One byte of a pattern without UTF.
    Byte(u8),
    /// What takes nothing: an assertion.
    Zero,
    /// What takes something of which nothing is known.
    Other,
    Group(Vec<Vec<Part>>),
    Repeat {
        part: Box<Part>,
        min: u32,
        max: u32,
    },
}

struct Reader<'i> {
    items: std::slice::Iter<'i, Item>,
    utf: bool,
    ucp: bool,
    options: u32,
}

impl Reader<'_> {
    /// What the literal `c` takes.
    fn character(&self, c: u32) -> Part {
        if self.options & CASELESS != 0 {
            // With UTF `k` and `s` have a third case, and above ASCII there is
            // no saying without the tables.
            let more = self.utf && matches!(c, 0x4b | 0x6b | 0x53 | 0x73);
            if more || c > 127 && (self.utf || self.ucp) {
                return Part::Other;
            }
        }
        if self.utf {
            char::from_u32(c).map_or(Part::Other, |c| Part::Char(c.to_ascii_lowercase()))
        } else {
            u8::try_from(c).map_or(Part::Other, |b| Part::Byte(b.to_ascii_lowercase()))
        }
    }

    /// A class which holds one literal is that literal.
    fn class(&mut self, negated: bool) -> Part {
        let mut only = None;
        let mut count = 0;
        for item in self.items.by_ref() {
            match *item {
                Item::ClassEnd => break,
                Item::Literal(c) => only = Some(c),
                _ => {}
            }
            count += 1;
        }
        match only {
            Some(c) if count == 1 && !negated => self.character(c),
            _ => Part::Other,
        }
    }

    /// Leaves out the group which was just opened.
    fn skip(&mut self) {
        let mut open = 1;
        for item in self.items.by_ref() {
            match item {
                Item::Capture(_)
                | Item::NoCapture
                | Item::Atomic
                | Item::ScriptRun
                | Item::Look { .. }
                | Item::Conditional(_) => open += 1,
                Item::Ket => open -= 1,
                _ => {}
            }
            if open == 0 {
                return;
            }
        }
    }

    /// The branches up to the end of a group or of the pattern. The parser
    /// bounds how deep groups go.
    fn branches(&mut self) -> Vec<Vec<Part>> {
        let mut branches = Vec::new();
        let mut branch = Vec::new();
        while let Some(item) = self.items.next() {
            let part = match *item {
                Item::Ket => break,
                Item::Alt { .. } => {
                    branches.push(std::mem::take(&mut branch));
                    continue;
                }
                Item::Literal(c) => self.character(c),
                Item::Class { negated } => self.class(negated),
                Item::Capture(_) | Item::NoCapture | Item::Atomic | Item::ScriptRun => {
                    let options = self.options;
                    let inner = self.branches();
                    self.options = options;
                    Part::Group(inner)
                }
                // What is around it stays next to each other.
                Item::Look { .. } => {
                    self.skip();
                    Part::Zero
                }
                Item::Conditional(_) => {
                    self.skip();
                    Part::Other
                }
                Item::Repeat { min, max, .. } => match branch.pop() {
                    Some(part) => Part::Repeat {
                        part: Box::new(part),
                        min,
                        max,
                    },
                    None => Part::Other,
                },
                Item::Options(new) => {
                    self.options = new;
                    continue;
                }
                Item::Circumflex | Item::Dollar | Item::Callout { .. } | Item::Verb { .. } => {
                    continue;
                }
                Item::Escape(
                    Esc::StartSubject
                    | Esc::StartMatch
                    | Esc::End
                    | Esc::EndOrNewline
                    | Esc::Boundary
                    | Esc::NotBoundary
                    | Esc::KeepOut,
                ) => continue,
                _ => Part::Other,
            };
            branch.push(part);
        }
        branches.push(branch);
        branches
    }
}

/// The set of a pattern, in lower case.
pub(super) fn required(parsed: &Parsed) -> Option<Literals> {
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
    let mut reader = Reader {
        items: parsed.items.iter(),
        utf: parsed.options & UTF != 0,
        ucp: parsed.options & UCP != 0,
        options: parsed.options,
    };
    one_of(&reader.branches())
}

/// Every branch has to name its own.
fn one_of(branches: &[Vec<Part>]) -> Option<Literals> {
    let mut all = Literals::new();
    for branch in branches {
        all.append(&mut sequence(branch)?);
        if all.len() > MOST {
            return None;
        }
    }
    all.sort_unstable();
    all.dedup();
    (!all.is_empty()).then_some(all)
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
        if self.run.len() >= SHORTEST {
            let run = self.run[..self.run.len().min(LONGEST)].to_vec();
            self.offer(vec![run]);
        }
        self.run.clear();
    }

    /// Adds the bytes of `part` to the run, if it is one character.
    fn push(&mut self, part: &Part) -> bool {
        match *part {
            Part::Char(c) => {
                let mut buffer = [0; 4];
                self.run
                    .extend_from_slice(c.encode_utf8(&mut buffer).as_bytes());
            }
            Part::Byte(b) => self.run.push(b),
            _ => return false,
        }
        true
    }

    fn part(&mut self, part: &Part) {
        match part {
            Part::Char(_) | Part::Byte(_) => {
                self.push(part);
            }
            Part::Zero => {}
            Part::Other => self.cut(),
            Part::Group(branches) => {
                // A group of one branch is part of the sequence.
                if let [branch] = &branches[..] {
                    for part in branch {
                        self.part(part);
                    }
                } else {
                    self.cut();
                    if let Some(set) = one_of(branches) {
                        self.offer(set);
                    }
                }
            }
            Part::Repeat { part, min, max } => {
                if *min > 0 && matches!(**part, Part::Char(_) | Part::Byte(_)) {
                    let times = (*min as usize).min(LONGEST);
                    for _ in 0..times {
                        self.push(part);
                    }
                    if max != min || times < *min as usize {
                        // The last of them is next to what follows.
                        self.cut();
                        self.push(part);
                    }
                } else {
                    self.cut();
                    if *min > 0
                        && let Part::Group(branches) = &**part
                        && let Some(set) = one_of(branches)
                    {
                        self.offer(set);
                    }
                }
            }
        }
    }
}

fn sequence(parts: &[Part]) -> Option<Literals> {
    let mut best = Best::default();
    for part in parts {
        best.part(part);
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
        let cases: [(&str, bool, &[&str]); 15] = [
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
            ("w[.]p(?=x)-a(?!y)d", false, &["w.p-ad"]),
            (r"(ab|cd)(*COMMIT)\1?(?(1)e)fgh", false, &["fgh"]),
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
