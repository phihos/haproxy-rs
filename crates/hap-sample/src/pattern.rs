//! Patterns: how values are matched, the files they come from, and the indexes
//! ACLs and maps look them up in.
//! C: pattern.c, map.c
//!
//! As `pat_ref` does in C, a [`File`] owns its entries, each with an id that
//! gives their order. Whatever matches against it uses an [`Index`] that the
//! file keeps: one for each way of matching, shared by everything that matches
//! that way. An update goes through the file, which applies it to all of its
//! indexes, so every ACL and map sees it. Inline patterns of an ACL are a file
//! without a name.
//!
//! Locking: a lookup takes only the read lock of its own index, which without
//! an update in progress is one atomic operation and is not shared with other
//! indexes. Updates are serialized by the file's lock. Replacing a whole file
//! (`commit map`) can build new entries aside and swap them in the same way.

use crate::regex::{Captures, Regex};
use crate::sample::{Data, Meth, SmpType};
use hap_core::ip;
use hap_core::number::{parse_i64, read_i64};
use hap_http::method::Method;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard};

/// Looks a host name up where an address pattern is not an address.
pub type Resolver<'a> = &'a dyn Fn(&[u8]) -> Option<Ipv4Addr>;

/// Reads a whole pattern file.
pub type Reader<'a> = &'a dyn Fn(&[u8]) -> io::Result<Vec<u8>>;

/// A matching method (`PAT_MATCH_*`), and the one of the `method` ACL keyword.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Match {
    Found,
    Bool,
    Int,
    Ip,
    Bin,
    Len,
    Str,
    Beg,
    Sub,
    Dir,
    Dom,
    End,
    Reg,
    Regm,
    Meth,
}

impl Match {
    /// The method `-m <name>` selects.
    pub fn from_name(name: &[u8]) -> Option<Match> {
        Some(match name {
            b"found" => Match::Found,
            b"bool" => Match::Bool,
            b"int" => Match::Int,
            b"ip" => Match::Ip,
            b"bin" => Match::Bin,
            b"len" => Match::Len,
            b"str" => Match::Str,
            b"beg" => Match::Beg,
            b"sub" => Match::Sub,
            b"dir" => Match::Dir,
            b"dom" => Match::Dom,
            b"end" => Match::End,
            b"reg" => Match::Reg,
            b"regm" => Match::Regm,
            _ => return None,
        })
    }

    /// The type a value must have to be matched.
    pub fn expects(self) -> SmpType {
        match self {
            Match::Found | Match::Bool | Match::Int => SmpType::Sint,
            Match::Ip => SmpType::Addr,
            Match::Bin => SmpType::Bin,
            Match::Meth => SmpType::Meth,
            _ => SmpType::Str,
        }
    }
}

/// What a set was built from besides the pattern text.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MatchFlags {
    pub ignore_case: bool,
    pub no_dns: bool,
}

/// What distinguishes the indexes of a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexKind {
    pub method: Match,
    pub flags: MatchFlags,
    /// The type the values of a map are read as.
    pub values: Option<SmpType>,
}

/// What parsing a pattern may use.
#[derive(Clone, Copy)]
pub struct Parser<'a> {
    /// `tune.bufsize`, which bounds binary patterns.
    pub bufsize: usize,
    pub resolve: Resolver<'a>,
}

/// One pattern as an index gives it out.
#[derive(Debug)]
pub struct Entry {
    /// The pattern as written.
    pub key: Vec<u8>,
    /// The value of a map entry.
    pub data: Option<Data>,
}

#[derive(Debug)]
enum Shape {
    /// Matches nothing: `found` and `bool` look at no pattern.
    Nothing,
    /// Looked up by the whole string or a prefix.
    Key(Vec<u8>),
    V4(u8, u32),
    V6(u8, u128),
    /// Looked at one by one.
    Listed(Listed),
}

#[derive(Debug)]
enum Listed {
    Text(Vec<u8>),
    Range(Option<i64>, Option<i64>),
    Net4(u32, u32),
    Regex(Regex),
    Meth(Meth),
}

/// An entry ready to be put in one index.
struct Parsed {
    entry: Arc<Entry>,
    shape: Shape,
}

#[derive(Debug, Default)]
struct Tables {
    entries: HashMap<u64, (Arc<Entry>, Shape)>,
    /// Entries matched one by one, in order.
    listed: BTreeSet<u64>,
    /// Whole strings and prefixes, the ids of each in order.
    keys: HashMap<Vec<u8>, Vec<u64>>,
    /// How many keys there are of each length.
    prefix_lengths: BTreeMap<usize, usize>,
    /// Networks by prefix length, masked address and id.
    v4: BTreeSet<(u8, u32, u64)>,
    v6: BTreeSet<(u8, u128, u64)>,
}

fn mask4(len: u8) -> u32 {
    u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0)
}

fn mask6(len: u8) -> u128 {
    u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0)
}

/// Longer strings are not indexed.
const MAX_INDEXED: usize = 4095;

fn lossy(text: &[u8]) -> std::borrow::Cow<'_, str> {
    String::from_utf8_lossy(text)
}

/// `pat_parse_int()`: a number or a range `a:b`, `a-b`, `:b`, `a:`.
fn parse_range(text: &[u8]) -> Result<Listed, String> {
    let invalid = || format!("'{}' is not a valid number range", lossy(text));
    if text.is_empty() {
        return Err(invalid());
    }
    let Some(at) = text.iter().position(|&c| c == b':' || c == b'-') else {
        let v = parse_i64(text).ok_or_else(|| format!("'{}' is not a number", lossy(text)))?;
        return Ok(Listed::Range(Some(v), Some(v)));
    };
    let number = |t: &[u8]| parse_i64(t).ok_or_else(invalid);
    let (low, high) = (&text[..at], &text[at + 1..]);
    if low.is_empty() && !high.is_empty() {
        return Ok(Listed::Range(None, Some(number(high)?)));
    }
    if high.is_empty() {
        return Ok(Listed::Range(Some(number(low)?), None));
    }
    let (low, high) = (number(low)?, number(high)?);
    if low > high {
        return Err(invalid());
    }
    Ok(Listed::Range(Some(low), Some(high)))
}

/// `pat_parse_ip()`: an address or network of either family, else a name.
fn parse_network(key: &[u8], resolve: Resolver<'_>) -> Result<Shape, String> {
    let v4 = |addr: Ipv4Addr, mask: Ipv4Addr| {
        let (addr, mask) = (u32::from(addr), u32::from(mask));
        // A mask of contiguous ones is indexed.
        if mask.count_ones() == mask.leading_ones() {
            Shape::V4(mask.leading_ones() as u8, addr & mask)
        } else {
            Shape::Listed(Listed::Net4(addr, mask))
        }
    };
    let literal = ip::parse_net4(key, |_: &[u8]| -> Option<Ipv4Addr> { None });
    if let Some((addr, mask)) = literal {
        Ok(v4(addr, mask))
    } else if let Some((addr, len)) = ip::parse_net6(key) {
        Ok(Shape::V6(len, u128::from(addr) & mask6(len)))
    } else if let Some((addr, mask)) = ip::parse_net4(key, resolve) {
        Ok(v4(addr, mask))
    } else {
        Err(format!(
            "'{}' is not a valid IPv4 or IPv6 address",
            lossy(key)
        ))
    }
}

/// The value of a map entry as the output type needs it.
fn parse_value(text: &[u8], output: SmpType) -> Result<Data, String> {
    let data = match output {
        SmpType::Sint => {
            let (value, used) = read_i64(text);
            (used >= text.len()).then_some(Data::Sint(value))
        }
        SmpType::Addr => {
            let mut data = Data::Str(text.to_vec());
            data.convert(SmpType::Addr).then_some(data)
        }
        _ => Some(Data::Str(text.to_vec())),
    };
    data.ok_or_else(|| format!("unable to parse '{}'", lossy(text)))
}

impl IndexKind {
    fn fold(&self, text: &[u8]) -> Vec<u8> {
        if self.flags.ignore_case {
            text.to_ascii_lowercase()
        } else {
            text.to_vec()
        }
    }

    /// Reads a pattern and its value for this kind of index.
    fn parse(
        &self,
        key: &[u8],
        value: Option<&[u8]>,
        parser: Parser<'_>,
    ) -> Result<Parsed, String> {
        let data = match (self.values, value) {
            (Some(output), Some(value)) => Some(parse_value(value, output)?),
            _ => None,
        };
        let shape = match self.method {
            Match::Found | Match::Bool => Shape::Nothing,
            Match::Int | Match::Len => Shape::Listed(parse_range(key)?),
            Match::Str | Match::Beg if key.len() < MAX_INDEXED => Shape::Key(self.fold(key)),
            Match::Str | Match::Beg | Match::Sub | Match::Dir | Match::Dom | Match::End => {
                Shape::Listed(Listed::Text(key.to_vec()))
            }
            Match::Bin => {
                let bytes =
                    hap_core::text::parse_binary(key).map_err(|e| lossy(&e).into_owned())?;
                if bytes.len() > parser.bufsize {
                    return Err(format!(
                        "no space available in the buffer. expect {}, provides {}",
                        bytes.len(),
                        parser.bufsize
                    ));
                }
                Shape::Listed(Listed::Text(bytes))
            }
            Match::Reg | Match::Regm => {
                Shape::Listed(Listed::Regex(Regex::new(key, self.flags.ignore_case)?))
            }
            Match::Meth => Shape::Listed(Listed::Meth(Meth::new(key))),
            Match::Ip if self.flags.no_dns => parse_network(key, &|_| None)?,
            Match::Ip => parse_network(key, parser.resolve)?,
        };
        Ok(Parsed {
            entry: Arc::new(Entry {
                key: key.to_vec(),
                data,
            }),
            shape,
        })
    }
}

impl Tables {
    fn insert(&mut self, id: u64, parsed: Parsed) {
        match &parsed.shape {
            Shape::Nothing => {}
            Shape::Key(key) => {
                let ids = self.keys.entry(key.clone()).or_default();
                if ids.is_empty() {
                    *self.prefix_lengths.entry(key.len()).or_default() += 1;
                }
                let at = ids.partition_point(|&other| other < id);
                ids.insert(at, id);
            }
            Shape::V4(len, addr) => {
                self.v4.insert((*len, *addr, id));
            }
            Shape::V6(len, addr) => {
                self.v6.insert((*len, *addr, id));
            }
            Shape::Listed(_) => {
                self.listed.insert(id);
            }
        }
        self.entries.insert(id, (parsed.entry, parsed.shape));
    }

    fn remove(&mut self, id: u64) {
        let Some((_, shape)) = self.entries.remove(&id) else {
            return;
        };
        match shape {
            Shape::Nothing => {}
            Shape::Key(key) => {
                let Some(ids) = self.keys.get_mut(&key) else {
                    return;
                };
                ids.retain(|&other| other != id);
                if ids.is_empty() {
                    self.keys.remove(&key);
                    if let Some(count) = self.prefix_lengths.get_mut(&key.len()) {
                        *count -= 1;
                        if *count == 0 {
                            self.prefix_lengths.remove(&key.len());
                        }
                    }
                }
            }
            Shape::V4(len, addr) => {
                self.v4.remove(&(len, addr, id));
            }
            Shape::V6(len, addr) => {
                self.v6.remove(&(len, addr, id));
            }
            Shape::Listed(_) => {
                self.listed.remove(&id);
            }
        }
    }

    fn listed(&self) -> impl Iterator<Item = (u64, &Listed)> {
        self.listed
            .iter()
            .filter_map(|id| match &self.entries.get(id)?.1 {
                Shape::Listed(pattern) => Some((*id, pattern)),
                _ => None,
            })
    }

    fn first_key(&self, key: &[u8]) -> Option<u64> {
        self.keys.get(key)?.first().copied()
    }

    fn lookup4(&self, addr: Ipv4Addr) -> Option<u64> {
        let addr = u32::from(addr);
        (0..=32).rev().find_map(|len| {
            let net = addr & mask4(len);
            let found = self.v4.range((len, net, 0)..=(len, net, u64::MAX)).next();
            found.map(|&(_, _, id)| id)
        })
    }

    fn lookup6(&self, addr: Ipv6Addr) -> Option<u64> {
        let addr = u128::from(addr);
        (0..=128).rev().find_map(|len| {
            let net = addr & mask6(len);
            let found = self.v6.range((len, net, 0)..=(len, net, u64::MAX)).next();
            found.map(|&(_, _, id)| id)
        })
    }

    fn find_address(&self, value: &Data) -> Option<u64> {
        let v4 = match value {
            Data::Ipv4(a) => {
                if let Some(id) = self
                    .lookup4(*a)
                    .or_else(|| self.lookup6(ip::to_mapped6(*a)))
                {
                    return Some(id);
                }
                *a
            }
            Data::Ipv6(a) => {
                if let Some(id) = self.lookup6(*a) {
                    return Some(id);
                }
                let v4 = ip::embedded_ipv4(*a)?;
                if let Some(id) = self.lookup4(v4) {
                    return Some(id);
                }
                v4
            }
            _ => return None,
        };
        let addr = u32::from(v4);
        self.listed().find_map(|(id, p)| match p {
            Listed::Net4(net, mask) if (addr ^ net) & mask == 0 => Some(id),
            _ => None,
        })
    }

    fn find_text(&self, kind: IndexKind, text: &[u8]) -> Option<u64> {
        let method = kind.method;
        if text.is_empty() && method != Match::Len {
            return None;
        }
        let indexed = match method {
            Match::Str => self.first_key(&kind.fold(text)),
            Match::Beg => {
                let text = kind.fold(text);
                self.prefix_lengths
                    .range(..=text.len())
                    .rev()
                    .find_map(|(&n, _)| self.first_key(&text[..n]))
            }
            _ => None,
        };
        if indexed.is_some() {
            return indexed;
        }
        let equals = |a: &[u8], b: &[u8]| {
            if kind.flags.ignore_case {
                a.eq_ignore_ascii_case(b)
            } else {
                a == b
            }
        };
        self.listed().find_map(|(id, pattern)| {
            let hit = match pattern {
                Listed::Range(low, high) => {
                    // C compares an unsigned length: a negative bound is huge.
                    let len = text.len() as u64;
                    low.is_none_or(|l| l as u64 <= len) && high.is_none_or(|h| len <= h as u64)
                }
                Listed::Regex(r) => r.is_match(text),
                Listed::Text(p) => match method {
                    Match::Str => equals(p, text),
                    Match::Bin => p == text,
                    Match::Beg => text.get(..p.len()).is_some_and(|t| equals(p, t)),
                    Match::End => text
                        .len()
                        .checked_sub(p.len())
                        .is_some_and(|i| equals(p, &text[i..])),
                    Match::Sub => p.is_empty() || text.windows(p.len()).any(|w| equals(p, w)),
                    Match::Dir => has_word(text, p, b"/?", equals),
                    Match::Dom => has_word(text, p, b"/?.:", equals),
                    _ => false,
                },
                _ => false,
            };
            hit.then_some(id)
        })
    }

    fn find(&self, kind: IndexKind, value: &Data) -> Option<u64> {
        match kind.method {
            Match::Found | Match::Bool => None,
            Match::Int => {
                let v = value.sint();
                self.listed().find_map(|(id, p)| match p {
                    Listed::Range(low, high)
                        if low.is_none_or(|l| l <= v) && high.is_none_or(|h| v <= h) =>
                    {
                        Some(id)
                    }
                    _ => None,
                })
            }
            Match::Ip => self.find_address(value),
            Match::Meth => {
                let Data::Meth(m) = value else { return None };
                self.listed().find_map(|(id, p)| {
                    let Listed::Meth(p) = p else { return None };
                    let hit = if p.method != Method::Other {
                        m.method == p.method
                    } else if kind.flags.ignore_case {
                        p.other.eq_ignore_ascii_case(&m.other)
                    } else {
                        p.other == m.other
                    };
                    hit.then_some(id)
                })
            }
            _ => self.find_text(kind, value.bytes()),
        }
    }
}

/// Whether `pattern` is in `text` between delimiters or ends (`match_word`).
fn has_word(
    text: &[u8],
    pattern: &[u8],
    delimiters: &[u8],
    equals: impl Fn(&[u8], &[u8]) -> bool,
) -> bool {
    let delimiter = |c: &u8| delimiters.contains(c);
    let start = pattern.iter().take_while(|c| delimiter(c)).count();
    let pattern = &pattern[start..];
    let end = pattern.len() - pattern.iter().rev().take_while(|c| delimiter(c)).count();
    let pattern = &pattern[..end];
    if pattern.len() > text.len() {
        return false;
    }
    let last = text.len() - pattern.len();
    let mut may_match = true;
    for i in 0..=last {
        if text.get(i).is_some_and(delimiter) {
            may_match = true;
            continue;
        }
        if !may_match {
            continue;
        }
        if !pattern.is_empty()
            && equals(pattern, &text[i..i + pattern.len()])
            && (i == last || delimiter(&text[i + pattern.len()]))
        {
            return true;
        }
        may_match = false;
    }
    false
}

/// The entries of one file arranged for one way of matching. Only the file
/// changes it.
#[derive(Debug)]
pub struct Index {
    kind: IndexKind,
    tables: RwLock<Tables>,
}

impl Index {
    /// The patterns, in the order they were declared.
    pub fn patterns(&self) -> Vec<Vec<u8>> {
        let tables = self.read();
        let mut ids: Vec<&u64> = tables.entries.keys().collect();
        ids.sort_unstable();
        ids.into_iter()
            .filter_map(|id| tables.entries.get(id).map(|(e, _)| e.key.clone()))
            .collect()
    }

    /// Whether `key` is one of the patterns as written, whatever the flags.
    pub fn has_pattern(&self, key: &[u8]) -> bool {
        self.read().entries.values().any(|(e, _)| e.key == key)
    }

    pub fn method(&self) -> Match {
        self.kind.method
    }

    fn read(&self) -> RwLockReadGuard<'_, Tables> {
        self.tables.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, Tables> {
        self.tables.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// The first pattern that matches `value`, which must be of the type the
    /// method expects.
    pub fn find(&self, value: &Data) -> Option<Arc<Entry>> {
        let tables = self.read();
        let id = tables.find(self.kind, value)?;
        tables.entries.get(&id).map(|(entry, _)| entry.clone())
    }

    /// The captures of the first regex that matches, for `map_regm`.
    pub fn find_captures(&self, text: &[u8]) -> Option<(Arc<Entry>, Captures)> {
        if text.is_empty() {
            return None;
        }
        let tables = self.read();
        tables.listed().find_map(|(id, p)| {
            let Listed::Regex(r) = p else { return None };
            let found = r.captures_at(text, 0)?;
            Some((tables.entries.get(&id)?.0.clone(), found))
        })
    }
}

/// An entry of a file, as written.
#[derive(Debug, Clone)]
pub struct Line {
    pub key: Vec<u8>,
    pub value: Option<Vec<u8>>,
    /// The line it was read from, 0 if it was not.
    pub number: u32,
}

#[derive(Debug, Default)]
struct Contents {
    lines: BTreeMap<u64, Line>,
    /// The ids of the lines with each key, in order.
    by_key: HashMap<Vec<u8>, Vec<u64>>,
    next_id: u64,
    indexes: Vec<Arc<Index>>,
}

/// Why a file could not be indexed: the message and the line at fault.
#[derive(Debug)]
pub struct IndexError {
    pub message: String,
    pub line: u32,
}

/// The patterns of a file, or inline ones, shared by everything that uses them.
#[derive(Debug)]
pub struct File {
    /// The path, empty for inline patterns.
    pub name: Vec<u8>,
    /// Whether it was read as keys and values.
    pub two_columns: bool,
    contents: Mutex<Contents>,
}

impl File {
    fn new(name: &[u8], two_columns: bool, lines: Vec<Line>) -> File {
        let mut by_key: HashMap<Vec<u8>, Vec<u64>> = HashMap::new();
        for (id, line) in (0..).zip(&lines) {
            by_key.entry(line.key.clone()).or_default().push(id);
        }
        let contents = Contents {
            by_key,
            next_id: lines.len() as u64,
            lines: (0..).zip(lines).collect(),
            indexes: Vec::new(),
        };
        File {
            name: name.to_vec(),
            two_columns,
            contents: Mutex::new(contents),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Contents> {
        self.contents.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How many entries it has.
    pub fn len(&self) -> usize {
        self.lock().lines.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The entries and their ids, in order.
    pub fn entries(&self) -> Vec<(u64, Line)> {
        let contents = self.lock();
        contents
            .lines
            .iter()
            .map(|(&id, line)| (id, line.clone()))
            .collect()
    }

    /// The index of this kind, built if there is none yet.
    pub fn index(&self, kind: IndexKind, parser: Parser<'_>) -> Result<Arc<Index>, IndexError> {
        let mut contents = self.lock();
        if let Some(index) = contents.indexes.iter().find(|i| i.kind == kind) {
            return Ok(index.clone());
        }
        let mut tables = Tables::default();
        for (&id, line) in &contents.lines {
            let parsed = kind
                .parse(&line.key, line.value.as_deref(), parser)
                .map_err(|message| IndexError {
                    message,
                    line: line.number,
                })?;
            tables.insert(id, parsed);
        }
        let index = Arc::new(Index {
            kind,
            tables: RwLock::new(tables),
        });
        contents.indexes.push(index.clone());
        Ok(index)
    }

    /// Stores `line` under `id` in the file and all its indexes, or nowhere if
    /// one of them refuses it.
    fn store(
        contents: &mut Contents,
        id: u64,
        line: Line,
        parser: Parser<'_>,
    ) -> Result<(), String> {
        let parsed = contents
            .indexes
            .iter()
            .map(|i| i.kind.parse(&line.key, line.value.as_deref(), parser))
            .collect::<Result<Vec<_>, _>>()?;
        for (index, parsed) in contents.indexes.iter().zip(parsed) {
            let mut tables = index.write();
            tables.remove(id);
            tables.insert(id, parsed);
        }
        // A stored entry never changes its key.
        let ids = contents.by_key.entry(line.key.clone()).or_default();
        if let Err(at) = ids.binary_search(&id) {
            ids.insert(at, id);
        }
        contents.lines.insert(id, line);
        Ok(())
    }

    /// Appends an entry and returns its id.
    pub fn add(&self, key: &[u8], value: Option<&[u8]>, parser: Parser<'_>) -> Result<u64, String> {
        File::append(&mut self.lock(), key, value, parser)
    }

    fn append(
        contents: &mut Contents,
        key: &[u8],
        value: Option<&[u8]>,
        parser: Parser<'_>,
    ) -> Result<u64, String> {
        let id = contents.next_id;
        let line = Line {
            key: key.to_vec(),
            value: value.map(<[u8]>::to_vec),
            number: 0,
        };
        File::store(contents, id, line, parser)?;
        contents.next_id += 1;
        Ok(id)
    }

    /// Appends an entry unless one has this key as written (`add-acl`).
    pub fn add_new(&self, key: &[u8], parser: Parser<'_>) -> Result<(), String> {
        let mut contents = self.lock();
        if contents.by_key.contains_key(key) {
            return Ok(());
        }
        File::append(&mut contents, key, None, parser).map(drop)
    }

    /// Changes the value of an entry, which keeps its place. False if there is
    /// no such entry.
    pub fn set_value(&self, id: u64, value: &[u8], parser: Parser<'_>) -> Result<bool, String> {
        File::change(&mut self.lock(), id, value, parser)
    }

    fn change(
        contents: &mut Contents,
        id: u64,
        value: &[u8],
        parser: Parser<'_>,
    ) -> Result<bool, String> {
        let Some(mut line) = contents.lines.get(&id).cloned() else {
            return Ok(false);
        };
        line.value = Some(value.to_vec());
        File::store(contents, id, line, parser)?;
        Ok(true)
    }

    /// Gives every entry with this key the value, or appends one (`set-map`).
    pub fn set_key(&self, key: &[u8], value: &[u8], parser: Parser<'_>) -> Result<(), String> {
        let mut contents = self.lock();
        let Some(ids) = contents.by_key.get(key).cloned() else {
            return File::append(&mut contents, key, Some(value), parser).map(drop);
        };
        for id in ids {
            File::change(&mut contents, id, value, parser)?;
        }
        Ok(())
    }

    /// Removes an entry. False if there is no such entry.
    pub fn delete(&self, id: u64) -> bool {
        File::remove(&mut self.lock(), id)
    }

    fn remove(contents: &mut Contents, id: u64) -> bool {
        for index in &contents.indexes {
            index.write().remove(id);
        }
        let Some(line) = contents.lines.remove(&id) else {
            return false;
        };
        if let Some(ids) = contents.by_key.get_mut(&line.key) {
            ids.retain(|&other| other != id);
            if ids.is_empty() {
                contents.by_key.remove(&line.key);
            }
        }
        true
    }

    /// Removes the entries with this key (`del-acl`, `del-map`).
    pub fn delete_key(&self, key: &[u8]) {
        let mut contents = self.lock();
        let ids = contents.by_key.remove(key).unwrap_or_default();
        // The last first, which an index finds soonest.
        for id in ids.into_iter().rev() {
            File::remove(&mut contents, id);
        }
    }
}

fn parse_file(content: &[u8], two_columns: bool) -> Vec<Line> {
    let blank = |c: &u8| *c == b' ' || *c == b'\t';
    let end_of_line = |c: &u8| matches!(c, 0 | b'\r' | b'\n');
    let mut lines = Vec::new();
    for (number, line) in content.split_inclusive(|&c| c == b'\n').enumerate() {
        if line.first() == Some(&b'#') {
            continue;
        }
        let line = &line[line.iter().take_while(|c| blank(c)).count()..];
        let line = &line[..line.iter().position(end_of_line).unwrap_or(line.len())];
        if line.is_empty() {
            continue;
        }
        let (key, value) = if two_columns {
            let key_end = line.iter().position(blank).unwrap_or(line.len());
            let value = &line[key_end..];
            let value = &value[value.iter().take_while(|c| blank(c)).count()..];
            let len = value.len() - value.iter().rev().take_while(|c| blank(c)).count();
            (&line[..key_end], Some(value[..len].to_vec()))
        } else {
            (line, None)
        };
        lines.push(Line {
            key: key.to_vec(),
            value,
            number: number as u32 + 1,
        });
    }
    lines
}

/// Every pattern file of the configuration, and the ids `-u` has taken.
#[derive(Debug, Default)]
pub struct PatternStore {
    files: Vec<Arc<File>>,
    named: HashMap<Vec<u8>, Arc<File>>,
    ids: HashSet<i64>,
}

impl PatternStore {
    /// The files in the order they were created, inline ones included.
    pub fn files(&self) -> &[Arc<File>] {
        &self.files
    }

    /// Claims the unique id of an ACL.
    pub(crate) fn claim_id(&mut self, id: &[u8]) -> Result<(), String> {
        let (value, used) = read_i64(id);
        if id.is_empty() || used < id.len() {
            return Err("the argument of -u must be an integer".to_string());
        }
        if !self.ids.insert(value) {
            return Err("the id is already used".to_string());
        }
        Ok(())
    }

    /// A new file for the inline patterns of an ACL.
    pub(crate) fn inline(&mut self) -> Arc<File> {
        let file = Arc::new(File::new(b"", false, Vec::new()));
        self.files.push(file.clone());
        file
    }

    /// Reads the file `name`, or returns it if it was read before
    /// (`pattern_read_from_file`). `virt@` names no file and `opt@` one that may
    /// be missing.
    pub fn load(
        &mut self,
        name: &[u8],
        two_columns: bool,
        read: Reader<'_>,
    ) -> Result<Arc<File>, String> {
        let virtual_only = name.len() > 5 && name.starts_with(b"virt@");
        let optional = name.len() > 4 && name.starts_with(b"opt@");
        let path = path_of(name);
        if let Some(file) = self.named.get(path) {
            if two_columns != file.two_columns {
                let (old, new) = if two_columns {
                    ("one", "two")
                } else {
                    ("two", "one")
                };
                return Err(format!(
                    "The file \"{}\" is already used as {old} column file and cannot be used by as {new} column file.",
                    lossy(name)
                ));
            }
            return Ok(file.clone());
        }
        let lines = if virtual_only {
            Vec::new()
        } else {
            match read(path) {
                Ok(content) => parse_file(&content, two_columns),
                Err(_) if optional => Vec::new(),
                Err(_) => {
                    return Err(format!("failed to open pattern file <{}>", lossy(path)));
                }
            }
        };
        Ok(self.keep(path, two_columns, lines))
    }

    /// [`PatternStore::load`] for `set-vars-from-map` (`parse_set_vars_from_map`),
    /// which unlike every other user keeps the name of a file it could not
    /// take: whoever asks for it next gets an empty file of keys and values.
    pub fn load_keeping(&mut self, name: &[u8], read: Reader<'_>) -> Result<Arc<File>, String> {
        let path = path_of(name);
        if self.named.contains_key(path) {
            return self.load(name, true, read);
        }
        let result = if path.len() > 5 && path.starts_with(b"virt@") {
            Err(format!(
                "set-vars-from-map only accepts file-based maps ('{}')",
                lossy(name)
            ))
        } else {
            self.load(name, true, read)
        };
        if result.is_err() {
            self.keep(path, true, Vec::new());
        }
        result
    }

    fn keep(&mut self, path: &[u8], two_columns: bool, lines: Vec<Line>) -> Arc<File> {
        let file = Arc::new(File::new(path, two_columns, lines));
        self.files.push(file.clone());
        self.named.insert(path.to_vec(), file.clone());
        file
    }
}

/// The name a file is known by: `file@` and `opt@` only say how to take it
/// (`pat_ref_lookup`).
fn path_of(name: &[u8]) -> &[u8] {
    match name {
        [b'f', b'i', b'l', b'e', b'@', path @ ..] | [b'o', b'p', b't', b'@', path @ ..]
            if !path.is_empty() =>
        {
            path
        }
        _ => name,
    }
}

/// A loaded map, the first argument of the `map` converters.
#[derive(Debug)]
pub struct Map {
    pub file: Arc<File>,
    pub index: Arc<Index>,
}

#[cfg(test)]
mod tests {
    use super::*;

    const PARSER: Parser<'static> = Parser {
        bufsize: 16384,
        resolve: &|_| None,
    };

    fn kind(method: Match, ignore_case: bool) -> IndexKind {
        IndexKind {
            method,
            flags: MatchFlags {
                ignore_case,
                no_dns: true,
            },
            values: None,
        }
    }

    fn index(method: Match, ignore_case: bool, patterns: &[&str]) -> (Arc<File>, Arc<Index>) {
        let file = PatternStore::default().inline();
        let index = file
            .index(kind(method, ignore_case), PARSER)
            .expect("index");
        for p in patterns {
            file.add(p.as_bytes(), None, PARSER).expect("pattern");
        }
        (file, index)
    }

    fn found(index: &Index, value: &str) -> Option<String> {
        let mut value = Data::Str(value.as_bytes().to_vec());
        value.convert(index.method().expects()).then_some(())?;
        index
            .find(&value)
            .map(|e| String::from_utf8_lossy(&e.key).into_owned())
    }

    #[test]
    fn entries_are_found_by_their_key() {
        let file = PatternStore::default().inline();
        for key in [&b"a"[..], b"b", b"a"] {
            file.add(key, Some(b"1"), PARSER).expect("stored");
        }
        file.add_new(b"b", PARSER).expect("there already");
        file.set_key(b"a", b"2", PARSER).expect("stored");
        file.set_key(b"c", b"3", PARSER).expect("stored");
        file.delete_key(b"b");
        file.delete_key(b"none");
        let entries: Vec<_> = file
            .entries()
            .into_iter()
            .map(|(id, line)| (id, line.key, line.value.unwrap_or_default()))
            .collect();
        let entry = |id, key: &str, value: &str| (id, key.into(), value.into());
        assert_eq!(
            entries,
            [entry(0, "a", "2"), entry(2, "a", "2"), entry(3, "c", "3")]
        );
        file.delete_key(b"a");
        assert_eq!(file.entries().len(), 1);
    }

    #[test]
    fn strings() {
        let (_, s) = index(Match::Beg, false, &["/a", "/a/b", "/"]);
        assert_eq!(found(&s, "/a/b/c"), Some("/a/b".to_string()));
        assert_eq!(found(&s, "x"), None);
        let (_, s) = index(Match::Str, true, &["Abc", "abc"]);
        assert_eq!(found(&s, "ABC"), Some("Abc".to_string()));
        let (_, s) = index(Match::Dom, false, &[".example."]);
        assert!(found(&s, "www.example.com").is_some());
        assert!(found(&s, "wwwexample.com").is_none());
        let (_, s) = index(Match::Dir, false, &["b"]);
        assert!(found(&s, "/a/b").is_some());
        assert!(found(&s, "/a.b").is_none());
    }

    #[test]
    fn numbers_and_addresses() {
        let (_, s) = index(Match::Int, false, &["1:3", "7", "-2", "10:"]);
        let hits: Vec<&str> = ["-5", "2", "7", "8", "11"]
            .into_iter()
            .filter(|v| found(&s, v).is_some())
            .collect();
        assert_eq!(hits, ["-5", "2", "7", "11"]);
        let (_, s) = index(
            Match::Ip,
            false,
            &["10.0.0.0/8", "10.1.0.0/16", "::1", "1.0.0.2/255.0.0.255"],
        );
        assert_eq!(found(&s, "10.1.2.3"), Some("10.1.0.0/16".to_string()));
        assert_eq!(found(&s, "::ffff:10.9.9.9"), Some("10.0.0.0/8".to_string()));
        assert_eq!(found(&s, "::1"), Some("::1".to_string()));
        assert!(found(&s, "1.5.5.2").is_some());
        assert!(found(&s, "1.5.5.3").is_none());
    }

    #[test]
    fn updates_reach_every_index() {
        let (file, beg) = index(Match::Beg, false, &["ab", "a"]);
        let end = file.index(kind(Match::End, false), PARSER).expect("index");
        let again = file.index(kind(Match::Beg, false), PARSER).expect("index");
        assert!(Arc::ptr_eq(&beg, &again));
        assert_eq!(found(&end, "ab"), Some("ab".to_string()));
        assert!(file.delete(0));
        assert!(!file.delete(0));
        assert_eq!(found(&beg, "abc"), Some("a".to_string()));
        assert_eq!(found(&end, "ab"), None);
        file.add(b"abc", None, PARSER).expect("pattern");
        assert_eq!(found(&beg, "abc"), Some("abc".to_string()));
        assert_eq!(found(&end, "xabc"), Some("abc".to_string()));
        // a pattern one index refuses is added to none
        let int = PatternStore::default().inline();
        let ranges = int.index(kind(Match::Int, false), PARSER).expect("index");
        let text = int.index(kind(Match::Str, false), PARSER).expect("index");
        assert!(int.add(b"x", None, PARSER).is_err());
        assert_eq!(found(&text, "x"), None);
        int.add(b"5", None, PARSER).expect("number");
        assert_eq!(found(&ranges, "5"), Some("5".to_string()));
    }

    #[test]
    fn files() {
        let lines = parse_file(b"# c\n  # k\n\n a  b c \r\nd\n", true);
        let got: Vec<(&[u8], &[u8], u32)> = lines
            .iter()
            .map(|l| (&l.key[..], l.value.as_deref().unwrap_or_default(), l.number))
            .collect();
        assert_eq!(
            got,
            [(&b"#"[..], &b"k"[..], 2), (b"a", b"b c", 4), (b"d", b"", 5)]
        );
    }

    #[test]
    fn a_failed_load_is_kept_only_on_request() {
        let missing: Reader = &|_| Err(std::io::ErrorKind::NotFound.into());
        let mut store = PatternStore::default();
        assert!(store.load(b"m", true, missing).is_err());
        assert!(store.load(b"m", true, missing).is_err());
        assert!(store.load_keeping(b"file@m", missing).is_err());
        assert!(store.load_keeping(b"m", missing).is_ok());
        assert!(store.load(b"m", true, missing).is_ok());
        let one_column = store.load(b"m", false, missing).unwrap_err();
        assert!(one_column.contains("already used as two column"));
        assert!(store.load_keeping(b"virt@v", missing).is_err());
        assert!(store.load_keeping(b"virt@v", missing).is_ok());
    }
}
