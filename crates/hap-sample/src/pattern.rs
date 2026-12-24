//! Patterns: how values are matched, the sets an ACL or a map holds, and the
//! files they come from.
//! C: pattern.c, map.c

use crate::regex::{Captures, Regex};
use crate::sample::{Data, Meth, SmpType};
use hap_core::ip;
use hap_core::number::{parse_i64, read_i64};
use hap_http::method::Method;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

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

/// One pattern.
#[derive(Debug, Clone)]
pub struct Entry {
    /// The pattern as written.
    pub key: Vec<u8>,
    /// The value of a map entry.
    pub data: Option<Data>,
}

#[derive(Debug, Clone)]
enum Listed {
    Text(Vec<u8>),
    Range(Option<i64>, Option<i64>),
    Net4(u32, u32),
    Regex(Regex),
    Meth(Meth),
}

/// Patterns of one method, in the order they were given.
#[derive(Debug, Clone, Default)]
pub struct Set {
    pub flags: MatchFlags,
    entries: Vec<Entry>,
    /// Patterns looked at one by one, with their entry.
    list: Vec<(Listed, usize)>,
    /// Whole strings and prefixes, the first entry of each.
    keys: HashMap<Vec<u8>, usize>,
    prefix_lengths: BTreeSet<usize>,
    /// Networks by prefix length and masked address.
    v4: BTreeMap<(u8, u32), usize>,
    v6: BTreeMap<(u8, u128), usize>,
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

impl Set {
    pub fn new(flags: MatchFlags) -> Set {
        Set {
            flags,
            ..Set::default()
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn fold(&self, text: &[u8]) -> Vec<u8> {
        if self.flags.ignore_case {
            text.to_ascii_lowercase()
        } else {
            text.to_vec()
        }
    }

    /// Parses and indexes one pattern. `bufsize` bounds binary patterns, and
    /// `resolve` allows names where an address is expected.
    pub fn add(
        &mut self,
        method: Match,
        key: &[u8],
        data: Option<Data>,
        bufsize: usize,
        resolve: bool,
    ) -> Result<(), String> {
        let at = self.entries.len();
        match method {
            Match::Found | Match::Bool => {}
            Match::Int | Match::Len => self.list.push((parse_range(key)?, at)),
            Match::Str if key.len() < MAX_INDEXED => {
                self.keys.entry(self.fold(key)).or_insert(at);
            }
            Match::Beg if key.len() < MAX_INDEXED => {
                self.keys.entry(self.fold(key)).or_insert(at);
                self.prefix_lengths.insert(key.len());
            }
            Match::Str | Match::Beg | Match::Sub | Match::Dir | Match::Dom | Match::End => {
                self.list.push((Listed::Text(key.to_vec()), at));
            }
            Match::Bin => {
                let bytes =
                    hap_core::text::parse_binary(key).map_err(|e| lossy(&e).into_owned())?;
                if bytes.len() > bufsize {
                    return Err(format!(
                        "no space available in the buffer. expect {}, provides {bufsize}",
                        bytes.len()
                    ));
                }
                self.list.push((Listed::Text(bytes), at));
            }
            Match::Reg | Match::Regm => {
                let regex = Regex::new(key, self.flags.ignore_case)?;
                self.list.push((Listed::Regex(regex), at));
            }
            Match::Meth => self.list.push((Listed::Meth(Meth::new(key)), at)),
            Match::Ip => self.add_network(key, resolve && !self.flags.no_dns)?,
        }
        self.entries.push(Entry {
            key: key.to_vec(),
            data,
        });
        Ok(())
    }

    fn add_network(&mut self, key: &[u8], resolve: bool) -> Result<(), String> {
        let at = self.entries.len();
        let lookup = |name: &[u8]| -> Option<Ipv4Addr> {
            use std::net::ToSocketAddrs;
            if !resolve {
                return None;
            }
            let name = std::str::from_utf8(name).ok()?;
            (name, 0u16).to_socket_addrs().ok()?.find_map(|a| match a {
                std::net::SocketAddr::V4(a) => Some(*a.ip()),
                _ => None,
            })
        };
        let v4 = |this: &mut Set, addr: Ipv4Addr, mask: Ipv4Addr| {
            let (addr, mask) = (u32::from(addr), u32::from(mask));
            // A mask of contiguous ones is indexed.
            if mask.count_ones() == mask.leading_ones() {
                let len = mask.leading_ones() as u8;
                this.v4.entry((len, addr & mask)).or_insert(at);
            } else {
                this.list.push((Listed::Net4(addr, mask), at));
            }
        };
        if let Some((addr, mask)) = ip::parse_net4(key, |_: &[u8]| -> Option<Ipv4Addr> { None }) {
            v4(self, addr, mask);
        } else if let Some((addr, len)) = ip::parse_net6(key) {
            self.v6
                .entry((len, u128::from(addr) & mask6(len)))
                .or_insert(at);
        } else if let Some((addr, mask)) = ip::parse_net4(key, lookup) {
            v4(self, addr, mask);
        } else {
            return Err(format!(
                "'{}' is not a valid IPv4 or IPv6 address",
                lossy(key)
            ));
        }
        Ok(())
    }

    fn lookup4(&self, addr: Ipv4Addr) -> Option<usize> {
        let addr = u32::from(addr);
        (0..=32)
            .rev()
            .find_map(|len| self.v4.get(&(len, addr & mask4(len))).copied())
    }

    fn lookup6(&self, addr: Ipv6Addr) -> Option<usize> {
        let addr = u128::from(addr);
        (0..=128)
            .rev()
            .find_map(|len| self.v6.get(&(len, addr & mask6(len))).copied())
    }

    fn find_address(&self, value: &Data) -> Option<usize> {
        let v4 = match value {
            Data::Ipv4(a) => {
                if let Some(at) = self
                    .lookup4(*a)
                    .or_else(|| self.lookup6(ip::to_mapped6(*a)))
                {
                    return Some(at);
                }
                *a
            }
            Data::Ipv6(a) => {
                if let Some(at) = self.lookup6(*a) {
                    return Some(at);
                }
                let v4 = ip::embedded_ipv4(*a)?;
                if let Some(at) = self.lookup4(v4) {
                    return Some(at);
                }
                v4
            }
            _ => return None,
        };
        let addr = u32::from(v4);
        self.list.iter().find_map(|(p, at)| match p {
            Listed::Net4(net, mask) if (addr ^ net) & mask == 0 => Some(*at),
            _ => None,
        })
    }

    fn equals(&self, a: &[u8], b: &[u8]) -> bool {
        if self.flags.ignore_case {
            a.eq_ignore_ascii_case(b)
        } else {
            a == b
        }
    }

    fn find_text(&self, method: Match, text: &[u8]) -> Option<usize> {
        if text.is_empty() && method != Match::Len {
            return None;
        }
        let indexed = match method {
            Match::Str => self.keys.get(&self.fold(text)).copied(),
            Match::Beg => {
                let text = self.fold(text);
                self.prefix_lengths
                    .range(..=text.len())
                    .rev()
                    .find_map(|&n| self.keys.get(&text[..n]).copied())
            }
            _ => None,
        };
        if indexed.is_some() {
            return indexed;
        }
        self.list.iter().find_map(|(pattern, at)| {
            let hit = match pattern {
                Listed::Range(low, high) => {
                    // C compares an unsigned length: a negative bound is huge.
                    let len = text.len() as u64;
                    low.is_none_or(|l| l as u64 <= len) && high.is_none_or(|h| len <= h as u64)
                }
                Listed::Regex(r) => r.is_match(text),
                Listed::Text(p) => match method {
                    Match::Str => self.equals(p, text),
                    Match::Bin => p == text,
                    Match::Beg => text.get(..p.len()).is_some_and(|t| self.equals(p, t)),
                    Match::End => text
                        .len()
                        .checked_sub(p.len())
                        .is_some_and(|i| self.equals(p, &text[i..])),
                    Match::Sub => p.is_empty() || text.windows(p.len()).any(|w| self.equals(p, w)),
                    Match::Dir => self.has_word(text, p, b"/?"),
                    Match::Dom => self.has_word(text, p, b"/?.:"),
                    _ => false,
                },
                _ => false,
            };
            hit.then_some(*at)
        })
    }

    /// Whether `pattern` is in `text` between delimiters or ends (`match_word`).
    fn has_word(&self, text: &[u8], pattern: &[u8], delimiters: &[u8]) -> bool {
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
                && self.equals(pattern, &text[i..i + pattern.len()])
                && (i == last || delimiter(&text[i + pattern.len()]))
            {
                return true;
            }
            may_match = false;
        }
        false
    }

    /// The first pattern that matches `value`, which must be of the type
    /// `method` expects.
    pub fn find(&self, method: Match, value: &Data) -> Option<&Entry> {
        let at = match method {
            Match::Found => None,
            Match::Bool => return None,
            Match::Int => {
                let v = value.sint();
                self.list.iter().find_map(|(p, at)| match p {
                    Listed::Range(low, high)
                        if low.is_none_or(|l| l <= v) && high.is_none_or(|h| v <= h) =>
                    {
                        Some(*at)
                    }
                    _ => None,
                })
            }
            Match::Ip => self.find_address(value),
            Match::Meth => {
                let Data::Meth(m) = value else { return None };
                self.list.iter().find_map(|(p, at)| {
                    let Listed::Meth(p) = p else { return None };
                    let hit = if p.method != Method::Other {
                        m.method == p.method
                    } else {
                        self.equals(&p.other, &m.other)
                    };
                    hit.then_some(*at)
                })
            }
            _ => self.find_text(method, value.bytes()),
        };
        self.entries.get(at?)
    }

    /// The captures of the first regex that matches, for `map_regm`.
    pub fn find_captures(&self, text: &[u8]) -> Option<(&Entry, Captures)> {
        if text.is_empty() {
            return None;
        }
        self.list.iter().find_map(|(p, at)| {
            let Listed::Regex(r) = p else { return None };
            Some((self.entries.get(*at)?, r.captures_at(text, 0)?))
        })
    }
}

/// A line of a pattern file.
#[derive(Debug, Clone)]
pub struct Line {
    pub key: Vec<u8>,
    pub value: Option<Vec<u8>>,
    pub number: u32,
}

/// The contents of a pattern file, shared by everything that names it.
#[derive(Debug)]
pub struct File {
    /// Whether it was read as keys and values.
    pub two_columns: bool,
    pub lines: Vec<Line>,
}

/// The pattern files read so far and the ids `-u` has taken.
#[derive(Debug, Default)]
pub struct PatternStore {
    files: HashMap<Vec<u8>, Arc<File>>,
    ids: HashSet<i64>,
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

impl PatternStore {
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

    /// Reads the file `name`, or returns it if it was read before
    /// (`pattern_read_from_file`). `virt@` names no file and `opt@` one that may
    /// be missing.
    pub fn load(&mut self, name: &[u8], two_columns: bool) -> Result<Arc<File>, String> {
        let virtual_only = name.len() > 5 && name.starts_with(b"virt@");
        let optional = name.len() > 4 && name.starts_with(b"opt@");
        let path = if optional {
            &name[4..]
        } else if name.len() > 5 && name.starts_with(b"file@") {
            &name[5..]
        } else {
            name
        };
        if let Some(file) = self.files.get(path) {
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
            let os_path: &std::path::Path = {
                use std::os::unix::ffi::OsStrExt;
                std::ffi::OsStr::from_bytes(path).as_ref()
            };
            match std::fs::read(os_path) {
                Ok(content) => parse_file(&content, two_columns),
                Err(_) if optional => Vec::new(),
                Err(_) => {
                    return Err(format!("failed to open pattern file <{}>", lossy(path)));
                }
            }
        };
        let file = Arc::new(File { two_columns, lines });
        self.files.insert(path.to_vec(), file.clone());
        Ok(file)
    }
}

/// A loaded map, the first argument of the `map` converters.
#[derive(Debug)]
pub struct Map {
    pub method: Match,
    pub set: Set,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(method: Match, ignore_case: bool, patterns: &[&str]) -> Set {
        let mut s = Set::new(MatchFlags {
            ignore_case,
            no_dns: true,
        });
        for p in patterns {
            s.add(method, p.as_bytes(), None, 16384, false)
                .expect("pattern");
        }
        s
    }

    fn found(s: &Set, method: Match, value: &str) -> Option<String> {
        let mut value = Data::Str(value.as_bytes().to_vec());
        value.convert(method.expects()).then_some(())?;
        s.find(method, &value)
            .map(|e| String::from_utf8_lossy(&e.key).into_owned())
    }

    #[test]
    fn strings() {
        let m = Match::Beg;
        let s = set(m, false, &["/a", "/a/b", "/"]);
        assert_eq!(found(&s, m, "/a/b/c"), Some("/a/b".to_string()));
        assert_eq!(found(&s, m, "x"), None);
        let s = set(Match::Str, true, &["Abc", "abc"]);
        assert_eq!(found(&s, Match::Str, "ABC"), Some("Abc".to_string()));
        let s = set(Match::Dom, false, &[".example."]);
        assert!(found(&s, Match::Dom, "www.example.com").is_some());
        assert!(found(&s, Match::Dom, "wwwexample.com").is_none());
        let s = set(Match::Dir, false, &["b"]);
        assert!(found(&s, Match::Dir, "/a/b").is_some());
        assert!(found(&s, Match::Dir, "/a.b").is_none());
    }

    #[test]
    fn numbers_and_addresses() {
        let s = set(Match::Int, false, &["1:3", "7", "-2", "10:"]);
        let hits: Vec<&str> = ["-5", "2", "7", "8", "11"]
            .into_iter()
            .filter(|v| found(&s, Match::Int, v).is_some())
            .collect();
        assert_eq!(hits, ["-5", "2", "7", "11"]);
        let s = set(
            Match::Ip,
            false,
            &["10.0.0.0/8", "10.1.0.0/16", "::1", "1.0.0.2/255.0.0.255"],
        );
        assert_eq!(
            found(&s, Match::Ip, "10.1.2.3"),
            Some("10.1.0.0/16".to_string())
        );
        assert_eq!(
            found(&s, Match::Ip, "::ffff:10.9.9.9"),
            Some("10.0.0.0/8".to_string())
        );
        assert_eq!(found(&s, Match::Ip, "::1"), Some("::1".to_string()));
        assert!(found(&s, Match::Ip, "1.5.5.2").is_some());
        assert!(found(&s, Match::Ip, "1.5.5.3").is_none());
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
}
