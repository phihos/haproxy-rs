//! Reading one pattern, and its value, for one way of matching.
//! C: pattern.c: pat_parse_*, map.c: map_parse_*

use hap_core::msg;
use std::net::Ipv4Addr;
use std::sync::Arc;

use hap_core::ip;
use hap_core::number::{parse_dotted_version, parse_i64, read_i64};

use super::tables::mask6;
use super::{Entry, IndexKind, Match, Parser, Resolver};
use crate::regex::Regex;
use crate::sample::{Data, Meth, SmpType};

#[derive(Debug)]
pub(super) enum Shape {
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
pub(super) enum Listed {
    Text(Vec<u8>),
    Range(Option<i64>, Option<i64>),
    Net4(u32, u32),
    Regex(Regex),
    Meth(Meth),
}

/// An entry ready to be put in one index.
pub(super) struct Parsed {
    pub(super) entry: Arc<Entry>,
    pub(super) shape: Shape,
}

/// Longer strings are not indexed.
const MAX_INDEXED: usize = 4095;

/// `pat_parse_int()`: a number or a range `a:b`, `a-b`, `:b`, `a:`.
fn parse_range(text: &[u8]) -> Result<Listed, Vec<u8>> {
    let invalid = || msg!("'{}' is not a valid number range", text);
    if text.is_empty() {
        return Err(invalid());
    }
    let Some(at) = text.iter().position(|&c| c == b':' || c == b'-') else {
        let v = parse_i64(text).ok_or_else(|| msg!("'{}' is not a number", text))?;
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

/// `pat_parse_dotted_ver()`: a version such as `3.1` or a range of them, as a
/// range of integers.
fn parse_versions(text: &[u8]) -> Result<Listed, Vec<u8>> {
    let range = || msg!("'{}' is not a valid dotted number range", text);
    let version = |t: &[u8]| parse_dotted_version(t).ok_or_else(range);
    let Some(at) = text.iter().position(|&c| c == b':' || c == b'-') else {
        let v =
            parse_dotted_version(text).ok_or_else(|| msg!("'{}' is not a dotted number", text))?;
        return Ok(Listed::Range(Some(v), Some(v)));
    };
    let (low, high) = (&text[..at], &text[at + 1..]);
    if low.is_empty() && !high.is_empty() {
        return Ok(Listed::Range(None, Some(version(high)?)));
    }
    if high.is_empty() {
        return Ok(Listed::Range(Some(version(low)?), None));
    }
    let (low, high) = (version(low)?, version(high)?);
    if low > high {
        return Err(range());
    }
    Ok(Listed::Range(Some(low), Some(high)))
}

/// `pat_parse_ip()`: an address or network of either family, else a name.
fn parse_network(key: &[u8], resolve: Resolver<'_>) -> Result<Shape, Vec<u8>> {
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
        Err(msg!("'{}' is not a valid IPv4 or IPv6 address", key))
    }
}

/// The value of a map entry as the output type needs it.
pub(super) fn parse_value(text: &[u8], output: SmpType) -> Result<Data, Vec<u8>> {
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
    data.ok_or_else(|| msg!("unable to parse '{}'", text))
}

impl IndexKind {
    pub(super) fn fold(&self, text: &[u8]) -> Vec<u8> {
        if self.flags.ignore_case {
            text.to_ascii_lowercase()
        } else {
            text.to_vec()
        }
    }

    /// Reads a pattern and its value for this kind of index.
    pub(super) fn parse(
        &self,
        key: &[u8],
        value: Option<&[u8]>,
        parser: Parser<'_>,
    ) -> Result<Parsed, Vec<u8>> {
        let data = match (self.values, value) {
            (Some(output), Some(value)) => Some(parse_value(value, output)?),
            _ => None,
        };
        let shape = match self.method {
            Match::Found | Match::Bool => Shape::Nothing,
            Match::Int if self.flags.versions => Shape::Listed(parse_versions(key)?),
            Match::Int | Match::Len => Shape::Listed(parse_range(key)?),
            Match::Str | Match::Beg if key.len() < MAX_INDEXED => Shape::Key(self.fold(key)),
            Match::Str | Match::Beg | Match::Sub | Match::Dir | Match::Dom | Match::End => {
                Shape::Listed(Listed::Text(key.to_vec()))
            }
            Match::Bin => {
                let bytes = hap_core::text::parse_binary(key)?;
                if bytes.len() > parser.bufsize {
                    return Err(msg!(
                        "no space available in the buffer. expect {}, provides {}",
                        bytes.len(),
                        parser.bufsize
                    ));
                }
                Shape::Listed(Listed::Text(bytes))
            }
            Match::Reg | Match::Regm => {
                let regex = if self.method == Match::Reg {
                    Regex::without_captures(key, self.flags.ignore_case)?
                } else {
                    Regex::new(key, self.flags.ignore_case)?
                };
                if regex.unrunnable() && !parser.deferred {
                    return Err(msg!(
                        "regex '{}' is not served yet by this implementation",
                        key
                    ));
                }
                Shape::Listed(Listed::Regex(regex))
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
