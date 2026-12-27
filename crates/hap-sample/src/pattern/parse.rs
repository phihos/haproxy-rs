//! Reading one pattern, and its value, for one way of matching.
//! C: pattern.c: pat_parse_*, map.c: map_parse_*

use hap_core::msg;
use std::borrow::Cow;
use std::net::{Ipv4Addr, Ipv6Addr};

use hap_core::ip;
use hap_core::number::{parse_dotted_version, parse_i64, read_i64};

use super::tables::mask6;
use super::{IndexKind, Match, Parser, Resolver, Text};
use crate::regex::Regex;
use crate::sample::{Data, Meth, SmpType};

#[derive(Debug)]
pub(super) enum Shape {
    /// Matches nothing: `found` and `bool` look at no pattern.
    Nothing,
    /// Looked up by the whole string or a prefix.
    Key(Text),
    V4(u8, u32),
    V6(u8, Ipv6Addr),
    /// Looked at one by one: its pattern is kept with the others of the list.
    Listed,
}

#[derive(Debug)]
pub(super) enum Listed {
    Text(Text),
    Range(Option<i64>, Option<i64>),
    Net4(u32, u32),
    Regex(Box<Regex>),
    Meth(Meth),
}

/// The value of an entry as one index reads it: the [`Data`] it gives out,
/// without a copy of its own of a string.
#[derive(Debug)]
pub(super) enum Value {
    Text(Text),
    Sint(i64),
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
}

impl Value {
    /// `data` was read from `text`.
    pub(super) fn new(data: Data, text: &Text) -> Value {
        match data {
            Data::Sint(v) => Value::Sint(v),
            Data::Ipv4(a) => Value::Ipv4(a),
            Data::Ipv6(a) => Value::Ipv6(a),
            // `parse_value` keeps a string as written.
            _ => Value::Text(text.clone()),
        }
    }

    pub(super) fn data(&self) -> Data {
        match self {
            Value::Text(text) => Data::Str(text.to_vec()),
            Value::Sint(v) => Data::Sint(*v),
            Value::Ipv4(a) => Data::Ipv4(*a),
            Value::Ipv6(a) => Data::Ipv6(*a),
        }
    }
}

/// An entry as one index keeps it.
#[derive(Debug)]
pub(super) struct Slot {
    /// The pattern as written.
    pub(super) key: Text,
    pub(super) data: Option<Value>,
    pub(super) shape: Shape,
}

/// An entry ready to be put in one index.
pub(super) struct Parsed {
    pub(super) slot: Slot,
    /// What goes to the list, for [`Shape::Listed`].
    pub(super) listed: Option<Listed>,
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
fn parse_network(key: &[u8], resolve: Resolver<'_>) -> Result<(Shape, Option<Listed>), Vec<u8>> {
    let v4 = |addr: Ipv4Addr, mask: Ipv4Addr| {
        let (addr, mask) = (u32::from(addr), u32::from(mask));
        // A mask of contiguous ones is indexed.
        if mask.count_ones() == mask.leading_ones() {
            (Shape::V4(mask.leading_ones() as u8, addr & mask), None)
        } else {
            (Shape::Listed, Some(Listed::Net4(addr, mask)))
        }
    };
    let literal = ip::parse_net4(key, |_: &[u8]| -> Option<Ipv4Addr> { None });
    if let Some((addr, mask)) = literal {
        Ok(v4(addr, mask))
    } else if let Some((addr, len)) = ip::parse_net6(key) {
        let net = Ipv6Addr::from(u128::from(addr) & mask6(len));
        Ok((Shape::V6(len, net), None))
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
    pub(super) fn fold<'t>(&self, text: &'t [u8]) -> Cow<'t, [u8]> {
        if self.flags.ignore_case && text.iter().any(u8::is_ascii_uppercase) {
            Cow::Owned(text.to_ascii_lowercase())
        } else {
            Cow::Borrowed(text)
        }
    }

    /// Reads a pattern and its value for this kind of index.
    pub(super) fn parse(
        &self,
        key: &Text,
        value: Option<&Text>,
        parser: Parser<'_>,
    ) -> Result<Parsed, Vec<u8>> {
        let data = match (self.values, value) {
            // A string is taken as written, without a copy to look at.
            (Some(output @ (SmpType::Sint | SmpType::Addr)), Some(value)) => {
                Some(Value::new(parse_value(value, output)?, value))
            }
            (Some(_), Some(value)) => Some(Value::Text(value.clone())),
            _ => None,
        };
        let list = |pattern| (Shape::Listed, Some(pattern));
        let (shape, listed) = match self.method {
            Match::Found | Match::Bool => (Shape::Nothing, None),
            Match::Int if self.flags.versions => list(parse_versions(key)?),
            Match::Int | Match::Len => list(parse_range(key)?),
            Match::Str | Match::Beg if key.len() < MAX_INDEXED => {
                let folded = match self.fold(key) {
                    Cow::Borrowed(_) => key.clone(),
                    Cow::Owned(folded) => folded.into(),
                };
                (Shape::Key(folded), None)
            }
            Match::Str | Match::Beg | Match::Sub | Match::Dir | Match::Dom | Match::End => {
                list(Listed::Text(key.clone()))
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
                list(Listed::Text(bytes.into()))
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
                        key.to_vec()
                    ));
                }
                list(Listed::Regex(Box::new(regex)))
            }
            Match::Meth => list(Listed::Meth(Meth::new(key))),
            Match::Ip if self.flags.no_dns => parse_network(key, &|_| None)?,
            Match::Ip => parse_network(key, parser.resolve)?,
        };
        Ok(Parsed {
            slot: Slot {
                key: key.clone(),
                data,
                shape,
            },
            listed,
        })
    }
}
