//! Sample values, their types and the casts between them.
//! C: sample-t.h, sample.c: c_* and sample_casts

use hap_core::ip;
use hap_core::number::read_i64;
use hap_http::message::HeaderPos;
use hap_http::method::Method;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

/// The sample types, in the order of `SMP_T_*`. `Any`, `Same` and `Addr` are
/// only used to declare keywords; no value has them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmpType {
    Any,
    Same,
    Bool,
    Sint,
    Addr,
    Ipv4,
    Ipv6,
    Str,
    Bin,
    Meth,
}

impl SmpType {
    /// The name used in messages (`smp_to_type`).
    pub fn name(self) -> &'static str {
        match self {
            SmpType::Any => "any",
            SmpType::Same => "same",
            SmpType::Bool => "bool",
            SmpType::Sint => "sint",
            SmpType::Addr => "addr",
            SmpType::Ipv4 => "ipv4",
            SmpType::Ipv6 => "ipv6",
            SmpType::Str => "str",
            SmpType::Bin => "bin",
            SmpType::Meth => "meth",
        }
    }

    /// How a value of this type turns into one of type `to` (`sample_casts`).
    pub fn cast_to(self, to: SmpType) -> Cast {
        use Cast::{Convert, No, Same};
        use SmpType as T;
        match (self, to) {
            (T::Same, _) | (_, T::Same) => No,
            (_, T::Any) => Same,
            // only reached by types that are never emitted
            (T::Any, _) => Convert,
            (T::Bool, T::Bool | T::Sint) => Same,
            (T::Bool, T::Str | T::Bin) => Convert,
            (T::Sint, T::Bool | T::Sint) => Same,
            (T::Sint, T::Addr | T::Ipv4 | T::Ipv6 | T::Str | T::Bin) => Convert,
            (T::Addr, T::Addr | T::Ipv4 | T::Ipv6 | T::Str | T::Bin) => Convert,
            (T::Ipv4, T::Addr | T::Ipv4) => Same,
            (T::Ipv4, T::Sint | T::Ipv6 | T::Str | T::Bin) => Convert,
            (T::Ipv6, T::Addr | T::Ipv6) => Same,
            (T::Ipv6, T::Ipv4 | T::Str | T::Bin) => Convert,
            (T::Str, T::Str | T::Bin) => Same,
            (T::Str, T::Bool | T::Sint | T::Addr | T::Ipv4 | T::Ipv6 | T::Meth) => Convert,
            (T::Bin, T::Bin) => Same,
            (T::Bin, T::Str | T::Meth) => Convert,
            (T::Meth, T::Meth) => Same,
            (T::Meth, T::Str | T::Bin) => Convert,
            _ => No,
        }
    }
}

/// Whether and how a cast is done: not possible, nothing to do (the value keeps
/// its type, `c_none`), or a conversion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cast {
    No,
    Same,
    Convert,
}

/// A request method: a known one, or `Method::Other` with its text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Meth {
    pub method: Method,
    /// Only kept for unknown methods.
    pub other: Vec<u8>,
}

impl Meth {
    pub fn new(name: &[u8]) -> Meth {
        let method = Method::from_bytes(name);
        let other = if method == Method::Other {
            name.to_vec()
        } else {
            Vec::new()
        };
        Meth { method, other }
    }

    pub fn name(&self) -> &[u8] {
        match self.method.name() {
            Some(name) => name.as_bytes(),
            None => &self.other,
        }
    }
}

/// A typed value. A boolean holds an integer because arithmetic converters keep
/// the type of their input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Data {
    Bool(i64),
    Sint(i64),
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
    Str(Vec<u8>),
    Bin(Vec<u8>),
    Meth(Meth),
}

impl Default for Data {
    fn default() -> Self {
        Data::Sint(0)
    }
}

impl Data {
    pub fn kind(&self) -> SmpType {
        match self {
            Data::Bool(_) => SmpType::Bool,
            Data::Sint(_) => SmpType::Sint,
            Data::Ipv4(_) => SmpType::Ipv4,
            Data::Ipv6(_) => SmpType::Ipv6,
            Data::Str(_) => SmpType::Str,
            Data::Bin(_) => SmpType::Bin,
            Data::Meth(_) => SmpType::Meth,
        }
    }

    /// The integer of a boolean or an integer, 0 otherwise.
    pub fn sint(&self) -> i64 {
        match self {
            Data::Bool(v) | Data::Sint(v) => *v,
            _ => 0,
        }
    }

    /// The bytes of a string or a binary block, empty otherwise.
    pub fn bytes(&self) -> &[u8] {
        match self {
            Data::Str(b) | Data::Bin(b) => b,
            _ => &[],
        }
    }

    /// Takes the bytes out of a string or a binary block.
    pub fn take_bytes(&mut self) -> Vec<u8> {
        match self {
            Data::Str(b) | Data::Bin(b) => std::mem::take(b),
            _ => Vec::new(),
        }
    }

    /// The bytes of a string or binary block, to edit in place.
    pub fn bytes_mut(&mut self) -> Option<&mut Vec<u8>> {
        match self {
            Data::Str(b) | Data::Bin(b) => Some(b),
            _ => None,
        }
    }

    /// Converts the value to type `to`. Returns false if that is not possible,
    /// and leaves the value alone then.
    pub fn convert(&mut self, to: SmpType) -> bool {
        match self.kind().cast_to(to) {
            Cast::No => return false,
            Cast::Same => return true,
            Cast::Convert => {}
        }
        let new = match (&mut *self, to) {
            (Data::Bool(v) | Data::Sint(v), SmpType::Str) => Data::Str(v.to_string().into_bytes()),
            (Data::Bool(v), SmpType::Bin) => Data::Bin(u64::from(*v != 0).to_be_bytes().to_vec()),
            (Data::Sint(v), SmpType::Bin) => Data::Bin(v.to_be_bytes().to_vec()),
            (Data::Sint(v), SmpType::Addr | SmpType::Ipv4) => Data::Ipv4(Ipv4Addr::from(*v as u32)),
            (Data::Sint(v), SmpType::Ipv6) => Data::Ipv6(ip::to_mapped6(Ipv4Addr::from(*v as u32))),
            (Data::Ipv4(a), SmpType::Sint) => Data::Sint(i64::from(u32::from(*a))),
            (Data::Ipv4(a), SmpType::Ipv6) => Data::Ipv6(ip::to_mapped6(*a)),
            (Data::Ipv4(a), SmpType::Str) => Data::Str(ip::format_ip((*a).into()).into_bytes()),
            (Data::Ipv4(a), SmpType::Bin) => Data::Bin(a.octets().to_vec()),
            (Data::Ipv6(a), SmpType::Ipv4) => match ip::embedded_ipv4(*a) {
                Some(a) => Data::Ipv4(a),
                None => return false,
            },
            (Data::Ipv6(a), SmpType::Str) => Data::Str(ip::format_ip((*a).into()).into_bytes()),
            (Data::Ipv6(a), SmpType::Bin) => Data::Bin(a.octets().to_vec()),
            (Data::Str(s), SmpType::Bool | SmpType::Sint) => {
                if s.is_empty() {
                    return false;
                }
                Data::Sint(read_i64(s).0)
            }
            (Data::Str(s), SmpType::Addr | SmpType::Ipv4 | SmpType::Ipv6) => {
                let v4 = || whole_ipv4(s).map(Data::Ipv4);
                let v6 = || short_ipv6(s).map(Data::Ipv6);
                let found = match to {
                    SmpType::Ipv4 => v4(),
                    SmpType::Ipv6 => v6(),
                    _ => v4().or_else(v6),
                };
                match found {
                    Some(d) => d,
                    None => return false,
                }
            }
            (Data::Str(s), SmpType::Meth) => Data::Meth(Meth::new(s)),
            (Data::Bin(b), SmpType::Str) => {
                // C: c_bin2str: a NUL ends the string.
                let mut b = std::mem::take(b);
                if let Some(nul) = b.iter().position(|&c| c == 0) {
                    b.truncate(nul);
                }
                Data::Str(b)
            }
            (Data::Bin(b), SmpType::Meth) => Data::Meth(Meth::new(b)),
            (Data::Meth(m), SmpType::Str | SmpType::Bin) => Data::Str(m.name().to_vec()),
            _ => return false,
        };
        *self = new;
        true
    }
}

/// `buf2ip()` as the casts use it: the whole text must be the address, except
/// that C stops at the first other character and reports the bytes read, which
/// is then not zero.
fn whole_ipv4(text: &[u8]) -> Option<Ipv4Addr> {
    ip::parse_ipv4_prefix(text).map(|(a, _)| a)
}

/// `buf2ip6()`: longer texts than any address are refused, and `inet_pton`
/// stops at a NUL.
fn short_ipv6(text: &[u8]) -> Option<Ipv6Addr> {
    if text.len() > 46 {
        return None;
    }
    let end = text.iter().position(|&c| c == 0).unwrap_or(text.len());
    ip::parse_ipv6(&text[..end])
}

/// Flags of a sample (`SMP_F_*`).
pub mod flag {
    /// Other occurrences might exist.
    pub const NOT_LAST: u32 = 1 << 0;
    /// The result might still change, or appear.
    pub const MAY_CHANGE: u32 = 1 << 1;
    pub const VOL_TEST: u32 = 1 << 2;
    pub const VOL_1ST: u32 = 1 << 3;
    pub const VOL_HDR: u32 = 1 << 4;
    pub const VOL_TXN: u32 = 1 << 5;
    pub const VOL_SESS: u32 = 1 << 6;
    /// The text is a constant of the configuration or of the message, which
    /// some converters treat differently.
    pub const CONST: u32 = 1 << 7;
    /// Every `VOL_*` flag.
    pub const VOLATILE: u32 = VOL_TEST | VOL_1ST | VOL_HDR | VOL_TXN | VOL_SESS;
}

/// Fetch options (`SMP_OPT_*`).
pub mod opt {
    pub const DIR_REQ: u32 = 0;
    pub const DIR_RES: u32 = 1;
    pub const DIR: u32 = 1;
    /// The content will not change anymore.
    pub const FINAL: u32 = 2;
    /// The caller walks over all occurrences.
    pub const ITERATE: u32 = 4;
}

/// Where a fetch that returns several occurrences stopped.
#[derive(Debug, Clone, Default)]
pub enum Cursor {
    #[default]
    None,
    Header(HeaderPos),
    /// Offset in the request target.
    Offset(usize),
    /// Offset in the body, with a joined copy of it if it came in pieces.
    Body {
        copy: Option<Arc<Vec<u8>>>,
        at: usize,
    },
    /// A header holding cookies and how far it has been read.
    Cookie {
        header: HeaderPos,
        at: usize,
    },
}

/// A value being fetched and converted.
#[derive(Debug, Clone, Default)]
pub struct Sample {
    pub flags: u32,
    pub opt: u32,
    pub data: Data,
    pub cursor: Cursor,
}

impl Sample {
    pub fn new(opt: u32) -> Sample {
        Sample {
            opt,
            ..Sample::default()
        }
    }

    /// Sets a string value.
    pub fn set_str(&mut self, text: impl Into<Vec<u8>>) {
        self.data = Data::Str(text.into());
    }

    pub fn set_sint(&mut self, value: i64) {
        self.data = Data::Sint(value);
    }

    pub fn set_bool(&mut self, value: bool) {
        self.data = Data::Bool(i64::from(value));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn casts() {
        let mut d = Data::Bin(b"ab\0cd".to_vec());
        assert!(d.convert(SmpType::Str));
        assert_eq!(d, Data::Str(b"ab".to_vec()));
        let mut d = Data::Str(b"-12abc".to_vec());
        assert!(d.convert(SmpType::Sint));
        assert_eq!(d, Data::Sint(-12));
        let mut d = Data::Str(Vec::new());
        assert!(!d.convert(SmpType::Sint));
        let mut d = Data::Bool(1);
        assert!(d.convert(SmpType::Sint));
        assert_eq!(d, Data::Bool(1));
        assert!(!d.convert(SmpType::Ipv4));
        let mut d = Data::Sint(-1);
        assert!(d.convert(SmpType::Addr));
        assert_eq!(d, Data::Ipv4(Ipv4Addr::BROADCAST));
    }
}
