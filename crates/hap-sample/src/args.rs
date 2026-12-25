//! Argument lists of fetches and converters, such as `(1,",")`.
//! C: arg.c

use crate::regex::Regex;
use crate::vars::VarDesc;
use hap_core::ip;
use hap_core::msg;
use hap_core::number::read_i64;
use hap_core::units;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

/// The type an argument is declared with (`ARGT_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArgType {
    Sint,
    Str,
    Ipv4,
    Mask4,
    Mask6,
    Ipv6,
    Time,
    Size,
    /// A regular expression, compiled when the proxy is finished.
    Reg,
    /// The name of a frontend, looked up when everything is read, as are the
    /// other names below.
    Fe,
    Be,
    Tab,
    Srv,
    Usr,
    /// An identifier somebody else gives a meaning.
    Id,
    /// A protocol buffers field number, such as `1.2`.
    PbufFnum,
}

impl ArgType {
    pub(crate) fn name(self) -> &'static str {
        match self {
            ArgType::Sint => "integer",
            ArgType::Str => "string",
            ArgType::Ipv4 => "IPv4 address",
            ArgType::Mask4 => "IPv4 mask",
            ArgType::Ipv6 => "IPv6 address",
            ArgType::Mask6 => "IPv6 mask",
            ArgType::Time => "delay",
            ArgType::Size => "size",
            ArgType::Reg => "regex",
            ArgType::Fe => "frontend",
            ArgType::Be => "backend",
            ArgType::Tab => "table",
            ArgType::Srv => "server",
            ArgType::Usr => "user list",
            ArgType::Id => "identifier",
            ArgType::PbufFnum => "Protocol buffers field number",
        }
    }

    /// Whether the argument is a name to be resolved later. Such a name may be
    /// empty.
    pub(crate) fn is_name(self) -> bool {
        matches!(
            self,
            ArgType::Fe | ArgType::Be | ArgType::Tab | ArgType::Srv | ArgType::Usr | ArgType::Id
        )
    }
}

/// What a keyword accepts: the types of its arguments, the first `min` of which
/// are mandatory.
#[derive(Debug, Clone, Copy)]
pub struct Spec {
    pub min: usize,
    pub types: &'static [ArgType],
}

/// A keyword without arguments.
pub const NONE: Spec = Spec { min: 0, types: &[] };

/// A parsed argument, or what a keyword's check made of it.
#[derive(Debug, Clone, Default)]
pub enum Arg {
    /// An optional argument that was left empty where the type has no value.
    #[default]
    Empty,
    Sint(i64),
    Str(Vec<u8>),
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
    Var(VarDesc),
    Regex(Arc<Regex>),
    /// The text of a regex not compiled yet.
    RegexSource(Vec<u8>),
    Map(Arc<crate::pattern::Map>),
    Acls(Arc<crate::acl::Condition>),
    /// The field numbers of `protobuf` and `ungrpc`.
    Fields(Arc<[u32]>),
    /// The table of the `tr` converter.
    Table(Arc<[u8; 256]>),
}

/// Access to a list by position, with what C finds in the zeroed slots after it.
pub trait Args {
    fn str_at(&self, at: usize) -> Option<&[u8]>;
    fn sint_at(&self, at: usize) -> Option<i64>;
}

impl Args for [Arg] {
    fn str_at(&self, at: usize) -> Option<&[u8]> {
        match self.get(at) {
            Some(Arg::Str(s)) => Some(s),
            _ => None,
        }
    }

    fn sint_at(&self, at: usize) -> Option<i64> {
        match self.get(at) {
            Some(Arg::Sint(v)) => Some(*v),
            _ => None,
        }
    }
}

/// A list as parsed.
#[derive(Debug)]
pub struct Parsed {
    pub args: Vec<Arg>,
    /// Number of arguments, as C returns it.
    pub count: usize,
    /// Bytes consumed.
    pub end: usize,
    /// Whether C allocates a list, which is when a fetch's check runs.
    pub allocated: bool,
}

/// Why a list was rejected.
#[derive(Debug)]
pub struct ArgError {
    pub message: Vec<u8>,
    /// Number of the arguments accepted before the fault.
    pub at_arg: usize,
    /// Those arguments: C has queued the names among them to be looked up
    /// already.
    pub accepted: Vec<Arg>,
}

/// `parse_dotted_uints()`: numbers separated by dots, as far as a NUL.
fn dotted_uints(text: &[u8]) -> Option<Vec<u32>> {
    let text = text.split(|&c| c == 0).next().unwrap_or_default();
    let mut out = Vec::new();
    let mut at = 0;
    while at < text.len() {
        let mut value = 0u32;
        while let Some(d) = text.get(at).filter(|c| c.is_ascii_digit()) {
            value = value.wrapping_mul(10).wrapping_add(u32::from(d - b'0'));
            at += 1;
        }
        match text.get(at) {
            None => {}
            Some(b'.') if at + 1 < text.len() => at += 1,
            Some(_) => return None,
        }
        out.push(value);
    }
    Some(out)
}

/// Parses the arguments `spec` describes from `input`, which starts right after
/// the keyword (`make_arg_list`). `max_len` is `tune.bufsize`.
///
/// `warnings` takes what C prints by itself while it parses, which is the
/// case for a time with more after its unit.
pub fn parse(
    input: &[u8],
    spec: Spec,
    max_len: usize,
    warnings: &mut Vec<Vec<u8>>,
) -> Result<Parsed, ArgError> {
    let at = |i: usize| input.get(i).copied().unwrap_or(0);
    let parens = at(0) == b'(';
    let mut pos = usize::from(parens);
    let mut out = Parsed {
        args: Vec::new(),
        count: 0,
        end: 0,
        allocated: false,
    };
    let nbarg = spec.types.len();
    let max_len = max_len.saturating_sub(1);

    if nbarg > 0 && (parens || spec.min > 0) {
        out.allocated = true;
        while out.count < nbarg {
            let kind = spec.types[out.count];
            let mut word = Vec::new();
            let (mut single, mut double) = (false, false);
            while parens && at(pos) != 0 && word.len() < max_len {
                let c = at(pos);
                if c == b'"' && !single {
                    double = !double;
                    pos += 1;
                } else if c == b'\'' && !double {
                    single = !single;
                    pos += 1;
                } else if c == b'\\' && !single {
                    let next = at(pos + 1);
                    if next == 0 {
                        return Err(ArgError {
                            message: msg!(
                                "failed to parse '{}' after '{}' as type '{}' at position {}",
                                input.get(pos..).unwrap_or_default(),
                                &word,
                                kind.name(),
                                out.count + 1
                            ),
                            at_arg: out.count,
                            accepted: out.args,
                        });
                    }
                    let (byte, used) = match next {
                        b'\\' | b' ' | b'"' | b'\'' => (next, 2),
                        b'r' => (b'\r', 2),
                        b'n' => (b'\n', 2),
                        b't' => (b'\t', 2),
                        _ => (b'\\', 1),
                    };
                    word.push(byte);
                    pos += used;
                } else {
                    if !single && !double && (c == b',' || c == b')') {
                        break;
                    }
                    word.push(c);
                    pos += 1;
                }
            }
            if parens && !matches!(at(pos), 0 | b',' | b')') {
                return Err(ArgError {
                    message: msg!(
                        "too small buffer size to store decoded argument {}, increase bufsize ?",
                        out.count + 1
                    ),
                    at_arg: out.count,
                    accepted: out.args,
                });
            }

            let empty = word.is_empty();
            if empty && !kind.is_name() && !matches!(kind, ArgType::Str | ArgType::Reg) {
                // The slot already has its type, with a zero value.
                if out.count > 0 {
                    out.args.push(match kind {
                        ArgType::Sint => Arg::Sint(0),
                        ArgType::Ipv6 => Arg::Ipv6(Ipv6Addr::UNSPECIFIED),
                        _ => Arg::Empty,
                    });
                } else {
                    out.allocated = false;
                }
                if out.count >= spec.min {
                    break;
                }
                return Err(ArgError {
                    message: msg!(
                        "expected type '{}' at position {}, but got nothing",
                        kind.name(),
                        out.count + 1
                    ),
                    at_arg: out.count,
                    accepted: out.args,
                });
            }

            // What C parses stops at a NUL.
            let value = match kind {
                ArgType::Str
                | ArgType::Fe
                | ArgType::Be
                | ArgType::Tab
                | ArgType::Srv
                | ArgType::Usr
                | ArgType::Id => Some(Arg::Str(word.clone())),
                ArgType::PbufFnum => dotted_uints(&word).map(|v| Arg::Fields(v.into())),
                ArgType::Reg => Some(Arg::RegexSource(word.clone())),
                ArgType::Sint => {
                    let (v, used) = read_i64(&word);
                    (used >= word.len()).then_some(Arg::Sint(v))
                }
                ArgType::Ipv4 => ip::parse_ipv4(&word).map(Arg::Ipv4),
                ArgType::Mask4 => ip::parse_mask4(&word).map(Arg::Ipv4),
                ArgType::Ipv6 => ip::parse_ipv6(&word).map(Arg::Ipv6),
                ArgType::Mask6 => ip::parse_mask6(&word).map(Arg::Ipv6),
                ArgType::Time => units::parse_time(&word, units::TimeUnit::Millis)
                    .value(|w| warnings.push(w))
                    .ok()
                    .map(|v| Arg::Sint(i64::from(v))),
                ArgType::Size => units::parse_size_u32(&word)
                    .ok()
                    .map(|v| Arg::Sint(i64::from(v))),
            };
            let Some(value) = value else {
                return Err(ArgError {
                    message: msg!(
                        "failed to parse '{}' as type '{}' at position {}",
                        &word,
                        kind.name(),
                        out.count + 1
                    ),
                    at_arg: out.count,
                    accepted: out.args,
                });
            };
            out.args.push(value);
            out.count += 1;
            if !parens || at(pos) == 0 || at(pos) == b')' || out.count >= nbarg {
                break;
            }
            // skip the comma
            pos += 1;
        }
    }

    if out.count < spec.min {
        let kind = spec
            .types
            .get(out.count)
            .map_or("end of arguments", |k| k.name());
        return Err(ArgError {
            message: msg!(
                "missing arguments (got {}/{}), type '{}' expected",
                out.count,
                spec.min,
                kind
            ),
            at_arg: out.count,
            accepted: out.args,
        });
    }
    if parens {
        if at(pos) == b')' {
            pos += 1;
        } else {
            let rest = input.get(pos..).unwrap_or_default();
            let message = if rest.is_empty() {
                "expected ')'".into()
            } else {
                msg!("expected ')' before '{}'", rest)
            };
            let at_arg = if out.count > 1 {
                out.count - 1
            } else {
                out.count
            };
            return Err(ArgError {
                message,
                at_arg,
                accepted: out.args,
            });
        }
    }
    out.end = pos;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const INT_STR: Spec = Spec {
        min: 1,
        types: &[ArgType::Sint, ArgType::Str, ArgType::Sint],
    };

    fn error(input: &str, spec: Spec) -> String {
        let message = parse(input.as_bytes(), spec, 16384, &mut Vec::new())
            .expect_err("accepted")
            .message;
        String::from_utf8(message).expect("text")
    }

    #[test]
    fn lists() {
        // a backslash does not protect the parenthesis
        let p = parse(br#"(1,"a,b"\)',',x"#, INT_STR, 16384, &mut Vec::new()).expect("list");
        assert_eq!(p.args.str_at(1), Some(&b"a,b\\"[..]));
        let p = parse(br#"(-2,a\,7)x"#, INT_STR, 16384, &mut Vec::new()).expect("list");
        assert_eq!(p.count, 3);
        assert_eq!(p.args.str_at(1), Some(&b"a\\"[..]));
        assert_eq!(
            error("(a)", INT_STR),
            "failed to parse 'a' as type 'integer' at position 1"
        );
        assert_eq!(
            error("", INT_STR),
            "expected type 'integer' at position 1, but got nothing"
        );
        assert_eq!(error("(1", INT_STR), "expected ')'");
        assert_eq!(error("(x)", NONE), "expected ')' before 'x)'");
        let p = parse(b"(1,a,)", INT_STR, 16384, &mut Vec::new()).expect("empty last");
        assert_eq!((p.count, p.args.sint_at(2)), (2, Some(0)));
    }
}
