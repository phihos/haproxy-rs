//! The `Forwarded` header of RFC 7239: its syntax, which `option forwarded`
//! reads too, and the `rfc7239_*` converters.
//! C: http_ext.c

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::args::{Arg, ArgType as A, Args, NONE, Spec};
use crate::context::Context;
use crate::registry::{Conv, new_conv as conv, spec};
use crate::sample::{Data, Sample, SmpType as T, flag};
use hap_core::ip::format_ip;

/// A node name as `for` and `by` take it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Name<'a> {
    Ip4(Ipv4Addr),
    Ip6(Ipv6Addr),
    Unknown,
    /// What follows the `_`.
    Obfuscated(&'a [u8]),
}

/// The port of a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Port<'a> {
    Number(u16),
    /// What follows the `_`.
    Obfuscated(&'a [u8]),
}

/// What is left of `text` after the leading bytes `wanted` accepts.
fn skip(text: &[u8], wanted: impl Fn(u8) -> bool) -> &[u8] {
    let end = text.iter().position(|&c| !wanted(c));
    &text[end.unwrap_or(text.len())..]
}

/// A port from 1 to 65535 (`http_7239_extract_port`).
fn port(text: &[u8]) -> Option<(u16, &[u8])> {
    let rest = skip(text, |c| c.is_ascii_digit());
    let mut value = 0u16;
    for &digit in &text[..text.len() - rest.len()] {
        value = value
            .checked_mul(10)?
            .checked_add(u16::from(digit - b'0'))?;
    }
    (value != 0).then_some((value, rest))
}

/// The characters after the `_` of an obfuscated name or port, at least one,
/// and what follows them (`http_7239_extract_obfs`).
pub fn obfuscated(text: &[u8]) -> Option<(&[u8], &[u8])> {
    let rest = skip(text, |c| c.is_ascii_alphanumeric() || b"._-".contains(&c));
    let found = &text[..text.len() - rest.len()];
    (!found.is_empty()).then_some((found, rest))
}

/// `[address]`, `text` being at the bracket (`http_7239_extract_ipv6`).
fn bracketed(text: &[u8]) -> Option<(Ipv6Addr, &[u8])> {
    let text = text.get(1..)?;
    let end = text
        .iter()
        .take(45)
        .position(|&c| !(c.is_ascii_alphanumeric() || c == b':'))?;
    if text[end] != b']' {
        return None;
    }
    let address = std::str::from_utf8(&text[..end]).ok()?.parse().ok()?;
    Some((address, &text[end + 1..]))
}

/// `http_7239_extract_nodename()`
pub fn nodename(text: &[u8], quoted: bool) -> Option<(Name<'_>, &[u8])> {
    match *text.first()? {
        b'_' => {
            let (name, rest) = obfuscated(&text[1..])?;
            Some((Name::Obfuscated(name), rest))
        }
        b'u' => Some((Name::Unknown, text.strip_prefix(b"unknown")?)),
        b'[' if quoted => bracketed(text).map(|(ip, rest)| (Name::Ip6(ip), rest)),
        _ => {
            let end = text
                .iter()
                .take(15)
                .position(|&c| !(c.is_ascii_digit() || c == b'.'))
                .unwrap_or(text.len().min(15));
            let address = std::str::from_utf8(&text[..end]).ok()?.parse().ok()?;
            Some((Name::Ip4(address), &text[end..]))
        }
    }
}

/// `http_7239_extract_nodeport()`
pub fn nodeport(text: &[u8]) -> Option<(Port<'_>, &[u8])> {
    match text.first() {
        Some(b'_') => obfuscated(&text[1..]).map(|(p, rest)| (Port::Obfuscated(p), rest)),
        _ => port(text).map(|(p, rest)| (Port::Number(p), rest)),
    }
}

/// A node: its name, its port, which only a quoted one may have, and what
/// follows (`http_7239_extract_node`).
type Node<'a> = (Name<'a>, Option<Port<'a>>, &'a [u8]);

fn node(text: &[u8], quoted: bool) -> Option<Node<'_>> {
    let (name, rest) = nodename(text, quoted)?;
    match rest.strip_prefix(b":") {
        None => Some((name, None, rest)),
        Some(rest) if quoted => {
            let (port, rest) = nodeport(rest)?;
            Some((name, Some(port), rest))
        }
        Some(_) => None,
    }
}

/// An address or a name of letters, digits and dots, with a port if quoted;
/// what follows it (`http_7239_extract_host`).
pub fn host(text: &[u8], quoted: bool) -> Option<&[u8]> {
    if text.is_empty() {
        return None;
    }
    let rest = if quoted && text[0] == b'[' {
        bracketed(text)?.1
    } else {
        skip(text, |c| c.is_ascii_alphanumeric() || c == b'.')
    };
    match rest.strip_prefix(b":") {
        None => Some(rest),
        Some(rest) if quoted => port(rest).map(|(_, rest)| rest),
        Some(_) => None,
    }
}

/// The parameters of a header value, as they were written but unquoted.
#[derive(Debug, Default)]
pub struct Parameters<'a> {
    pub for_node: Option<&'a [u8]>,
    pub by: Option<&'a [u8]>,
    pub host: Option<&'a [u8]>,
    /// `http` or `https`.
    pub proto: Option<&'static str>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Key {
    For,
    By,
    Host,
    Proto,
}

const KEYS: [(&[u8], Key); 4] = [
    (b"for=", Key::For),
    (b"by=", Key::By),
    (b"host=", Key::Host),
    (b"proto=", Key::Proto),
];

/// The parameters of `value`, if `http_validate_7239_header` accepts it.
pub fn parse(value: &[u8]) -> Option<Parameters<'_>> {
    let mut found = Parameters::default();
    let mut text = value;
    let mut first = true;
    let mut quoted = false;
    while !text.is_empty()
        && (found.for_node.is_none()
            || found.by.is_none()
            || found.host.is_none()
            || found.proto.is_none())
    {
        if !std::mem::take(&mut first) {
            text = text.strip_prefix(b";")?;
        }
        let &(name, key) = KEYS.iter().find(|(name, key)| {
            let seen = match key {
                Key::For => found.for_node.is_some(),
                Key::By => found.by.is_some(),
                Key::Host => found.host.is_some(),
                Key::Proto => found.proto.is_some(),
            };
            !seen && text.len() > name.len() && text.starts_with(name)
        })?;
        text = &text[name.len()..];
        // The protocol cannot be quoted.
        if key != Key::Proto
            && let Some(rest) = text.strip_prefix(b"\"")
        {
            (quoted, text) = (true, rest);
        }
        let start = text;
        text = match key {
            Key::For | Key::By => node(text, quoted)?.2,
            Key::Host => host(text, quoted)?,
            Key::Proto => {
                let rest = text.strip_prefix(b"http")?;
                let secure = rest.strip_prefix(b"s");
                found.proto = Some(if secure.is_some() { "https" } else { "http" });
                secure.unwrap_or(rest)
            }
        };
        let raw = &start[..start.len() - text.len()];
        match key {
            Key::For => found.for_node = Some(raw),
            Key::By => found.by = Some(raw),
            Key::Host => found.host = Some(raw),
            Key::Proto => {}
        }
        if std::mem::take(&mut quoted) {
            text = text.strip_prefix(b"\"")?;
        }
    }
    let any = found.for_node.is_some()
        || found.by.is_some()
        || found.host.is_some()
        || found.proto.is_some();
    any.then_some(found)
}

const STR_1: Spec = spec(1, &[A::Str]);

pub(super) const TABLE: &[Conv] = &[
    conv("rfc7239_field", STR_1, None, T::Str, T::Str, field),
    conv("rfc7239_is_valid", NONE, None, T::Str, T::Bool, is_valid),
    conv("rfc7239_n2nn", NONE, None, T::Str, T::Any, to_name),
    conv("rfc7239_n2np", NONE, None, T::Str, T::Any, to_port),
    conv("rfc7239_nn", NONE, None, T::Any, T::Str, from_name),
    conv("rfc7239_np", NONE, None, T::Any, T::Str, from_port),
];

fn is_valid(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let valid = parse(smp.data.bytes()).is_some();
    smp.set_bool(valid);
    true
}

/// Sets a new string, which is not a constant.
fn give(smp: &mut Sample, text: Vec<u8>) -> bool {
    smp.data = Data::Str(text);
    smp.flags &= !flag::CONST;
    true
}

/// `_` and `text`. C puts it together in a buffer of `tune.bufsize` bytes,
/// which keeps the `_` alone if the rest does not fit (`chunk_istcat`).
fn prefixed(text: &[u8], bufsize: usize) -> Vec<u8> {
    let mut out = vec![b'_'];
    if out.len() + text.len() < bufsize {
        out.extend_from_slice(text);
    }
    out
}

fn field(args: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let wanted = args.str_at(0).unwrap_or_default();
    let wanted = super::c_str(wanted);
    let Some(found) = parse(smp.data.bytes()) else {
        return false;
    };
    let value = match wanted {
        b"proto" => found.proto.map(str::as_bytes),
        b"host" => found.host,
        b"for" => found.for_node,
        b"by" => found.by,
        _ => None,
    };
    let Some(value) = value.map(<[u8]>::to_vec) else {
        return false;
    };
    give(smp, value)
}

/// The name of a node as an address or a string.
fn to_name(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let Some((name, ..)) = node(smp.data.bytes(), true) else {
        return false;
    };
    match name {
        Name::Ip4(ip) => smp.data = Data::Ipv4(ip),
        Name::Ip6(ip) => smp.data = Data::Ipv6(ip),
        Name::Unknown => return give(smp, b"unknown".to_vec()),
        Name::Obfuscated(name) => {
            let out = prefixed(name, ctx.bufsize());
            return give(smp, out);
        }
    }
    true
}

/// The port of a node as an integer or a string.
fn to_port(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let Some((_, Some(port), _)) = node(smp.data.bytes(), true) else {
        return false;
    };
    match port {
        Port::Number(port) => {
            smp.set_sint(port.into());
            true
        }
        Port::Obfuscated(name) => {
            let out = prefixed(name, ctx.bufsize());
            give(smp, out)
        }
    }
}

/// `_` and the text of the sample, if all of it may follow the `_`.
/// `chunk_printf` gives nothing if that does not fit.
fn obfuscate(smp: &mut Sample, bufsize: usize) -> bool {
    if !smp.data.convert(T::Str) {
        return false;
    }
    let text = smp.data.bytes();
    if !matches!(obfuscated(text), Some((_, []))) {
        return false;
    }
    let mut out = [b"_", text].concat();
    if out.len() >= bufsize {
        out.clear();
    }
    give(smp, out)
}

/// The node name for an address or a text, `unknown` for an empty one.
fn from_name(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    match &smp.data {
        Data::Ipv4(ip) => {
            let out = ip.to_string().into_bytes();
            give(smp, out)
        }
        Data::Ipv6(ip) => {
            let out = format!("[{}]", format_ip((*ip).into())).into_bytes();
            give(smp, out)
        }
        _ => {
            if !smp.data.convert(T::Str) {
                return false;
            }
            if smp.data.bytes().is_empty() {
                return give(smp, b"unknown".to_vec());
            }
            obfuscate(smp, ctx.bufsize())
        }
    }
}

/// The node port for an integer or a text.
fn from_port(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    match smp.data {
        Data::Sint(port) => give(smp, (port as u32).to_string().into_bytes()),
        _ => obfuscate(smp, ctx.bufsize()),
    }
}

#[cfg(test)]
#[path = "forwarded_tests.rs"]
mod tests;
