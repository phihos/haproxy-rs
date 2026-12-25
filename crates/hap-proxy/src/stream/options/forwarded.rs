//! `option forwarded`: the `Forwarded` header of RFC 7239, appended to what
//! the request has of it if all of that is well formed.
//! C: http_ext.c: http_handle_7239_header(), http_build_7239_header(),
//! http_validate_7239_header()

use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use hap_config::proxy::options::{Forwarded, ForwardedValue};
use hap_core::ip::format_ip;
use hap_sample::expr::Expr;
use hap_sample::{Data, Sample, SmpType, opt};

use super::super::Stream;

/// A node name as `for` and `by` take it.
#[derive(Debug, PartialEq, Eq)]
enum Name {
    Ip6(Ipv6Addr),
    /// An IPv4 address, `unknown` or `_obfuscated`.
    Other,
}

/// What is left of `text` after the leading bytes `wanted` accepts.
fn skip(text: &[u8], wanted: impl Fn(u8) -> bool) -> &[u8] {
    let end = text.iter().position(|&c| !wanted(c));
    &text[end.unwrap_or(text.len())..]
}

/// A port from 1 to 65535 (`http_7239_extract_port`).
fn port(text: &[u8]) -> Option<&[u8]> {
    let rest = skip(text, |c| c.is_ascii_digit());
    let mut value = 0u32;
    for &digit in &text[..text.len() - rest.len()] {
        value = value * 10 + u32::from(digit - b'0');
        if value > 65535 {
            return None;
        }
    }
    (value != 0).then_some(rest)
}

/// The characters after the `_` of an obfuscated name or port, at least one.
fn obfuscated(text: &[u8]) -> Option<&[u8]> {
    let rest = skip(text, |c| c.is_ascii_alphanumeric() || b"._-".contains(&c));
    (rest.len() < text.len()).then_some(rest)
}

/// `[address]`, `text` being at the bracket.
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
fn nodename(text: &[u8], quoted: bool) -> Option<(Name, &[u8])> {
    match *text.first()? {
        b'_' => Some((Name::Other, obfuscated(&text[1..])?)),
        b'u' => Some((Name::Other, text.strip_prefix(b"unknown")?)),
        b'[' if quoted => bracketed(text).map(|(ip, rest)| (Name::Ip6(ip), rest)),
        _ => {
            let end = text
                .iter()
                .take(15)
                .position(|&c| !(c.is_ascii_digit() || c == b'.'))
                .unwrap_or(text.len().min(15));
            let address = std::str::from_utf8(&text[..end]).ok()?;
            address.parse::<Ipv4Addr>().ok()?;
            Some((Name::Other, &text[end..]))
        }
    }
}

/// `http_7239_extract_nodeport()`
fn nodeport(text: &[u8]) -> Option<&[u8]> {
    match text.first() {
        Some(b'_') => obfuscated(&text[1..]),
        _ => port(text),
    }
}

/// A node with its port, which only a quoted one may have.
fn node(text: &[u8], quoted: bool) -> Option<&[u8]> {
    let (_, rest) = nodename(text, quoted)?;
    match rest.strip_prefix(b":") {
        None => Some(rest),
        Some(rest) if quoted => nodeport(rest),
        Some(_) => None,
    }
}

/// `http_7239_extract_host()`: an address or a name of letters, digits and
/// dots, with a port if quoted.
fn host(text: &[u8], quoted: bool) -> Option<&[u8]> {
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
        Some(rest) if quoted => port(rest),
        Some(_) => None,
    }
}

/// Whether `value` of a `Forwarded` header can be trusted: known parameters,
/// each once. Whatever follows all four of them is not looked at.
fn valid(value: &[u8]) -> bool {
    type Parameter = fn(&[u8], bool) -> Option<&[u8]>;
    let parameters: [(&[u8], Parameter); 4] = [
        (b"for=", node),
        (b"by=", node),
        (b"host=", host),
        (b"proto=", |text, _| {
            let rest = text.strip_prefix(b"http")?;
            Some(rest.strip_prefix(b"s").unwrap_or(rest))
        }),
    ];
    let mut seen = [false; 4];
    let mut text = value;
    let mut first = true;
    let mut quoted = false;
    while !text.is_empty() && seen.contains(&false) {
        if !std::mem::take(&mut first) {
            let Some(rest) = text.strip_prefix(b";") else {
                return false;
            };
            text = rest;
        }
        let found = parameters.iter().enumerate().find(|(at, (name, _))| {
            !seen[*at] && text.len() > name.len() && text.starts_with(name)
        });
        let Some((at, &(name, parse))) = found else {
            return false;
        };
        text = &text[name.len()..];
        // The protocol cannot be quoted.
        if name != b"proto="
            && let Some(rest) = text.strip_prefix(b"\"")
        {
            (quoted, text) = (true, rest);
        }
        let Some(rest) = parse(text, quoted) else {
            return false;
        };
        text = rest;
        if std::mem::take(&mut quoted) {
            let Some(rest) = text.strip_prefix(b"\"") else {
                return false;
            };
            text = rest;
        }
        seen[at] = true;
    }
    seen.contains(&true)
}

fn text_of(expr: &Expr, stream: &mut Stream<'_>) -> Option<Vec<u8>> {
    expr.fetch_as(opt::DIR_REQ | opt::FINAL, SmpType::Str, stream)
        .map(|sample| sample.data.bytes().to_vec())
}

/// An IPv6 address, which only a quoted node holds: `quoted` says that the
/// quote is open already.
fn print_ip6(address: Ipv6Addr, quoted: bool, out: &mut Vec<u8>) {
    if !quoted {
        out.push(b'"');
    }
    let text = format_ip(IpAddr::V6(address));
    let _ = write!(out, "[{text}]");
}

/// The name part of `for` or `by`, nothing if there is none to give.
fn print_name(
    value: &ForwardedValue,
    address: Option<SocketAddr>,
    quoted: bool,
    stream: &mut Stream<'_>,
    out: &mut Vec<u8>,
) {
    let expr = match value {
        ForwardedValue::Original => {
            match address.map(|a| a.ip()) {
                Some(IpAddr::V6(ip)) => print_ip6(ip, quoted, out),
                Some(ip) => out.extend_from_slice(format_ip(ip).as_bytes()),
                None => {}
            }
            return;
        }
        ForwardedValue::Compiled(expr) => expr,
        ForwardedValue::Expression(_) => return,
    };
    let mut sample = Sample::new(opt::DIR_REQ | opt::FINAL);
    if !expr.process(&mut sample, stream) {
        return;
    }
    if let Data::Ipv6(ip) = sample.data {
        print_ip6(ip, quoted, out);
        return;
    }
    if !sample.data.convert(SmpType::Str) {
        return;
    }
    let text = sample.data.bytes();
    match nodename(text, true) {
        Some((Name::Ip6(ip), [])) => print_ip6(ip, quoted, out),
        Some((Name::Other, [])) => out.extend_from_slice(text),
        _ if obfuscated(text) == Some(&[][..]) => {
            out.push(b'_');
            out.extend_from_slice(text);
        }
        _ => {}
    }
}

/// `for=` or `by=` with its port.
fn print_node(
    name: &ForwardedValue,
    with_port: Option<&ForwardedValue>,
    address: Option<SocketAddr>,
    stream: &mut Stream<'_>,
    out: &mut Vec<u8>,
) {
    let start = out.len();
    let quoted = with_port.is_some();
    if quoted {
        out.push(b'"');
    }
    let before = out.len();
    print_name(name, address, quoted, stream, out);
    if out.len() == before {
        out.extend_from_slice(b"unknown");
    }
    if let Some(value) = with_port {
        out.push(b':');
        let before = out.len();
        match value {
            ForwardedValue::Original => {
                if let Some(address) = address {
                    let _ = write!(out, "{}", address.port());
                }
            }
            ForwardedValue::Compiled(expr) => {
                if let Some(text) = text_of(expr, stream) {
                    if nodeport(&text) == Some(&[]) {
                        out.extend_from_slice(&text);
                    } else if obfuscated(&text) == Some(&[]) {
                        out.push(b'_');
                        out.extend_from_slice(&text);
                    }
                }
            }
            ForwardedValue::Expression(_) => {}
        }
        if out.len() == before {
            out.pop();
        }
    }
    if out.get(start) == Some(&b'"') {
        out.push(b'"');
    }
}

fn build(fields: &Forwarded, stream: &mut Stream<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    let next = |out: &mut Vec<u8>, name: &str| {
        if !out.is_empty() {
            out.push(b';');
        }
        out.extend_from_slice(name.as_bytes());
    };
    if fields.proto {
        next(&mut out, "proto=");
        let secure = stream.session.tls.is_some();
        out.extend_from_slice(if secure { b"https" } else { b"http" });
    }
    if let Some(value) = &fields.host {
        next(&mut out, "host=\"");
        let named = match value {
            ForwardedValue::Original => stream
                .request
                .find_header(b"host", None, false)
                .map(|at| stream.request.header_value(&at).to_vec()),
            ForwardedValue::Compiled(expr) => text_of(expr, stream),
            ForwardedValue::Expression(_) => None,
        };
        if let Some(named) = named.filter(|n| host(n, true) == Some(&[])) {
            out.extend_from_slice(&named);
        }
        out.push(b'"');
    }
    if let Some(name) = &fields.by {
        next(&mut out, "by=");
        let address = stream.client.destination;
        print_node(name, fields.by_port.as_ref(), address, stream, &mut out);
    }
    if let Some(name) = &fields.for_node {
        next(&mut out, "for=");
        let address = stream.client.source;
        print_node(name, fields.for_port.as_ref(), address, stream, &mut out);
    }
    out
}

/// `option forwarded` of the backend. An error if the header does not fit.
pub(super) fn add(stream: &mut Stream<'_>) -> Result<(), ()> {
    let shared = stream.shared.clone();
    let Some(fields) = &shared.proxies[stream.backend].options.forwarded else {
        return Ok(());
    };
    let value = build(fields, stream);
    let request = &mut stream.request;
    let mut last = None;
    let mut after = None;
    while let Some(at) = request.find_header(b"forwarded", after.as_ref(), false) {
        if !valid(request.header_value(&at)) {
            // What is there cannot be trusted: ours stands on its own.
            last = None;
            break;
        }
        last = Some(at.clone());
        after = Some(at);
    }
    match last {
        Some(mut at) => request.append_header_value(&mut at, &value),
        None => request.add_header(b"forwarded", &value, true),
    }
    .map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn which_headers_are_trusted() {
        for good in [
            "for=1.2.3.4",
            "proto=https;for=\"[::1]:80\";host=\"a.b:8\";by=_x",
            "for=unknown;by=\"1.2.3.4:_p\"",
            "for=1.1.1.1;by=1.1.1.1;host=a;proto=http rest is not read",
        ] {
            assert!(valid(good.as_bytes()), "{good}");
        }
        for bad in [
            "",
            "for=",
            "For=1.2.3.4",
            "for=1.2.3.4;",
            "for=1.2.3.4;for=1.2.3.4",
            "for=1.2.3.4:80",
            "for=\"1.2.3.4",
            "for=[::1]",
            "host=a-b",
            "proto=\"http\"",
            "for=\"1.2.3.4:65536\"",
            "secret=1",
        ] {
            assert!(!valid(bad.as_bytes()), "{bad}");
        }
    }
}
