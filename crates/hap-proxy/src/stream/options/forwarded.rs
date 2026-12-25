//! `option forwarded`: the `Forwarded` header of RFC 7239, appended to what
//! the request has of it if all of that is well formed.
//! C: http_ext.c: http_handle_7239_header(), http_build_7239_header()

use std::io::Write as _;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use hap_config::proxy::options::{Forwarded, ForwardedValue};
use hap_core::ip::format_ip;
use hap_sample::expr::Expr;
use hap_sample::forwarded::{self, Name, host, nodename, nodeport, obfuscated};
use hap_sample::{Data, Sample, SmpType, opt};

use super::super::Stream;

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
        Some((_, [])) => out.extend_from_slice(text),
        _ if matches!(obfuscated(text), Some((_, []))) => {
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
                    if matches!(nodeport(&text), Some((_, []))) {
                        out.extend_from_slice(&text);
                    } else if matches!(obfuscated(&text), Some((_, []))) {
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
        if forwarded::parse(request.header_value(&at)).is_none() {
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
