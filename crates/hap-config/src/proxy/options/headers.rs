//! The options which add headers for the server: `forwardfor`, `originalto`
//! and `forwarded`.
//! C: http_ext.c

use std::net::{Ipv4Addr, Ipv6Addr};

use hap_core::addr::IpFamily;
use hap_core::ip::{parse_net4, parse_net6, prefix_mask6};
use hap_sample::expr::{ArgContext, Expr};
use hap_sample::place::{self, val};

use super::{Line2, lacks, served_not};
use crate::diag::{Diagnostics, ErrorCode};
use crate::global::System;
use crate::proxy::keywords::{Failure, Line, Outcome, alert};
use crate::proxy::sample::Surroundings;
use crate::proxy::{Caps, Mode, Proxy, SampleState};

/// The address `except` leaves alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    V4(Ipv4Addr, Ipv4Addr),
    V6(Ipv6Addr, Ipv6Addr),
}

/// `option forwardfor` and `option originalto`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressHeader {
    pub name: Vec<u8>,
    pub except: Option<Network>,
    /// `if-none`, of `forwardfor` only.
    pub if_none: bool,
}

/// Where a field of `option forwarded` takes its value from.
#[derive(Debug, Clone)]
pub enum ForwardedValue {
    /// From the connection or the request.
    Original,
    /// The expression as written.
    Expression(Vec<u8>),
    Compiled(Box<Expr>),
}

/// `option forwarded`
#[derive(Debug, Clone, Default)]
pub struct Forwarded {
    pub proto: bool,
    pub host: Option<ForwardedValue>,
    pub by: Option<ForwardedValue>,
    pub by_port: Option<ForwardedValue>,
    pub for_node: Option<ForwardedValue>,
    pub for_port: Option<ForwardedValue>,
    file: Vec<u8>,
    line: u32,
}

/// `addr[/mask]` after `except`.
fn network(line: &Line, word: &[u8]) -> Option<Network> {
    let (system, gai) = (line.context.system, line.context.global.getaddrinfo);
    let resolve = |name: &[u8]| match system.resolve(name, Some(IpFamily::V4), gai) {
        Some(std::net::IpAddr::V4(address)) => Some(address),
        _ => None,
    };
    if word.is_empty() {
        return None;
    }
    if let Some((address, mask)) = parse_net4(word, resolve) {
        let address = Ipv4Addr::from(u32::from(address) & u32::from(mask));
        return Some(Network::V4(address, mask));
    }
    let (address, bits) = parse_net6(word)?;
    let mask = prefix_mask6(i32::from(bits));
    let address = Ipv6Addr::from(u128::from(address) & u128::from(mask));
    Some(Network::V6(address, mask))
}

/// `option forwardfor` and `option originalto`.
/// C: http_ext.c: proxy_http_parse_xff(), proxy_http_parse_xot()
pub(super) fn address_header(line: &mut Line, state: Line2) -> Outcome {
    let forwardfor = line.arg(1) == b"forwardfor";
    let default: &[u8] = if forwardfor {
        b"X-Forwarded-For"
    } else {
        b"X-Original-To"
    };
    let mut header = AddressHeader {
        name: default.to_vec(),
        except: None,
        if_none: false,
    };
    let mut at = 2;
    while !line.arg(at).is_empty() {
        let (word, value) = (line.statement.arg(at), line.statement.arg(at + 1));
        let option = line.statement.arg(1);
        let expects = |what: &[u8]| {
            alert(&[
                b"'option ",
                option,
                b" ",
                word,
                b"' expects ",
                what,
                b" as argument.",
            ])
        };
        match word {
            b"except" => {
                let Some(network) = network(line, value) else {
                    return Err(expects(b"<address>[/mask]"));
                };
                header.except = Some(network);
                at += 2;
            }
            b"header" => {
                if value.is_empty() {
                    return Err(expects(b"<header_name>"));
                }
                header.name = value.to_vec();
                at += 2;
            }
            b"if-none" if forwardfor => {
                header.if_none = true;
                at += 1;
            }
            _ => {
                let supported: &[u8] = if forwardfor {
                    b"'except', 'header' and 'if-none'."
                } else {
                    b"'except' and 'header'."
                };
                return Err(alert(&[
                    b"'option ",
                    option,
                    b"' only supports optional values: ",
                    supported,
                ]));
            }
        }
    }
    let name = if forwardfor {
        line.proxy.options.forwardfor = Some(header);
        "forwardfor"
    } else {
        line.proxy.options.originalto = Some(header);
        "originalto"
    };
    served_not(line, name);
    state.outcome()
}

/// C: http_ext.c: proxy_http_parse_7239()
pub(super) fn forwarded(line: &mut Line, mut state: Line2) -> Outcome {
    if lacks(line, b"option forwarded", Caps::BE) {
        return Err(Failure::Warned);
    }
    let mut fields = Forwarded {
        file: line.context.file.to_vec(),
        line: line.context.line,
        ..Forwarded::default()
    };
    if line.arg(2).is_empty() {
        fields.for_node = Some(ForwardedValue::Original);
        fields.proto = true;
        line.proxy.options.forwarded = Some(Box::new(fields));
        served_not(line, "forwarded");
        return state.outcome();
    }
    let mut at = 2;
    while !line.arg(at).is_empty() {
        let word = line.statement.arg(at);
        let (field, from_expression) = match word {
            b"proto" => {
                fields.proto = true;
                at += 1;
                continue;
            }
            b"host" => (&mut fields.host, false),
            b"host-expr" => (&mut fields.host, true),
            b"by" => (&mut fields.by, false),
            b"by-expr" => (&mut fields.by, true),
            b"for" => (&mut fields.for_node, false),
            b"for-expr" => (&mut fields.for_node, true),
            b"by_port" => (&mut fields.by_port, false),
            b"by_port-expr" => (&mut fields.by_port, true),
            b"for_port" => (&mut fields.for_port, false),
            b"for_port-expr" => (&mut fields.for_port, true),
            _ => {
                return Err(alert(&[
                    b"'option ",
                    line.statement.arg(1),
                    b"' only supports optional values: 'proto', 'host', 'host-expr', 'by', \
                      'by-expr', 'by_port', 'by_port-expr', 'for', 'for-expr', 'for_port' and \
                      'for_port-expr'.",
                ]));
            }
        };
        at += 1;
        if from_expression {
            let value = line.statement.arg(at);
            if value.is_empty() {
                line.context
                    .alert(&[b": '", word, b"' expects <expr> as argument."]);
                return Err(Failure::Reported);
            }
            *field = Some(ForwardedValue::Expression(value.to_vec()));
            at += 1;
        } else {
            *field = Some(ForwardedValue::Original);
        }
    }
    // The message always names the `-expr` form: the port is unset by then.
    for (port, node, port_name, names) in [
        (
            &mut fields.by_port,
            &fields.by,
            "by_port-expr",
            "'by' and 'by-expr'",
        ),
        (
            &mut fields.for_port,
            &fields.for_node,
            "for_port-expr",
            "'for' and 'for-expr'",
        ),
    ] {
        if port.is_some() && node.is_none() {
            *port = None;
            let tail = format!("' : '{port_name}' will be ignored because both {names} are unset");
            line.context
                .warning(&[b" : 'option ", line.statement.arg(1), tail.as_bytes()]);
            state.warned = true;
        }
    }
    line.proxy.options.forwarded = Some(Box::new(fields));
    served_not(line, "forwarded");
    state.outcome()
}

/// `check_http_ext_postconf()`: drops the header options of a proxy that does
/// not speak HTTP and compiles the expressions of `option forwarded`.
pub(in crate::proxy) fn check_headers(
    system: &dyn System,
    gai: bool,
    bufsize: usize,
    deprecated_allowed: bool,
    state: &mut SampleState,
    diag: &mut Diagnostics,
    proxy: &mut Proxy,
) -> ErrorCode {
    let mut status = ErrorCode::empty();
    let name = String::from_utf8_lossy(&proxy.name).into_owned();
    let kind = proxy.type_name();
    if proxy.mode != Mode::Http && !proxy.http_upgrade {
        let options = &mut proxy.options;
        for (option, set) in [
            ("forwarded", options.forwarded.take().is_some()),
            ("forwardfor", options.forwardfor.take().is_some()),
            ("originalto", options.originalto.take().is_some()),
        ] {
            if set {
                diag.warning(format!(
                    "'option {option}' ignored for {kind} '{name}' as it requires HTTP mode."
                ));
                status |= ErrorCode::WARN;
            }
        }
        return status;
    }
    let Some(mut fields) = proxy.options.forwarded.take() else {
        return status;
    };
    if proxy.caps.contains(Caps::BE) {
        let (file, line) = (fields.file.clone(), fields.line);
        let at = format!(
            "{kind} '{name}' [{}:{line}]",
            String::from_utf8_lossy(&file)
        );
        let surroundings = Surroundings {
            system,
            gai,
            bufsize,
            deprecated_allowed,
            file: &file,
            line,
        };
        for field in [
            &mut fields.host,
            &mut fields.by,
            &mut fields.by_port,
            &mut fields.for_node,
            &mut fields.for_port,
        ] {
            let Some(ForwardedValue::Expression(text)) = field else {
                continue;
            };
            let parsed = surroundings.run(state, diag, proxy, ArgContext::Opt, |env| {
                Expr::parse(&[text.as_slice()], &mut 0, env)
            });
            match parsed {
                Err(error) => {
                    let head = format!("{at}: failed to parse 'option forwarded' expression '");
                    let tail = format!("' in : {error}.");
                    diag.alert([head.as_bytes(), text, tail.as_bytes()].concat());
                    status |= ErrorCode::ALERT_FATAL;
                }
                Ok(expr) => {
                    if expr.fetch.places() & val::BE_HRQ_HDR == 0 {
                        let head = format!("{at}: in 'option forwarded' sample expression '");
                        let tail = format!(
                            "' : some args extract information from '{}', none of which is \
                             available here.",
                            place::place_name(expr.fetch.use_bits)
                        );
                        diag.warning([head.as_bytes(), text, tail.as_bytes()].concat());
                        status |= ErrorCode::WARN;
                    }
                    *field = Some(ForwardedValue::Compiled(Box::new(expr)));
                }
            }
        }
    }
    proxy.options.forwarded = Some(fields);
    status
}
