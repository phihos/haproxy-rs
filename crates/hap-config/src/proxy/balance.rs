//! The load balancing of a backend: `balance`, `hash-type` and
//! `hash-balance-factor`.
//! C: cfgparse-listen.c: proxy_parse_balance(), backend.c: backend_parse_balance()

use hap_core::msg;
use hap_core::number::{atol, strtol};
use hap_sample::expr::{ArgContext, Expr};
use hap_sample::place::{source_names, use_, val};

use super::keywords::{Line, Outcome, Table, alert};
use super::logging::WireFormat;
use super::sample::{SampleState, Surroundings};
use super::{Caps, Mode, Proxy};
use crate::certificates;
use crate::diag::Diagnostics;
use crate::global::{Global, System};

pub(super) const KEYWORDS: Table = &[
    ("balance", balance),
    ("hash-balance-factor", hash_balance_factor),
    ("hash-type", hash_type),
];

/// The load balancing algorithm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Balance {
    /// No `balance` line, `balance` without an argument, or `random`. `draws`
    /// is 0 where nothing said how many servers to draw.
    Random {
        draws: u32,
    },
    RoundRobin,
    StaticRr,
    First,
    LeastConn,
    Source,
    Uri {
        whole: bool,
        path_only: bool,
        /// 0 for all of it.
        len: u32,
        /// The `depth` argument plus one, 0 without one.
        depth: u32,
    },
    UrlParam(Vec<u8>),
    /// `hash`, the text of its sample expression.
    Hash(Vec<u8>),
    Header {
        name: Vec<u8>,
        domain_only: bool,
    },
    RdpCookie(Vec<u8>),
    /// `log-hash`, the converters.
    LogHash(Vec<u8>),
    Sticky,
}

impl Default for Balance {
    fn default() -> Balance {
        Balance::Random { draws: 0 }
    }
}

impl Balance {
    /// `BE_LB_NEED_HTTP`
    fn needs_http(&self) -> bool {
        matches!(
            self,
            Balance::Uri { .. } | Balance::UrlParam(_) | Balance::Header { .. }
        )
    }
}

/// `hash <name>(...)` and `rdp-cookie(...)`: what is between the parentheses.
fn parenthesized(text: &[u8], at: usize) -> Option<&[u8]> {
    let rest = text.get(at..)?;
    let end = rest.iter().position(|&c| c == b')')?;
    (end > 0).then(|| &rest[..end])
}

/// What follows `balance`, with `draws` as the previous line left it.
fn algorithm(words: &[&[u8]], draws: u32) -> Result<Balance, Vec<u8>> {
    let word = |at: usize| words.get(at).copied().unwrap_or_default();
    let name = word(0);
    let fail = |parts: &[&[u8]]| Err(parts.concat());
    Ok(match name {
        b"" => Balance::Random { draws },
        b"roundrobin" => Balance::RoundRobin,
        b"static-rr" => Balance::StaticRr,
        b"first" => Balance::First,
        b"leastconn" => Balance::LeastConn,
        _ if name.starts_with(b"random") => {
            let mut draws = 2;
            if name.get(6) == Some(&b'(') && name.get(7) != Some(&b')') {
                let text = &name[7..];
                let (value, used) = strtol(text, 0);
                match text.get(used) {
                    Some(b')') => {}
                    None => return fail(&[b"random : missing closing parenthesis."]),
                    Some(&c) => {
                        return fail(&[
                            b"random : unexpected character '",
                            &[c],
                            b"' after argument.",
                        ]);
                    }
                }
                // C keeps an `int`.
                draws = value as i32;
                if draws < 1 {
                    return fail(&[b"random : number of draws must be at least 1."]);
                }
            }
            Balance::Random {
                draws: draws as u32,
            }
        }
        b"source" => Balance::Source,
        b"uri" => {
            let (mut whole, mut path_only, mut len, mut depth) = (false, false, 0, 0);
            let mut at = 1;
            while !word(at).is_empty() {
                let (option, value) = (word(at), word(at + 1));
                match option {
                    b"len" | b"depth" => {
                        let number = atol(value) as i32;
                        if value.is_empty() || number <= 0 {
                            return fail(&[
                                name,
                                b" : '",
                                option,
                                b"' expects a positive integer (got '",
                                value,
                                b"').",
                            ]);
                        }
                        if option == b"len" {
                            len = number as u32;
                        } else {
                            depth = (number as u32).wrapping_add(1);
                        }
                        at += 2;
                    }
                    b"whole" => {
                        whole = true;
                        at += 1;
                    }
                    b"path-only" => {
                        path_only = true;
                        at += 1;
                    }
                    _ => {
                        return fail(&[
                            name,
                            b" only accepts parameters 'len', 'depth', 'path-only', and 'whole' (got '",
                            option,
                            b"').",
                        ]);
                    }
                }
            }
            Balance::Uri {
                whole,
                path_only,
                len,
                depth,
            }
        }
        b"url_param" => {
            if word(1).is_empty() {
                return fail(&[name, b" requires an URL parameter name."]);
            }
            if !word(2).is_empty() && word(2) != b"check_post" {
                return fail(&[
                    name,
                    b" only accepts 'check_post' modifier (got '",
                    word(2),
                    b"').",
                ]);
            }
            Balance::UrlParam(word(1).to_vec())
        }
        b"hash" => {
            if word(1).is_empty() {
                return fail(&[name, b" requires a sample expression."]);
            }
            if !word(2).is_empty() {
                return fail(&[name, b" takes no other argument (got '", word(2), b"')."]);
            }
            Balance::Hash(word(1).to_vec())
        }
        _ if name.starts_with(b"hdr(") => {
            let Some(header) = parenthesized(name, 4) else {
                return fail(&[b"hdr requires an http header field name."]);
            };
            if !word(1).is_empty() && word(1) != b"use_domain_only" {
                return fail(&[
                    name,
                    b" only accepts 'use_domain_only' modifier (got '",
                    word(1),
                    b"').",
                ]);
            }
            Balance::Header {
                name: header.to_vec(),
                domain_only: !word(1).is_empty(),
            }
        }
        _ if name.starts_with(b"rdp-cookie") => {
            let cookie = match name.get(10) {
                None => Some(&b"mstshash"[..]),
                Some(b'(') => parenthesized(name, 11),
                Some(_) => None,
            };
            let Some(cookie) = cookie else {
                return fail(&[b"rdp-cookie : missing cookie name."]);
            };
            Balance::RdpCookie(cookie.to_vec())
        }
        b"log-hash" => {
            if word(1).is_empty() {
                return fail(&[name, b" requires a converter list."]);
            }
            Balance::LogHash(word(1).to_vec())
        }
        b"sticky" => Balance::Sticky,
        _ => {
            return fail(&[
                b"only supports 'roundrobin', 'static-rr', 'leastconn', 'source', 'uri', \
                  'url_param', 'hash', 'hdr(name)', 'rdp-cookie(name)', 'log-hash' and 'sticky' \
                  options.",
            ]);
        }
    })
}

/// `balance`
fn balance(line: &mut Line) -> Outcome {
    line.warn_without(Caps::BE, "");
    let words: Vec<&[u8]> = line.statement.args_from(1).collect();
    let draws = match line.proxy.balance {
        Balance::Random { draws } => draws,
        _ => 0,
    };
    let parsed =
        algorithm(&words, draws).map_err(|why| alert(&[line.statement.arg(0), b" ", &why]))?;
    line.proxy.balance = parsed;
    Ok(())
}

/// Falls back to round robin where the algorithm needs HTTP and the proxy does
/// not speak it. C: proxy.c: proxy_cfg_ensure_no_http()
pub(super) fn ignored_without_http(diag: &mut Diagnostics, proxy: &mut Proxy) {
    if proxy.mode != Mode::Http && proxy.balance.needs_http() {
        proxy.balance = Balance::RoundRobin;
        diag.warning(msg!(
            "Layer 7 hash not possible for {} '{}' (needs 'mode http'). Falling back to round \
             robin.",
            proxy.type_name(),
            &proxy.name
        ));
    }
}

/// `log-hash` is for `mode log` only.
/// C: proxy.c: proxy_cfg_ensure_no_log()
pub(super) fn ignored_without_log(diag: &mut Diagnostics, proxy: &mut Proxy) {
    if proxy.mode != Mode::Log && matches!(proxy.balance, Balance::LogHash(_)) {
        proxy.balance = Balance::RoundRobin;
        diag.warning(msg!(
            "Unusable balance algorithm for {} '{}' (needs 'mode log'). Falling back to round \
             robin.",
            proxy.type_name(),
            &proxy.name
        ));
    }
}

/// The `file:line` C's messages about the arguments of the expression name:
/// whatever `conf.args` was left at. Compiling a log format clears it, a
/// switching rule sets it to the rule's line, and else it is the last line of
/// the section.
fn argument_place(proxy: &Proxy) -> (Vec<u8>, u32) {
    let logging = &proxy.logging;
    let sent = proxy.caps.contains(Caps::FE)
        && (logging.format.is_some()
            || logging.structured.is_some()
            || logging
                .loggers
                .iter()
                .any(|l| l.format == WireFormat::Rfc5424));
    if sent || logging.unique_id.is_some() || logging.error.is_some() {
        return (b"(null)".to_vec(), 0);
    }
    match proxy.switching_rules.last() {
        Some(rule) => (rule.file.clone(), rule.line),
        None => (declared_in(proxy).to_vec(), proxy.last_line),
    }
}

/// The file of the proxy's section. A backend added at run time has none,
/// which C's `printf` writes as `(null)`.
fn declared_in(proxy: &Proxy) -> &[u8] {
    if proxy.file.is_empty() {
        b"(null)"
    } else {
        &proxy.file
    }
}

/// Compiles the expression of `balance hash` and returns the number of errors.
/// C: proxy.c: proxy_finalize()
pub(super) fn compile_hash(
    global: &Global,
    system: &dyn System,
    state: &mut SampleState,
    diag: &mut Diagnostics,
    proxy: &mut Proxy,
    known: &mut certificates::Known,
) -> usize {
    // Log backends balance on the message instead.
    let Balance::Hash(text) = &proxy.balance else {
        return 0;
    };
    if proxy.mode == Mode::Log {
        return 0;
    }
    let text = text.clone();
    let (file, line) = argument_place(proxy);
    let surroundings = Surroundings {
        system,
        bufsize: global.tune.bufsize as usize,
        deprecated_allowed: global.deprecated_allowed,
        file: &file,
        line,
    };
    let parsed = surroundings.run_loading(known, state, diag, proxy, ArgContext::Usrv, |env| {
        Expr::parse(&[&text], &mut 0, env)
    });
    let about = msg!(
        "{} '{}' [{}:{}]",
        proxy.type_name(),
        &proxy.name,
        declared_in(proxy),
        proxy.line
    );
    let expression = &text;
    match parsed {
        Err(error) => {
            diag.alert(msg!(
                "{}: failed to parse 'balance hash' expression '{}' in : {}.",
                about,
                expression,
                error
            ));
            1
        }
        Ok(expr) if expr.fetch.places() & val::BE_SET_SRV == 0 => {
            diag.alert(msg!(
                "{}: error detected while parsing 'balance hash' expression '{}' \
                 which requires information from {}, which is not available here.",
                about,
                expression,
                source_names(expr.fetch.use_bits)
            ));
            1
        }
        Ok(expr) => {
            if proxy.mode == Mode::Http && expr.fetch.use_bits & use_::L6REQ != 0 {
                diag.warning(msg!(
                    "{}: L6 sample fetch <{}> will be ignored in 'balance hash' \
                     expression in HTTP mode.",
                    about,
                    expression
                ));
            }
            proxy.balance_expr = Some(expr);
            0
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashFunction {
    Sdbm,
    Djb2,
    Wt6,
    Crc32,
    None,
}

/// `hash-type`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HashType {
    /// `consistent`; `map-based` otherwise.
    pub consistent: bool,
    pub function: HashFunction,
    pub avalanche: bool,
}

/// The hashing settings of a backend.
#[derive(Debug, Default, Clone, Copy)]
pub struct Hashing {
    /// `None` without a line: what the algorithm does by default.
    pub kind: Option<HashType>,
    /// `hash-balance-factor`, 0 for none.
    pub balance_factor: u32,
}

fn hash_type(line: &mut Line) -> Outcome {
    line.warn_without(Caps::BE, "");
    line.proxy.hashing.kind = None;
    let (keyword, method) = (line.statement.arg(0), line.statement.arg(1));
    let consistent = match method {
        b"consistent" => true,
        b"map-based" => false,
        b"avalanche" => {
            return Err(alert(&[
                b"experimental feature '",
                keyword,
                b" ",
                method,
                b"' is not supported anymore, please use '",
                keyword,
                b" map-based sdbm avalanche' instead.",
            ]));
        }
        _ => {
            return Err(alert(&[
                b"'",
                keyword,
                b"' only supports 'consistent' and 'map-based'.",
            ]));
        }
    };
    let (function, avalanche) = match line.arg(2) {
        // `consistent` alone brings the avalanche along.
        b"" => (HashFunction::Sdbm, consistent),
        name => {
            let function = match name {
                b"sdbm" => HashFunction::Sdbm,
                b"djb2" => HashFunction::Djb2,
                b"wt6" => HashFunction::Wt6,
                b"crc32" => HashFunction::Crc32,
                b"none" => HashFunction::None,
                _ => {
                    return Err(alert(&[
                        b"'",
                        keyword,
                        b"' only supports 'sdbm', 'djb2', 'crc32', or 'wt6' hash functions.",
                    ]));
                }
            };
            let modifier = line.arg(3);
            if !modifier.is_empty() && modifier != b"avalanche" {
                return Err(alert(&[
                    b"'",
                    keyword,
                    b"' only supports 'avalanche' as a modifier for hash functions.",
                ]));
            }
            (function, !modifier.is_empty())
        }
    };
    line.proxy.hashing.kind = Some(HashType {
        consistent,
        function,
        avalanche,
    });
    Ok(())
}

fn hash_balance_factor(line: &mut Line) -> Outcome {
    line.warn_without(Caps::BE, "");
    let (keyword, value) = (line.statement.arg(0), line.statement.arg(1));
    if value.is_empty() {
        return Err(alert(&[b"'", keyword, b"' expects an integer argument."]));
    }
    // C keeps an `int`.
    let factor = atol(value) as i32;
    if factor != 0 && factor <= 100 {
        return Err(alert(&[b"'", keyword, b"' must be 0 or greater than 100."]));
    }
    line.proxy.hashing.balance_factor = factor as u32;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::tests::{accepted, messages};

    fn parsed(words: &[&[u8]]) -> Result<Balance, Vec<u8>> {
        algorithm(words, 0)
    }

    #[test]
    fn arguments() {
        assert_eq!(parsed(&[b"random(0x3)x"]), Ok(Balance::Random { draws: 3 }));
        assert_eq!(parsed(&[b"randomly"]), Ok(Balance::Random { draws: 2 }));
        assert_eq!(
            parsed(&[b"random("]),
            Err(b"random : missing closing parenthesis.".to_vec())
        );
        assert_eq!(
            parsed(&[b"hdr(host)junk"]),
            Ok(Balance::Header {
                name: b"host".to_vec(),
                domain_only: false
            })
        );
        assert_eq!(
            parsed(&[b"uri", b"depth", b"0"]),
            Err(b"uri : 'depth' expects a positive integer (got '0').".to_vec())
        );
    }

    #[test]
    fn layer_seven_algorithms_fall_back_in_tcp_mode() {
        let proxies = accepted(
            "defaults\n timeout connect 1s\n timeout server 1s\n balance uri\nbackend b\n",
        );
        assert_eq!(proxies.list[0].balance, Balance::RoundRobin);
        let text = messages("backend b\n balance hash req.len,nope\n");
        assert_eq!(text.len(), 1);
    }
}
