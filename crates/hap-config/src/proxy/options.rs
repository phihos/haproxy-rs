//! `option`, with `no` and `default` in front.
//! C: cfgparse-listen.c: proxy_parse_option(), proxy.c: cfg_opts

use std::net::{Ipv4Addr, Ipv6Addr};

use bitflags::bitflags;
use hap_core::addr::IpFamily;
use hap_core::fingerprint::best_match;
use hap_core::ip::{parse_net4, parse_net6, prefix_mask6};
use hap_core::number::atol;
use hap_sample::expr::{ArgContext, Expr};
use hap_sample::logformat::{self, LogFormat};
use hap_sample::place::{self, val};

use super::keywords::{Failure, Line, Outcome, Table, alert};
use super::logging::{Format, FormatLine};
use super::sample::{Surroundings, with_env};
use super::{Caps, Mode, Proxy, SampleState};
use crate::diag::{Diagnostics, ErrorCode};
use crate::global::System;
use crate::parse::Modifier;

pub(super) const KEYWORDS: Table = &[("option", option)];

bitflags! {
    /// The options which are only on or off.
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
    pub struct Flags: u64 {
        const ABORTONCLOSE = 1;
        const ALLBACKUPS = 1 << 1;
        const CHECKCACHE = 1 << 2;
        const CLITCPKA = 1 << 3;
        const CONTSTATS = 1 << 4;
        const DONTLOGNULL = 1 << 5;
        const HTTP_BUFFER_REQUEST = 1 << 6;
        const HTTP_DROP_REQUEST_TRAILERS = 1 << 7;
        const HTTP_DROP_RESPONSE_TRAILERS = 1 << 8;
        const HTTP_IGNORE_PROBES = 1 << 9;
        const IDLE_CLOSE_ON_RESPONSE = 1 << 10;
        const PREFER_LAST_SERVER = 1 << 11;
        const LOGASAP = 1 << 12;
        const NOLINGER = 1 << 13;
        const PERSIST = 1 << 14;
        const SRVTCPKA = 1 << 15;
        const REDISPATCH = 1 << 16;
        const SPLICE_REQUEST = 1 << 17;
        const SPLICE_RESPONSE = 1 << 18;
        const SPLICE_AUTO = 1 << 19;
        const ACCEPT_UNSAFE_REQUEST = 1 << 20;
        const ACCEPT_UNSAFE_RESPONSE = 1 << 21;
        const DONTLOG_NORMAL = 1 << 22;
        const LOG_SEPARATE_ERRORS = 1 << 23;
        const LOG_HEALTH_CHECKS = 1 << 24;
        const SOCKET_STATS = 1 << 25;
        const TCP_SMART_ACCEPT = 1 << 26;
        const TCP_SMART_CONNECT = 1 << 27;
        const INDEPENDENT_STREAMS = 1 << 28;
        const HTTP_USE_PROXY_HEADER = 1 << 29;
        const HTTP_PRETEND_KEEPALIVE = 1 << 30;
        const HTTP_NO_DELAY = 1 << 31;
        const H1_CASE_ADJUST_BOGUS_CLIENT = 1 << 32;
        const H1_CASE_ADJUST_BOGUS_SERVER = 1 << 33;
        const DISABLE_H2_UPGRADE = 1 << 34;
        const ASSUME_RFC6587_NTF = 1 << 35;
        const DONT_PARSE_LOG = 1 << 36;
        const SMALL_BUFFERS_QUEUE = 1 << 37;
        const SMALL_BUFFERS_L7_RETRIES = 1 << 38;
        const SMALL_BUFFERS_CHECK = 1 << 39;
    }
}

/// An entry of `cfg_opts*`.
struct Entry {
    name: &'static str,
    flag: Flags,
    caps: Caps,
    /// Warned about and dropped outside HTTP mode.
    http: bool,
}

const fn entry(name: &'static str, flag: Flags, caps: Caps) -> Entry {
    Entry {
        name,
        flag,
        caps,
        http: false,
    }
}

const fn http(name: &'static str, flag: Flags, caps: Caps) -> Entry {
    Entry {
        name,
        flag,
        caps,
        http: true,
    }
}

const FE: Caps = Caps::FE;
const BE: Caps = Caps::BE;
const BOTH: Caps = Caps::LISTEN;

/// `cfg_opts`; `transparent`, which was removed, has no capability.
const OPTIONS: &[Entry] = &[
    entry("abortonclose", Flags::ABORTONCLOSE, BOTH),
    entry("allbackups", Flags::ALLBACKUPS, BE),
    http("checkcache", Flags::CHECKCACHE, BE),
    entry("clitcpka", Flags::CLITCPKA, FE),
    entry("contstats", Flags::CONTSTATS, FE),
    entry("dontlognull", Flags::DONTLOGNULL, FE),
    http("http-buffer-request", Flags::HTTP_BUFFER_REQUEST, BOTH),
    http(
        "http-drop-request-trailers",
        Flags::HTTP_DROP_REQUEST_TRAILERS,
        BE,
    ),
    http(
        "http-drop-response-trailers",
        Flags::HTTP_DROP_RESPONSE_TRAILERS,
        FE,
    ),
    http("http-ignore-probes", Flags::HTTP_IGNORE_PROBES, FE),
    http("idle-close-on-response", Flags::IDLE_CLOSE_ON_RESPONSE, FE),
    http("prefer-last-server", Flags::PREFER_LAST_SERVER, BE),
    entry("logasap", Flags::LOGASAP, FE),
    entry("nolinger", Flags::NOLINGER, BOTH),
    entry("persist", Flags::PERSIST, BE),
    entry("srvtcpka", Flags::SRVTCPKA, BE),
    entry("transparent", Flags::empty(), Caps::empty()),
];

/// `cfg_opts2`
const OPTIONS2: &[Entry] = &[
    entry("splice-request", Flags::SPLICE_REQUEST, BOTH),
    entry("splice-response", Flags::SPLICE_RESPONSE, BOTH),
    entry("splice-auto", Flags::SPLICE_AUTO, BOTH),
    http(
        "accept-unsafe-violations-in-http-request",
        Flags::ACCEPT_UNSAFE_REQUEST,
        FE,
    ),
    http(
        "accept-unsafe-violations-in-http-response",
        Flags::ACCEPT_UNSAFE_RESPONSE,
        BE,
    ),
    entry("dontlog-normal", Flags::DONTLOG_NORMAL, FE),
    entry("log-separate-errors", Flags::LOG_SEPARATE_ERRORS, FE),
    entry("log-health-checks", Flags::LOG_HEALTH_CHECKS, BE),
    entry("socket-stats", Flags::SOCKET_STATS, FE),
    entry("tcp-smart-accept", Flags::TCP_SMART_ACCEPT, FE),
    entry("tcp-smart-connect", Flags::TCP_SMART_CONNECT, BE),
    entry("independent-streams", Flags::INDEPENDENT_STREAMS, BOTH),
    http("http-use-proxy-header", Flags::HTTP_USE_PROXY_HEADER, FE),
    http("http-pretend-keepalive", Flags::HTTP_PRETEND_KEEPALIVE, BE),
    http("http-no-delay", Flags::HTTP_NO_DELAY, BOTH),
    entry(
        "h1-case-adjust-bogus-client",
        Flags::H1_CASE_ADJUST_BOGUS_CLIENT,
        FE,
    ),
    entry(
        "h1-case-adjust-bogus-server",
        Flags::H1_CASE_ADJUST_BOGUS_SERVER,
        BE,
    ),
    http("disable-h2-upgrade", Flags::DISABLE_H2_UPGRADE, FE),
];

/// `cfg_opts3`, which `defaults` do not pass on.
const OPTIONS3: &[Entry] = &[
    entry("assume-rfc6587-ntf", Flags::ASSUME_RFC6587_NTF, FE),
    entry("dont-parse-log", Flags::DONT_PARSE_LOG, FE),
];

/// Options without an effect that could be told apart here: tuning of the
/// kernel's sockets and buffers.
const NOTHING_TO_SERVE: Flags = Flags::SPLICE_REQUEST
    .union(Flags::SPLICE_RESPONSE)
    .union(Flags::SPLICE_AUTO)
    .union(Flags::TCP_SMART_ACCEPT)
    .union(Flags::TCP_SMART_CONNECT)
    .union(Flags::INDEPENDENT_STREAMS)
    .union(Flags::HTTP_NO_DELAY);

/// `common_options`, the options with code of their own, for suggestions.
const OTHERS: &[&str] = &[
    "accept-invalid-http-request",
    "accept-invalid-http-response",
    "external-check",
    "forceclose",
    "forwarded",
    "forwardfor",
    "http-keep-alive",
    "http-restrict-req-hdr-names",
    "http-server-close",
    "http-tunnel",
    "http_proxy",
    "httpchk",
    "httpclose",
    "httplog",
    "httpslog",
    "ldap-check",
    "mysql-check",
    "originalto",
    "pgsql-check",
    "redis-check",
    "redispatch",
    "smtpchk",
    "spop-check",
    "ssl-hello-chk",
    "tcp-check",
    "tcpka",
    "tcplog",
    "use-small-buffers",
];

/// What becomes of the connection after a response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMode {
    Close,
    ServerClose,
    KeepAlive,
}

/// `option http-restrict-req-hdr-names`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestrictNames {
    Preserve,
    Reject,
    Delete,
}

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

/// The health check an option asks for.
#[derive(Debug, Clone)]
pub enum Check {
    Tcp,
    Http {
        method: Option<Vec<u8>>,
        uri: Option<Vec<u8>>,
        version: Option<Vec<u8>>,
        host: Option<Box<LogFormat>>,
    },
    Smtp(Vec<u8>),
    Pgsql(Vec<u8>),
    Redis,
    SslHello,
    Ldap,
    Spop,
    Mysql {
        user: Option<Vec<u8>>,
        variant: Vec<u8>,
    },
    External,
}

/// What the `option` lines of a section set.
#[derive(Debug, Default, Clone)]
pub struct Options {
    pub on: Flags,
    /// Turned off with `no`.
    pub off: Flags,
    pub http_mode: Option<HttpMode>,
    /// `option redispatch`: every how many attempts.
    pub redispatch_after: i32,
    pub restrict_names: Option<RestrictNames>,
    pub forwarded: Option<Box<Forwarded>>,
    pub forwardfor: Option<AddressHeader>,
    pub originalto: Option<AddressHeader>,
    pub check: Option<Check>,
}

impl Options {
    /// The options a proxy starts with (`proxy_defproxy_cpy()`).
    pub(super) fn inherit(&mut self, from: &Options, caps: Caps) {
        let dropped = Flags::ASSUME_RFC6587_NTF.union(Flags::DONT_PARSE_LOG);
        let redispatch_after = self.redispatch_after;
        self.clone_from(from);
        self.on.remove(dropped);
        self.off.remove(dropped);
        if !caps.contains(Caps::BE) {
            self.redispatch_after = redispatch_after;
        }
    }

    fn assign(&mut self, flags: Flags, modifier: Modifier) {
        self.on.remove(flags);
        self.off.remove(flags);
        match modifier {
            Modifier::Plain => self.on.insert(flags),
            Modifier::No => self.off.insert(flags),
            Modifier::Default => {}
        }
    }
}

/// `warnifnotcap()` for the option of this line.
fn lacks(line: &mut Line, name: &[u8], caps: Caps) -> bool {
    line.warn_named(name, caps, "")
}

/// `'option x' cannot handle unexpected argument 'y'.` when there is more than
/// `max` words after the option's name (`alertif_too_many_args_idx()`).
fn at_most(line: &Line, max: usize) -> Outcome {
    match line.arg(max + 2) {
        [] => Ok(()),
        extra => Err(alert(&[
            b"'option ",
            line.arg(1),
            b"' cannot handle unexpected argument '",
            extra,
            b"'.",
        ])),
    }
}

/// An alert that goes out while the line goes on being parsed.
fn say(line: &mut Line, parts: &[&[u8]]) {
    line.context.alert(&[b" : ", &parts.concat()]);
}

/// What a line leaves behind once every warning is out.
struct Line2 {
    warned: bool,
}

impl Line2 {
    fn outcome(&self) -> Outcome {
        if self.warned {
            // C returns 1 with no message: nothing more to print.
            Err(Failure::Warned)
        } else {
            Ok(())
        }
    }
}

/// Looks `name` up in the tables. `None` if the line goes on to the options
/// with code of their own.
fn table_option(line: &mut Line, warned: &mut Line2) -> Option<Outcome> {
    let name = line.statement.arg(1);
    // C searches `cfg_opts` twice, which shows when an option only warns.
    for table in [OPTIONS, OPTIONS, OPTIONS2, OPTIONS3] {
        let Some(entry) = table.iter().find(|e| e.name.as_bytes() == name) else {
            continue;
        };
        if entry.caps.is_empty() {
            line.context.alert(&[
                b": support for option '",
                name,
                b"' was removed in version 3.5.",
            ]);
            return Some(Err(Failure::Reported));
        }
        if let Err(failure) = at_most(line, 0) {
            return Some(Err(failure));
        }
        if lacks(line, name, entry.caps) {
            warned.warned = true;
            continue;
        }
        let modifier = line.statement.modifier;
        line.proxy.options.assign(entry.flag, modifier);
        if modifier == Modifier::Plain && !NOTHING_TO_SERVE.contains(entry.flag) {
            served_not(line, entry.name);
        }
        return Some(warned.outcome());
    }
    None
}

fn served_not(line: &mut Line, name: &str) {
    let keyword = [b"option ", name.as_bytes()].concat();
    line.context.not_served(&keyword);
}

fn option(line: &mut Line) -> Outcome {
    let name = line.statement.arg(1);
    if name.is_empty() {
        return Err(alert(&[b"'", line.arg(0), b"' expects an option name."]));
    }
    let mut state = Line2 { warned: false };
    if let Some(outcome) = table_option(line, &mut state) {
        return outcome;
    }
    let modifier = line.statement.modifier;
    let plain = modifier == Modifier::Plain;
    match name {
        b"forceclose" => {
            return Err(alert(&[
                b"option '",
                name,
                b"' is not supported any more since HAProxy 2.0, please just remove it, or use \
                  'option httpclose' if absolutely needed.",
            ]));
        }
        b"httpclose" | b"http-server-close" | b"http-keep-alive" => {
            at_most(line, 0)?;
            let mode = match name {
                b"httpclose" => HttpMode::Close,
                b"http-server-close" => HttpMode::ServerClose,
                _ => HttpMode::KeepAlive,
            };
            match modifier {
                Modifier::Plain => {
                    line.proxy.options.http_mode = Some(mode);
                    // Keeping connections alive is what happens anyway.
                    if mode != HttpMode::KeepAlive {
                        let keyword = line.statement.arg(1);
                        line.context.not_served(&[b"option ", keyword].concat());
                    }
                    return state.outcome();
                }
                Modifier::No => {
                    if line.proxy.options.http_mode == Some(mode) {
                        line.proxy.options.http_mode = None;
                    }
                    return state.outcome();
                }
                Modifier::Default => {}
            }
        }
        b"http-tunnel" => {
            return Err(alert(&[
                b"option '",
                name,
                b"' is not supported any more since HAProxy 2.1, please just remove it, it \
                  shouldn't be needed.",
            ]));
        }
        b"forwarded" => match modifier {
            Modifier::Plain => return forwarded(line, state),
            Modifier::No => {
                line.proxy.options.forwarded = None;
                return state.outcome();
            }
            Modifier::Default => {}
        },
        b"redispatch" => return redispatch(line, state),
        b"http_proxy" => {
            return Err(alert(&[
                b"option '",
                name,
                b"' is not supported any more since HAProxy 2.5. This option stopped working in \
                  HAProxy 1.9 and usually had nasty side effects. It can be more reliably \
                  implemented with combinations of 'http-request set-dst' and 'http-request \
                  set-uri', and even 'http-request do-resolve' if DNS resolution is desired.",
            ]));
        }
        b"use-small-buffers" => return small_buffers(line, state),
        _ => {}
    }
    if !plain {
        let name = line.statement.arg(1);
        return Err(alert(&[
            b"negation/default is not supported for option '",
            name,
            b"'.",
        ]));
    }
    own_option(line, state)
}

/// The options that cannot be negated.
fn own_option(line: &mut Line, mut state: Line2) -> Outcome {
    let name = line.statement.arg(1);
    match name {
        b"httplog" | b"tcplog" => log_option(line, state),
        b"httpslog" => {
            set_log_format(line, Format::HttpsLog, "option httpslog");
            served_not(line, "httpslog");
            state.outcome()
        }
        b"tcpka" => {
            state.warned |= lacks(line, name, BOTH);
            at_most(line, 0)?;
            let mut flags = Flags::empty();
            flags.set(Flags::CLITCPKA, line.proxy.caps.contains(Caps::FE));
            flags.set(Flags::SRVTCPKA, line.proxy.caps.contains(Caps::BE));
            line.proxy.options.on.insert(flags);
            served_not(line, "tcpka");
            state.outcome()
        }
        b"http-restrict-req-hdr-names" => restrict_names(line, state),
        b"accept-invalid-http-request" | b"accept-invalid-http-response" => {
            let request = name == b"accept-invalid-http-request";
            at_most(line, 0)?;
            let (caps, flag, side) = if request {
                (FE, Flags::ACCEPT_UNSAFE_REQUEST, "request")
            } else {
                (BE, Flags::ACCEPT_UNSAFE_RESPONSE, "response")
            };
            if lacks(line, name, caps) {
                state.warned = true;
                return state.outcome();
            }
            let hint = format!(
                "' is deprecated. please use 'option accept-unsafe-violations-in-http-{side}' if \
                 absolutely needed."
            );
            line.context
                .warning(&[b": option '", name, hint.as_bytes()]);
            line.proxy.options.off.remove(flag);
            line.proxy.options.on.insert(flag);
            line.context.not_served(&[b"option ", name].concat());
            state.outcome()
        }
        b"httpchk" | b"ssl-hello-chk" | b"smtpchk" | b"pgsql-check" | b"redis-check"
        | b"mysql-check" | b"ldap-check" | b"spop-check" | b"tcp-check" => {
            check_option(line, state)
        }
        b"external-check" => {
            line.proxy.options.check = Some(Check::External);
            at_most(line, 0)?;
            served_not(line, "external-check");
            state.outcome()
        }
        b"forwardfor" | b"originalto" => address_header(line, state),
        _ => Err(unknown(name)),
    }
}

fn unknown(name: &[u8]) -> Failure {
    let tables = [OPTIONS, OPTIONS2, OPTIONS3];
    let known = tables
        .into_iter()
        .flatten()
        .map(|e| e.name)
        .chain(OTHERS.iter().copied());
    let mut message = [b"unknown option '", name, b"'"].concat();
    match best_match(name, known.map(str::as_bytes)) {
        Some(best) => message.extend([b"; did you mean '", best, b"' maybe ?"].concat()),
        None => message.push(b'.'),
    }
    Failure::Alert(message)
}

fn redispatch(line: &mut Line, state: Line2) -> Outcome {
    if lacks(line, b"redispatch", BE) {
        return Err(Failure::Warned);
    }
    let modifier = line.statement.modifier;
    line.proxy.options.assign(Flags::REDISPATCH, modifier);
    match modifier {
        Modifier::Plain => {
            let value = line.statement.arg(2);
            let options = &mut line.proxy.options;
            options.redispatch_after = -1;
            if !value.is_empty() {
                options.redispatch_after = atol(value) as i32;
                if options.redispatch_after == 0 {
                    options.on.remove(Flags::REDISPATCH);
                }
            }
            served_not(line, "redispatch");
        }
        Modifier::No => line.proxy.options.redispatch_after = 0,
        Modifier::Default => {}
    }
    state.outcome()
}

fn small_buffers(line: &mut Line, state: Line2) -> Outcome {
    if lacks(line, b"use-small-buffers", BE) {
        return Err(Failure::Warned);
    }
    let all = Flags::SMALL_BUFFERS_QUEUE
        .union(Flags::SMALL_BUFFERS_L7_RETRIES)
        .union(Flags::SMALL_BUFFERS_CHECK);
    let mut flags = all;
    if !line.arg(2).is_empty() {
        flags = Flags::empty();
        for word in line.statement.args_from(2) {
            flags |= match word {
                b"queue" => Flags::SMALL_BUFFERS_QUEUE,
                b"l7-retries" => Flags::SMALL_BUFFERS_L7_RETRIES,
                b"check" => Flags::SMALL_BUFFERS_CHECK,
                _ => {
                    return Err(alert(&[
                        b"invalid parameter '",
                        word,
                        b"'. option '",
                        line.statement.arg(1),
                        b"' expects 'queue', 'l7-retries' or 'check' value.",
                    ]));
                }
            };
        }
    }
    match line.statement.modifier {
        Modifier::Plain => {
            line.proxy.options.on.remove(all);
            line.proxy.options.on.insert(flags);
            served_not(line, "use-small-buffers");
        }
        Modifier::No => line.proxy.options.on.remove(flags),
        Modifier::Default => {}
    }
    state.outcome()
}

/// `alertif_too_many_args()` counts from the keyword, not the option's name.
fn restrict_names(line: &mut Line, state: Line2) -> Outcome {
    line.at_most(2)?;
    let value = line.statement.arg(2);
    let name = line.statement.arg(1);
    if value.is_empty() {
        return Err(alert(&[
            b"missing parameter. option '",
            name,
            b"' expects 'preserve', 'reject' or 'delete' option.",
        ]));
    }
    // A wrong word leaves nothing set, which no one sees: the start ends.
    let restrict = match value {
        b"preserve" => RestrictNames::Preserve,
        b"reject" => RestrictNames::Reject,
        b"delete" => RestrictNames::Delete,
        _ => {
            return Err(alert(&[
                b"invalid parameter '",
                value,
                b"'. option '",
                name,
                b"' expects 'preserve', 'reject' or 'delete' option.",
            ]));
        }
    };
    line.proxy.options.restrict_names = Some(restrict);
    served_not(line, "http-restrict-req-hdr-names");
    state.outcome()
}

/// `option httplog` and `option tcplog`.
fn log_option(line: &mut Line, state: Line2) -> Outcome {
    let http = line.arg(1) == b"httplog";
    let mut format = if http {
        Format::HttpLog
    } else {
        Format::TcpLog
    };
    let value = line.statement.arg(2);
    if !value.is_empty() {
        if value != b"clf" {
            return Err(alert(&[
                b"keyword '",
                line.statement.arg(1),
                b"' only supports option 'clf'.",
            ]));
        }
        if http {
            line.proxy.logging.clf = true;
            format = Format::HttpLogClf;
        } else {
            format = Format::TcpLogClf;
        }
        at_most(line, 1)?;
    }
    let origin = format.origin();
    set_log_format(line, format, origin);
    served_not(line, if http { "httplog" } else { "tcplog" });
    state.outcome()
}

fn set_log_format(line: &mut Line, format: Format, keyword: &str) {
    let caps = line.proxy.caps;
    let previous = line.proxy.logging.format.as_ref();
    if let Some(previous) = previous.filter(|_| caps.contains(Caps::DEF)) {
        let text = format!(
            ": '{keyword}' overrides previous '{}' in 'defaults' section.",
            previous.format.origin()
        );
        line.context.warning(&[text.as_bytes()]);
    } else if !caps.intersects(Caps::DEF | Caps::FE) {
        let tail = format!("' : '{keyword}' directive is ignored in backends.");
        line.context
            .warning(&[b" : backend '", &line.proxy.name, tail.as_bytes()]);
    }
    line.proxy.logging.format = Some(FormatLine {
        format,
        file: line.context.file.to_vec(),
        line: line.context.line,
        compiled: None,
    });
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
fn address_header(line: &mut Line, state: Line2) -> Outcome {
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
fn forwarded(line: &mut Line, mut state: Line2) -> Outcome {
    if lacks(line, b"option forwarded", BE) {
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

/// The options that choose a health check.
/// C: tcpcheck.c: proxy_parse_*_opt()
fn check_option(line: &mut Line, mut state: Line2) -> Outcome {
    let name = line.statement.arg(1);
    state.warned |= lacks(line, name, BE);
    let max = match name {
        b"httpchk" => 4,
        b"smtpchk" | b"pgsql-check" => 2,
        b"mysql-check" => 3,
        _ => 0,
    };
    at_most(line, max)?;
    let (first, second) = (line.statement.arg(2), line.statement.arg(3));
    let word = |bytes: &[u8]| (!bytes.is_empty()).then(|| bytes.to_vec());
    let check = match name {
        b"httpchk" => http_check(line)?,
        b"ssl-hello-chk" => Check::SslHello,
        b"redis-check" => Check::Redis,
        b"ldap-check" => Check::Ldap,
        b"spop-check" => Check::Spop,
        b"smtpchk" => {
            let hello = matches!(first, b"EHLO" | b"HELO") && !second.is_empty();
            Check::Smtp(if hello {
                [first, b" ", second].concat()
            } else {
                b"HELO localhost".to_vec()
            })
        }
        b"pgsql-check" => {
            if first.is_empty() || second.is_empty() {
                return Err(alert(&[
                    b"'option ",
                    name,
                    b"' expects 'user <username>' as argument.",
                ]));
            }
            if first != b"user" {
                return Err(alert(&[
                    b"'option ",
                    name,
                    b"' only supports optional values: 'user'.",
                ]));
            }
            Check::Pgsql(second.to_vec())
        }
        b"mysql-check" => {
            // These errors are printed but do not count as fatal.
            let variant = line.statement.arg(4);
            if !first.is_empty() && first != b"user" {
                say(
                    line,
                    &[
                        b"'option mysql-check' only supports optional values: 'user' (got '",
                        first,
                        b"').",
                    ],
                );
                return state.outcome();
            }
            if !first.is_empty() && second.is_empty() {
                say(
                    line,
                    &[b"'option mysql-check user' expects <username> as argument."],
                );
                return state.outcome();
            }
            let variants = [&b""[..], b"post-41", b"pre-41", b"post-80", b"post-80-sha2"];
            if !first.is_empty() && !variants.contains(&variant) {
                say(
                    line,
                    &[
                        b"keyword 'user' only supports 'post-41', 'pre-41', 'post-80' and \
                          'post-80-sha2' (got '",
                        variant,
                        b"').",
                    ],
                );
                return state.outcome();
            }
            Check::Mysql {
                user: word(second),
                variant: variant.to_vec(),
            }
        }
        _ => Check::Tcp,
    };
    line.proxy.options.check = Some(check);
    line.context.not_served(&[b"option ", name].concat());
    state.outcome()
}

/// The request of `option httpchk [[<method>] <uri> [<version> [<host>]]]`.
fn http_check(line: &mut Line) -> Result<Check, Failure> {
    let words = [2, 3, 4, 5].map(|i| line.statement.arg(i));
    let [first, second, version, host] = words;
    let failed = |line: &Line, error: &[u8]| {
        alert(&[b"'option ", line.statement.arg(1), b"' : ", error, b"."])
    };
    if version.windows(2).any(|w| w == b"\r\n") {
        return Err(failed(
            line,
            b"hiding headers or body at the end of the version string is unsupported.Use \
              'http-check send' directive instead.",
        ));
    }
    let word = |bytes: &[u8]| (!bytes.is_empty()).then(|| bytes.to_vec());
    let (method, uri) = if second.is_empty() {
        (None, word(first))
    } else {
        (word(first), word(second))
    };
    let host = match host {
        [] => None,
        text => {
            let format = with_env(line.context, line.proxy, ArgContext::Tck, |env| {
                logformat::compile(text, env, 0, val::BE_CHK_RUL)
            });
            match format {
                Ok(format) => Some(Box::new(format)),
                Err(error) => return Err(failed(line, error.as_bytes())),
            }
        }
    };
    Ok(Check::Http {
        method,
        uri,
        version: word(version),
        host,
    })
}

/// The warnings about options of HTTP proxies in a proxy that is none.
/// C: proxy.c: proxy_finalize()
pub(super) fn ignored_without_http(diag: &mut Diagnostics, proxy: &mut Proxy) {
    for entry in OPTIONS.iter().chain(OPTIONS2) {
        if entry.http && proxy.caps.intersects(entry.caps) && proxy.options.on.contains(entry.flag)
        {
            diag.warning(format!(
                "'option {}' ignored for {} '{}' as it requires HTTP mode.",
                entry.name,
                proxy.type_name(),
                String::from_utf8_lossy(&proxy.name)
            ));
            proxy.options.on.remove(entry.flag);
        }
    }
}

/// `check_http_ext_postconf()`: drops the header options of a proxy that does
/// not speak HTTP and compiles the expressions of `option forwarded`.
pub(super) fn check_headers(
    system: &dyn System,
    gai: bool,
    bufsize: usize,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::tests::{accepted, messages};

    #[test]
    fn inherited_and_negated() {
        let proxies = accepted(
            "defaults\n mode http\n option httpclose\n option forwardfor except 10.1.2.3/8\n \
             option persist\n option redispatch 3\n\
             backend b\n no option persist\n no option httpclose\n",
        );
        let options = &proxies.list[0].options;
        assert!(options.off.contains(Flags::PERSIST) && !options.on.contains(Flags::PERSIST));
        assert_eq!((options.http_mode, options.redispatch_after), (None, 3));
        let except = options.forwardfor.as_ref().and_then(|f| f.except);
        let mask = Ipv4Addr::new(255, 0, 0, 0);
        assert_eq!(except, Some(Network::V4(Ipv4Addr::new(10, 0, 0, 0), mask)));
    }

    #[test]
    fn an_option_of_the_other_side_is_warned_about_and_then_unknown() {
        let text = messages("frontend f\n bind :1\n option persist\n");
        let warning = "parsing [t.cfg:3] : 'persist' ignored because frontend 'f' has no backend \
                       capability.";
        assert_eq!(
            text[..3],
            [
                warning,
                warning,
                "parsing [t.cfg:3] : unknown option 'persist'; did you mean 'persist' maybe ?",
            ]
        );
    }

    #[test]
    fn the_check_option_decides_which_mux_checks_may_use() {
        let server = "server s 127.0.0.1:80 check check-proto h1";
        let text = messages(&format!(
            "backend b\n mode http\n option httpchk\n {server}\n"
        ));
        assert!(!text.iter().any(|m| m.contains("MUX")), "{text:?}");
        let text = messages(&format!("backend b\n mode http\n {server}\n"));
        assert!(text.iter().any(|m| m.contains("MUX")), "{text:?}");
    }

    #[test]
    fn http_options_are_dropped_in_tcp_mode() {
        let text = messages(
            "listen l\n bind :1\n timeout client 1s\n option forwardfor\n option \
             http-ignore-probes\n",
        );
        assert_eq!(
            text,
            [
                "'option http-ignore-probes' ignored for proxy 'l' as it requires HTTP mode.",
                "'option forwardfor' ignored for proxy 'l' as it requires HTTP mode.",
            ]
        );
    }
}
