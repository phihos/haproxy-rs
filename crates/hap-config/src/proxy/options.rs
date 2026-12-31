//! `option`, with `no` and `default` in front.
//! C: cfgparse-listen.c: proxy_parse_option(), proxy.c: cfg_opts

use bitflags::bitflags;
use hap_core::fingerprint::best_match;
use hap_core::msg;
use hap_core::number::atol;

use super::keywords::{Failure, Line, Outcome, Table, alert};
use super::logging::{Format, FormatLine};
use super::{Caps, Proxy};
use crate::diag::Diagnostics;
use crate::parse::Modifier;
use crate::proxy::checks::{Method, protocols};

mod headers;

pub(super) use headers::check_headers;
pub use headers::{AddressHeader, Forwarded, ForwardedValue, Network};
use headers::{address_header, forwarded};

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
/// kernel's sockets and buffers, and those which only a `log-forward` section
/// reads.
const NOTHING_TO_SERVE: Flags = Flags::SPLICE_REQUEST
    .union(Flags::SPLICE_RESPONSE)
    .union(Flags::SPLICE_AUTO)
    .union(Flags::TCP_SMART_CONNECT)
    .union(Flags::INDEPENDENT_STREAMS)
    // served by `show stat`
    .union(Flags::SOCKET_STATS)
    .union(Flags::CONTSTATS)
    .union(Flags::HTTP_NO_DELAY)
    // served by the streams and the listeners
    .union(Flags::TCP_SMART_ACCEPT)
    .union(Flags::CHECKCACHE)
    .union(Flags::CLITCPKA)
    .union(Flags::SRVTCPKA)
    // served by the choice of a server
    .union(Flags::PERSIST)
    .union(Flags::PREFER_LAST_SERVER)
    .union(Flags::ALLBACKUPS)
    // served by the streams
    .union(Flags::HTTP_BUFFER_REQUEST)
    .union(Flags::NOLINGER)
    .union(Flags::ABORTONCLOSE)
    .union(Flags::HTTP_IGNORE_PROBES)
    .union(Flags::HTTP_USE_PROXY_HEADER)
    .union(Flags::HTTP_DROP_REQUEST_TRAILERS)
    .union(Flags::HTTP_DROP_RESPONSE_TRAILERS)
    .union(Flags::HTTP_PRETEND_KEEPALIVE)
    .union(Flags::IDLE_CLOSE_ON_RESPONSE)
    .union(Flags::ACCEPT_UNSAFE_REQUEST)
    .union(Flags::ACCEPT_UNSAFE_RESPONSE)
    .union(Flags::H1_CASE_ADJUST_BOGUS_CLIENT)
    .union(Flags::H1_CASE_ADJUST_BOGUS_SERVER)
    .union(Flags::DISABLE_H2_UPGRADE)
    // served by the health checks
    .union(Flags::LOG_HEALTH_CHECKS)
    // served by the logs
    .union(Flags::DONTLOGNULL)
    .union(Flags::DONTLOG_NORMAL)
    .union(Flags::LOG_SEPARATE_ERRORS)
    .union(Flags::LOGASAP)
    // of `log-forward`, which reads its own lines
    .union(Flags::ASSUME_RFC6587_NTF)
    .union(Flags::DONT_PARSE_LOG);

/// The options `-dK` lists: those of the tables which something serves, and the removed one.
pub(crate) fn listed() -> impl Iterator<Item = (&'static str, Caps, bool)> {
    OPTIONS
        .iter()
        .chain(OPTIONS2)
        .filter(|e| NOTHING_TO_SERVE.contains(e.flag))
        .map(|e| (e.name, e.caps, e.http))
}

/// The names of the tables `-dK` lists.
#[cfg(test)]
pub(crate) fn all_names() -> impl Iterator<Item = &'static str> {
    OPTIONS.iter().chain(OPTIONS2).map(|e| e.name)
}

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

    pub(crate) fn assign(&mut self, flags: Flags, modifier: Modifier) {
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
            state.outcome()
        }
        b"tcpka" => {
            state.warned |= lacks(line, name, BOTH);
            at_most(line, 0)?;
            let mut flags = Flags::empty();
            flags.set(Flags::CLITCPKA, line.proxy.caps.contains(Caps::FE));
            flags.set(Flags::SRVTCPKA, line.proxy.caps.contains(Caps::BE));
            line.proxy.options.on.insert(flags);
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
            let hint = msg!(
                "' is deprecated. please use 'option accept-unsafe-violations-in-http-{}' if \
                 absolutely needed.",
                side
            );
            line.context
                .warning(&[b": option '", name, hint.as_slice()]);
            line.proxy.options.off.remove(flag);
            line.proxy.options.on.insert(flag);
            state.outcome()
        }
        b"httpchk" | b"ssl-hello-chk" | b"smtpchk" | b"pgsql-check" | b"redis-check"
        | b"mysql-check" | b"ldap-check" | b"spop-check" | b"tcp-check" => {
            let Some(kind) = protocols::Kind::named(name) else {
                return Err(unknown(name));
            };
            protocols::option(line, kind)
        }
        b"external-check" => {
            line.proxy.checks.method = Some(Method::External);
            at_most(line, 0)?;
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
            // C saves memory with them and nothing shows it.
            line.proxy.options.on.insert(flags);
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
    state.outcome()
}

fn set_log_format(line: &mut Line, format: Format, keyword: &str) {
    let caps = line.proxy.caps;
    let previous = line.proxy.logging.format.as_ref();
    if let Some(previous) = previous.filter(|_| caps.contains(Caps::DEF)) {
        let text = msg!(
            ": '{}' overrides previous '{}' in 'defaults' section.",
            keyword,
            previous.format.origin()
        );
        line.context.warning(&[text.as_slice()]);
    } else if !caps.intersects(Caps::DEF | Caps::FE) {
        let tail = msg!("' : '{}' directive is ignored in backends.", keyword);
        line.context
            .warning(&[b" : backend '", &line.proxy.name, tail.as_slice()]);
    }
    line.proxy.logging.format = Some(FormatLine {
        format,
        file: line.context.file.to_vec(),
        line: line.context.line,
        compiled: None,
    });
}

/// The warnings about options of HTTP proxies in a proxy that is none.
/// C: proxy.c: proxy_finalize()
pub(super) fn ignored_without_http(diag: &mut Diagnostics, proxy: &mut Proxy) {
    for entry in OPTIONS.iter().chain(OPTIONS2) {
        if entry.http && proxy.caps.intersects(entry.caps) && proxy.options.on.contains(entry.flag)
        {
            diag.warning(msg!(
                "'option {}' ignored for {} '{}' as it requires HTTP mode.",
                entry.name,
                proxy.type_name(),
                &proxy.name
            ));
            proxy.options.on.remove(entry.flag);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::tests::{accepted, messages};
    use std::net::Ipv4Addr;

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
