//! Limits on connections and sessions, what is retried, TCP keep-alive and
//! where connections to servers come from.
//! C: proxy.c: proxy_parse_*(), cfgparse-listen.c: proxy_parse_source(),
//! proxy_parse_conn_limits(), proxy_parse_be_opts()

use bitflags::bitflags;
use hap_core::addr::{AddrOpts, ParsedAddr};
use hap_core::number::{atol, strtol};
use hap_core::units::{TimeError, TimeUnit, parse_time};

use super::keywords::{Failure, Line, Outcome, Table, alert, warning};
use super::server::{UseSource, header_source, source_address};
use super::{Caps, Mode, Proxy};
use crate::diag::Diagnostics;

pub(super) const KEYWORDS: Table = &[
    ("rate-limit", rate_limit),
    ("max-keep-alive-queue", max_keep_alive_queue),
    ("retry-on", retry_on),
    ("hash-preserve-affinity", hash_preserve_affinity),
    ("clitcpka-cnt", tcpka_count),
    ("srvtcpka-cnt", tcpka_count),
    ("clitcpka-idle", tcpka_time),
    ("srvtcpka-idle", tcpka_time),
    ("clitcpka-intvl", tcpka_time),
    ("srvtcpka-intvl", tcpka_time),
    ("fullconn", conn_limit),
    ("max-session-srv-conns", conn_limit),
    ("http-send-name-header", send_name_header),
    ("source", source),
    ("usesrc", usesrc),
];

/// `MAX_SRV_LIST`
const DEFAULT_SESSION_SERVER_CONNECTIONS: i32 = 5;

bitflags! {
    /// `retry-on` (`PR_RE_*`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct RetryOn: u32 {
        const CONN_FAILED = 1;
        const DISCONNECTED = 1 << 1;
        const TIMEOUT = 1 << 2;
        const STATUS_401 = 1 << 3;
        const STATUS_403 = 1 << 4;
        const STATUS_404 = 1 << 5;
        const STATUS_408 = 1 << 6;
        const STATUS_421 = 1 << 7;
        const STATUS_425 = 1 << 8;
        const STATUS_429 = 1 << 9;
        const STATUS_500 = 1 << 10;
        const STATUS_501 = 1 << 11;
        const STATUS_502 = 1 << 12;
        const STATUS_503 = 1 << 13;
        const STATUS_504 = 1 << 14;
        const EARLY_DATA_REJECTED = 1 << 15;
        const JUNK_RESPONSE = 1 << 16;
    }
}

/// `hash-preserve-affinity`
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum HashAffinity {
    #[default]
    Always,
    MaxConn,
    MaxQueue,
}

/// `clitcpka-*` and `srvtcpka-*`, 0 leaving the system's value.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct KeepAlive {
    pub count: u32,
    /// Seconds.
    pub idle: u32,
    /// Seconds.
    pub interval: u32,
}

/// `source` of a proxy.
#[derive(Debug, Default, Clone)]
pub struct Source {
    pub address: Option<ParsedAddr>,
    pub usesrc: Option<UseSource>,
    pub interface: Option<Vec<u8>>,
    /// The header of the last `usesrc hdr_ip()` and its occurrence, which
    /// outlive the lines after it but are not inherited.
    header: Option<(Vec<u8>, i32)>,
}

#[derive(Debug, Clone)]
pub struct Connections {
    /// `fullconn`, 0 for a tenth of what the frontends allow.
    pub full_conn: u32,
    pub session_server_connections: i32,
    /// `max-keep-alive-queue` plus one, 0 for no limit.
    pub max_keep_alive_queue: u32,
    /// `rate-limit sessions`, 0 for no limit.
    pub session_rate_limit: u32,
    /// The limit the section started with.
    inherited_rate_limit: u32,
    pub retry_on: RetryOn,
    pub hash_affinity: HashAffinity,
    pub client_keep_alive: KeepAlive,
    pub server_keep_alive: KeepAlive,
    /// `http-send-name-header`, in lower case.
    pub server_name_header: Option<Vec<u8>>,
    pub source: Source,
}

impl Default for Connections {
    fn default() -> Connections {
        Connections {
            full_conn: 0,
            session_server_connections: DEFAULT_SESSION_SERVER_CONNECTIONS,
            max_keep_alive_queue: 0,
            session_rate_limit: 0,
            inherited_rate_limit: 0,
            retry_on: RetryOn::CONN_FAILED,
            hash_affinity: HashAffinity::default(),
            client_keep_alive: KeepAlive::default(),
            server_keep_alive: KeepAlive::default(),
            server_name_header: None,
            source: Source::default(),
        }
    }
}

impl Connections {
    /// `proxy_defproxy_cpy()`
    pub(super) fn inherit(&mut self, from: &Connections, caps: Caps) {
        self.retry_on = from.retry_on;
        self.server_name_header.clone_from(&from.server_name_header);
        if caps.contains(Caps::FE) {
            self.session_rate_limit = from.session_rate_limit;
            self.inherited_rate_limit = from.session_rate_limit;
            self.session_server_connections = from.session_server_connections;
            self.client_keep_alive = from.client_keep_alive;
        }
        if caps.contains(Caps::BE) {
            self.full_conn = from.full_conn;
            self.max_keep_alive_queue = from.max_keep_alive_queue;
            self.server_keep_alive = from.server_keep_alive;
            self.source = Source {
                header: None,
                ..from.source.clone()
            };
        }
    }
}

/// `"<what> will be ignored because ..."` for the keywords that say so.
fn ignored(line: &Line, caps: Caps, what: &[u8]) -> Option<Failure> {
    if line.proxy.caps.intersects(caps) {
        return None;
    }
    let side: &[u8] = if caps == Caps::FE {
        b"frontend"
    } else {
        b"backend"
    };
    Some(warning(&[
        what,
        b" will be ignored because ",
        line.proxy.type_name().as_bytes(),
        b" '",
        &line.proxy.name,
        b"' has no ",
        side,
        b" capability",
    ]))
}

/// The number that must be all of `value`, as `strtol()` with base 0 reads it.
fn integer(keywords: &[&[u8]], value: &[u8]) -> Result<u32, Failure> {
    let (number, used) = strtol(value, 0);
    match value.get(used) {
        None => Ok(number as u32),
        Some(&c) => Err(alert(&[
            b"'",
            &keywords.join(&b' '),
            b"' : unexpected character '",
            &[c],
            b"' in integer value '",
            value,
            b"'",
        ])),
    }
}

fn rate_limit(line: &mut Line) -> Outcome {
    let (keyword, what) = (line.statement.arg(0), line.statement.arg(1));
    if what != b"sessions" {
        return Err(alert(&[
            b"'",
            keyword,
            b"' only supports 'sessions' (got '",
            what,
            b"')",
        ]));
    }
    let value = line.statement.arg(2);
    if value.is_empty() {
        return Err(alert(&[
            b"'",
            keyword,
            b" ",
            what,
            b"' expects expects an integer value (in sessions/second)",
        ]));
    }
    let limit = integer(&[keyword, what], value)?;
    let both = [keyword, b" ", what].concat();
    let mut outcome = Ok(());
    if let Some(refused) = ignored(line, Caps::FE, &both) {
        outcome = Err(refused);
    } else if line.inherited.is_some()
        && line.proxy.connections.session_rate_limit != line.proxy.connections.inherited_rate_limit
    {
        outcome = Err(warning(&[
            b"overwriting ",
            &both,
            b" which was already specified",
        ]));
    }
    line.proxy.connections.session_rate_limit = limit;
    if limit != 0 {
        line.context.not_served(b"rate-limit sessions");
    }
    outcome
}

fn max_keep_alive_queue(line: &mut Line) -> Outcome {
    let (keyword, value) = (line.statement.arg(0), line.statement.arg(1));
    if value.is_empty() {
        return Err(alert(&[
            b"'",
            keyword,
            b"' expects expects an integer value (or -1 to disable)",
        ]));
    }
    let stored = integer(&[keyword], value)?.wrapping_add(1);
    let outcome = ignored(line, Caps::BE, keyword).map_or(Ok(()), Err);
    line.proxy.connections.max_keep_alive_queue = stored;
    if stored != 0 {
        line.context.not_served(keyword);
    }
    outcome
}

/// What one word of `retry-on` adds.
fn retry_word(word: &[u8]) -> Option<RetryOn> {
    use RetryOn as R;
    Some(match word {
        b"conn-failure" => R::CONN_FAILED,
        b"empty-response" => R::DISCONNECTED,
        b"response-timeout" => R::TIMEOUT,
        b"401" => R::STATUS_401,
        b"403" => R::STATUS_403,
        b"404" => R::STATUS_404,
        b"408" => R::STATUS_408,
        b"421" => R::STATUS_421,
        b"425" => R::STATUS_425,
        b"429" => R::STATUS_429,
        b"500" => R::STATUS_500,
        b"501" => R::STATUS_501,
        b"502" => R::STATUS_502,
        b"503" => R::STATUS_503,
        b"504" => R::STATUS_504,
        b"0rtt-rejected" => R::EARLY_DATA_REJECTED,
        b"junk-response" => R::JUNK_RESPONSE,
        b"all-retryable-errors" => {
            R::CONN_FAILED
                | R::DISCONNECTED
                | R::TIMEOUT
                | R::STATUS_500
                | R::STATUS_502
                | R::STATUS_503
                | R::STATUS_504
                | R::EARLY_DATA_REJECTED
                | R::JUNK_RESPONSE
        }
        _ => return None,
    })
}

/// `'<keyword>' only available in backend or listen section`
fn backend_only(line: &Line, tail: &str) -> Outcome {
    if line.proxy.caps.contains(Caps::BE) {
        return Ok(());
    }
    let tail = format!("' only available in backend or listen section{tail}");
    Err(alert(&[b"'", line.arg(0), tail.as_bytes()]))
}

fn retry_on(line: &mut Line) -> Outcome {
    let keyword = line.statement.arg(0);
    if line.arg(1).is_empty() {
        return Err(alert(&[
            b"'",
            keyword,
            b"' needs at least one keyword to specify when to retry",
        ]));
    }
    backend_only(line, "")?;
    let mut on = RetryOn::empty();
    let mut at = 1;
    while !line.arg(at).is_empty() {
        let word = line.statement.arg(at);
        match retry_word(word) {
            Some(flags) => on |= flags,
            None if word == b"none" => {
                if at != 1 || !line.arg(at + 1).is_empty() {
                    return Err(alert(&[
                        b"'",
                        keyword,
                        b"' 'none' keyword only usable alone",
                    ]));
                }
            }
            None => {
                return Err(alert(&[b"'", keyword, b"': unknown keyword '", word, b"'"]));
            }
        }
        at += 1;
    }
    line.proxy.connections.retry_on = on;
    // Failed connections are what is retried.
    if on != RetryOn::CONN_FAILED {
        line.context.not_served(keyword);
    }
    Ok(())
}

fn hash_preserve_affinity(line: &mut Line) -> Outcome {
    let (keyword, value) = (line.statement.arg(0), line.statement.arg(1));
    if value.is_empty() {
        return Err(alert(&[
            b"'",
            keyword,
            b"' needs a keyword to specify when to preserve hash affinity",
        ]));
    }
    backend_only(line, "")?;
    line.proxy.connections.hash_affinity = match value {
        b"always" => HashAffinity::Always,
        b"maxconn" => HashAffinity::MaxConn,
        b"maxqueue" => HashAffinity::MaxQueue,
        _ => {
            return Err(alert(&[
                b"'",
                keyword,
                b"': unknown keyword '",
                value,
                b"'",
            ]));
        }
    };
    if value != b"always" {
        line.context.not_served(keyword);
    }
    Ok(())
}

/// The side a `clitcpka-*` or `srvtcpka-*` keyword is for.
fn side<'a>(line: &'a mut Line) -> (Caps, &'a mut KeepAlive) {
    let connections = &mut line.proxy.connections;
    if line.statement.arg(0).starts_with(b"cli") {
        (Caps::FE, &mut connections.client_keep_alive)
    } else {
        (Caps::BE, &mut connections.server_keep_alive)
    }
}

/// Stores a `tcpka` value, which warns on the wrong side but is kept.
fn keep_alive(line: &mut Line, value: u32, set: fn(&mut KeepAlive, u32)) -> Outcome {
    let keyword = line.statement.arg(0);
    let (caps, settings) = side(line);
    set(settings, value);
    let outcome = ignored(line, caps, keyword).map_or(Ok(()), Err);
    if value != 0 {
        line.context.not_served(keyword);
    }
    outcome
}

fn expects_integer(keyword: &[u8]) -> Failure {
    alert(&[b"'", keyword, b"' expects an integer value"])
}

fn tcpka_count(line: &mut Line) -> Outcome {
    let (keyword, value) = (line.statement.arg(0), line.statement.arg(1));
    if value.is_empty() {
        return Err(expects_integer(keyword));
    }
    let count = integer(&[keyword], value)?;
    keep_alive(line, count, |k, v| k.count = v)
}

/// `*tcpka-idle` and `*tcpka-intvl`
fn tcpka_time(line: &mut Line) -> Outcome {
    let (keyword, value) = (line.statement.arg(0), line.statement.arg(1));
    if value.is_empty() {
        return Err(expects_integer(keyword));
    }
    let out_of_range = |what: &str, limit: &str| {
        alert(&[
            format!("timer {what} in argument '").as_bytes(),
            value,
            b"' to '",
            keyword,
            format!("' ({limit})").as_bytes(),
        ])
    };
    let seconds = parse_time(value, TimeUnit::Seconds)
        .value
        .map_err(|error| match error {
            TimeError::Overflow => {
                out_of_range("overflow", "maximum value is 2147483647 ms or ~24.8 days")
            }
            TimeError::Underflow => out_of_range("underflow", "minimum non-null value is 1 ms"),
            TimeError::Invalid(at) => alert(&[
                b"unexpected character '",
                value.get(at..=at).unwrap_or_default(),
                b"' in argument to <",
                keyword,
                b">.\n",
            ]),
        })?;
    if keyword.ends_with(b"idle") {
        keep_alive(line, seconds, |k, v| k.idle = v)
    } else {
        keep_alive(line, seconds, |k, v| k.interval = v)
    }
}

/// `fullconn` and `max-session-srv-conns`
fn conn_limit(line: &mut Line) -> Outcome {
    line.at_most(1)?;
    let (keyword, value) = (line.statement.arg(0), line.statement.arg(1));
    if value.is_empty() {
        return Err(alert(&[b"'", keyword, b"' expects an integer argument."]));
    }
    // `atol()` and `atoi()` into an `int` or `unsigned int`.
    let number = atol(value) as i32;
    if keyword == b"fullconn" {
        line.warn_without(Caps::BE, " Maybe you want 'maxconn' instead ?");
        line.proxy.connections.full_conn = number as u32;
        if number != 0 {
            line.context.not_served(keyword);
        }
    } else {
        line.warn_without(Caps::FE, "");
        line.proxy.connections.session_server_connections = number;
        if number != DEFAULT_SESSION_SERVER_CONNECTIONS {
            line.context.not_served(keyword);
        }
    }
    Ok(())
}

fn send_name_header(line: &mut Line) -> Outcome {
    line.warn_without(Caps::BE, "");
    let (keyword, name) = (line.statement.arg(0), line.statement.arg(1));
    if name.is_empty() {
        return Err(alert(&[b"'", keyword, b"' requires a header string."]));
    }
    let reserved: [&[u8]; 4] = [
        b"host",
        b"content-length",
        b"transfer-encoding",
        b"connection",
    ];
    if reserved.iter().any(|r| name.eq_ignore_ascii_case(r)) {
        return Err(alert(&[
            b"'",
            name,
            b"' cannot be used as header name for '",
            keyword,
            b"' directive.",
        ]));
    }
    line.proxy.connections.server_name_header = Some(name.to_ascii_lowercase());
    line.context.not_served(keyword);
    Ok(())
}

fn usesrc(_: &mut Line) -> Outcome {
    Err(alert(&[
        b"'usesrc' only allowed after a 'source' statement.",
    ]))
}

fn source(line: &mut Line) -> Outcome {
    line.warn_without(Caps::BE, "");
    let keyword = line.statement.arg(0);
    let text = line.statement.arg(1);
    if text.is_empty() {
        return Err(alert(&[
            b"'source' expects <addr>[:<port>], and optionally 'usesrc' <addr>, and 'interface' \
              <name>.",
        ]));
    }
    let source = &mut line.proxy.connections.source;
    source.usesrc = None;
    source.interface = None;
    let address = source_address(line.context, text, AddrOpts::empty())
        .map_err(|why| alert(&[b"'", keyword, b" ", text, b"' : ", &why]))?;
    line.proxy.connections.source.address = Some(address);
    line.context.not_served(keyword);
    let mut at = 2;
    while !line.arg(at).is_empty() {
        let (word, value) = (line.statement.arg(at), line.statement.arg(at + 1));
        match word {
            b"usesrc" => {
                if value.is_empty() {
                    return Err(alert(&[
                        b"'usesrc' expects <addr>[:<port>], 'client', or 'clientip' as argument.",
                    ]));
                }
                let from = if value == b"client" {
                    UseSource::Client
                } else if value == b"clientip" {
                    UseSource::ClientIp
                } else if let Some(header) = value.strip_prefix(b"hdr_ip(") {
                    let header = header_source(header);
                    if let UseSource::Header { name, occurrence } = &header {
                        line.proxy.connections.source.header = Some((name.clone(), *occurrence));
                        if *occurrence < -10 {
                            return Err(alert(&[
                                b"usesrc hdr_ip(name,num) does not support negative occurrences \
                                  values smaller than 10.",
                            ]));
                        }
                    }
                    header
                } else {
                    let address = source_address(line.context, value, AddrOpts::empty())
                        .map_err(|why| alert(&[b"'", word, b" ", value, b"' : ", &why]))?;
                    UseSource::Address(address)
                };
                line.proxy.connections.source.usesrc = Some(from);
            }
            b"interface" => {
                if value.is_empty() {
                    return Err(alert(&[b"'", keyword, b"' : missing interface name."]));
                }
                line.proxy.connections.source.interface = Some(value.to_vec());
            }
            _ => {
                return Err(alert(&[
                    b"'",
                    keyword,
                    b"' only supports optional keywords 'interface' and 'usesrc'.",
                ]));
            }
        }
        at += 2;
    }
    Ok(())
}

/// The header of `usesrc hdr_ip()` needs HTTP. C: proxy.c: proxy_finalize()
pub(super) fn ignored_without_http(diag: &mut Diagnostics, proxy: &mut Proxy) {
    if proxy.mode == Mode::Http {
        return;
    }
    let kind = proxy.type_name();
    let Some((name, occurrence)) = &mut proxy.connections.source.header else {
        return;
    };
    if *occurrence != 0 {
        *occurrence = 0;
        diag.warning(format!(
            "{kind} '{}' : ignoring use of header {} as source IP in non-HTTP mode.",
            String::from_utf8_lossy(&proxy.name),
            String::from_utf8_lossy(name)
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::tests::{accepted, messages};

    #[test]
    fn retry_on_replaces_the_default() {
        let proxies = accepted(
            "defaults\n mode http\n timeout connect 1s\n timeout server 1s\n \
             retry-on 503 junk-response\nbackend a\nbackend b\n retry-on none\n",
        );
        let on = |at: usize| proxies.list[at].connections.retry_on;
        assert_eq!(on(0), RetryOn::STATUS_503 | RetryOn::JUNK_RESPONSE);
        assert_eq!(on(1), RetryOn::empty());
    }

    #[test]
    fn the_header_of_usesrc_outlives_the_next_line() {
        let text = messages("backend b\n source 0.0.0.0 usesrc hdr_ip(x,2)\n source 0.0.0.0\n");
        assert_eq!(
            text,
            ["backend 'b' : ignoring use of header x as source IP in non-HTTP mode."]
        );
    }
}
