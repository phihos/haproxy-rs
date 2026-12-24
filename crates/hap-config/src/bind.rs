//! `bind` lines and their options, which `stats socket` shares.
//! C: cfgparse.c: str2listener(); listener.c, cfgparse-tcp.c,
//! cfgparse-unix.c, cli.c: bind keywords

mod checks;
mod ssl;
#[cfg(test)]
mod tests;
mod threads;

use hap_core::addr::{AddrOpts, AddrRequest, Address, ParsedAddr, parse_address};
use hap_core::fingerprint::best_match;
use hap_core::number::{atol, strtol};
use hap_core::units::{TimeError, TimeUnit, parse_time};

use hap_http::h1::Hardening;

use crate::global::{MAX_THREADS, ParserEnv, Shards, System};
use crate::parse::Context;
use crate::proxy::server::{MUXES, Mux};
use crate::sections::hardening::Profiles;

pub(crate) use checks::{Frontend, finalize, finish_line, prepare};
pub use ssl::{BindQuic, BindTls, ClientVerify, QuicSocket};
pub use threads::{ThreadGroup, ThreadSet};

/// `shards`
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum BindShards {
    ByThread,
    #[default]
    ByGroup,
    Count(u32),
}

impl From<Shards> for BindShards {
    /// `tune.listener.default-shards`
    fn from(shards: Shards) -> BindShards {
        match shards {
            Shards::ByThread => BindShards::ByThread,
            Shards::ByGroup => BindShards::ByGroup,
            Shards::ByProcess => BindShards::Count(1),
        }
    }
}

/// What a client of a socket may do.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum AccessLevel {
    User,
    #[default]
    Operator,
    Admin,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum SeverityOutput {
    #[default]
    None,
    Number,
    String,
}

/// One address of a `bind` line, with its port range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listen {
    /// The text between commas.
    pub text: Vec<u8>,
    pub address: ParsedAddr,
}

impl Listen {
    /// How many sockets the address stands for.
    pub(crate) fn count(&self) -> u32 {
        match self.address.address {
            Address::V4(_) | Address::V6(_) => {
                (self.address.port_high - self.address.port_low).unsigned_abs() + 1
            }
            _ => 1,
        }
    }
}

/// A parsed `bind` line.
#[derive(Debug, Clone, Default)]
pub struct BindLine {
    pub file: Vec<u8>,
    pub line: u32,
    /// The address word as written.
    pub argument: Vec<u8>,
    pub listen: Vec<Listen>,
    pub level: AccessLevel,
    /// `expose-fd listeners`
    pub expose_listeners: bool,
    pub severity_output: SeverityOutput,
    /// Of a UNIX socket; 0 leaves it alone.
    pub mode: u32,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub name: Option<Vec<u8>>,
    /// `id` of the only socket.
    pub id: Option<u32>,
    /// 0 is that of the frontend.
    pub max_conn: u32,
    pub backlog: u32,
    pub accept_proxy: bool,
    /// `accept-netscaler-cip`: its magic number.
    pub netscaler_cip: Option<u32>,
    pub defer_accept: bool,
    pub tfo: bool,
    pub transparent: bool,
    pub v4v6: bool,
    pub v6only: bool,
    pub interface: Option<Vec<u8>>,
    pub mss: i32,
    pub tcp_user_timeout: u32,
    /// `http-hardening`; `None` chooses by the client's address.
    pub hardening: Option<Hardening>,
    pub idle_ping: u32,
    pub label: Option<Vec<u8>>,
    pub guid_prefix: Option<Vec<u8>>,
    pub nice: i32,
    /// `proto`
    pub mux: Option<&'static Mux>,
    pub shards: BindShards,
    /// A `shards` option said so.
    pub shards_given: bool,
    pub threads: ThreadSet,
    /// Of reverse HTTP.
    pub nbconn: u32,
    /// TCP congestion control.
    pub cc: Option<Vec<u8>>,
    pub namespace: Option<Vec<u8>>,
    pub tcp_md5sig: Option<Vec<u8>>,
    pub tcp_ss: u8,
    pub tls: BindTls,
    pub quic: BindQuic,
    /// The addresses are QUIC ones.
    pub quic_transport: bool,
}

impl BindLine {
    /// How many sockets the line stands for.
    pub fn sockets(&self) -> usize {
        self.listen.iter().map(Listen::count).sum::<u32>() as usize
    }
}

/// Why an option did not simply succeed.
#[derive(Debug)]
pub(crate) enum Error {
    /// The options end here. The message may end in a newline.
    Fatal(Vec<u8>),
    /// Reported, and the next option follows (`ERR_ABORT` without
    /// `ERR_FATAL`).
    Alert(Vec<u8>),
    /// C says nothing more than which option it was.
    Unexplained,
}

impl From<Vec<u8>> for Error {
    fn from(message: Vec<u8>) -> Error {
        Error::Fatal(message)
    }
}

/// A message of its own that an option prints, before what it returns.
enum Note {
    Alert(Vec<u8>),
    Warning(Vec<u8>),
}

/// What an option may look at besides its line.
pub(crate) struct Options<'a> {
    pub system: &'a dyn System,
    /// The other `bind` lines of the frontend.
    pub others: &'a [BindLine],
    hardening: &'a Profiles,
    pub experimental_allowed: bool,
    /// An option that is experimental was used.
    pub experimental_used: bool,
    pub h2_frontend: bool,
    pub quic_interop: bool,
    notes: Vec<Note>,
}

impl<'a> Options<'a> {
    pub(crate) fn new(context: &'a Context, others: &'a [BindLine]) -> Options<'a> {
        Options {
            system: context.system,
            others,
            hardening: &context.sections.hardening,
            experimental_allowed: context.global.experimental_allowed,
            experimental_used: false,
            h2_frontend: context.global.tune.h2_frontend,
            quic_interop: context.global.quic.interop,
            notes: Vec::new(),
        }
    }

    pub(crate) fn alert(&mut self, parts: &[&[u8]]) {
        self.notes.push(Note::Alert(parts.concat()));
    }

    pub(crate) fn effects(self) -> Effects {
        Effects {
            experimental: self.experimental_used,
            notes: self.notes,
        }
    }
}

/// What an option did besides changing its line.
pub(crate) struct Effects {
    experimental: bool,
    notes: Vec<Note>,
}

impl Effects {
    pub(crate) fn apply(self, context: &mut Context) {
        context.global.experimental_used |= self.experimental;
        for note in self.notes {
            match note {
                Note::Alert(message) => context.diag.alert(message),
                Note::Warning(message) => context.diag.warning(message),
            }
        }
    }
}

type Parser = fn(&mut Options, &mut BindLine, &[u8], &[u8]) -> Result<(), Error>;

/// An option: its name, how many words it takes, and what it does.
struct Keyword(&'static str, usize, Parser);

/// The options a reverse HTTP line accepts.
const FOR_REVERSE: &[&str] = &[
    "guid-prefix",
    "http-hardening",
    "id",
    "idle-ping",
    "label",
    "name",
    "nbconn",
    "thread",
];

/// In C's registration order, which decides between equally good suggestions.
const KEYWORDS: &[Keyword] = &[
    Keyword("allow-0rtt", 0, ssl::switch),
    Keyword("alpn", 1, ssl::alpn),
    Keyword("ca-file", 1, ssl::store),
    Keyword("ca-verify-file", 1, ssl::store),
    Keyword("ca-ignore-err", 1, ssl::ignore_errors),
    Keyword("ca-sign-file", 1, ssl::ca_sign_file),
    Keyword("ca-sign-pass", 1, ssl::text),
    Keyword("ciphers", 1, ssl::text),
    Keyword("ciphersuites", 1, ssl::text),
    Keyword("client-sigalgs", 1, ssl::text),
    Keyword("crl-file", 1, ssl::store),
    Keyword("crt", 1, ssl::crt),
    Keyword("crt-ignore-err", 1, ssl::ignore_errors),
    Keyword("crt-list", 1, ssl::crt_list),
    Keyword("curves", 1, ssl::text),
    Keyword("default-crt", 1, ssl::crt),
    Keyword("ecdhe", 1, ssl::text),
    Keyword("force-sslv3", 0, ssl::version_option),
    Keyword("force-tlsv10", 0, ssl::version_option),
    Keyword("force-tlsv11", 0, ssl::version_option),
    Keyword("force-tlsv12", 0, ssl::version_option),
    Keyword("force-tlsv13", 0, ssl::version_option),
    Keyword("generate-certificates", 0, ssl::switch),
    Keyword("ktls", 1, ssl::ktls),
    Keyword("no-alpn", 0, ssl::switch),
    Keyword("no-ca-names", 0, ssl::switch),
    Keyword("no-sslv3", 0, ssl::version_option),
    Keyword("no-strict-sni", 0, ssl::switch),
    Keyword("no-tlsv10", 0, ssl::version_option),
    Keyword("no-tlsv11", 0, ssl::version_option),
    Keyword("no-tlsv12", 0, ssl::version_option),
    Keyword("no-tlsv13", 0, ssl::version_option),
    Keyword("no-tls-tickets", 0, ssl::switch),
    Keyword("sigalgs", 1, ssl::text),
    Keyword("ssl", 0, ssl::ssl),
    Keyword("ssl-min-ver", 1, ssl::version_limit),
    Keyword("ssl-max-ver", 1, ssl::version_limit),
    Keyword("strict-sni", 0, ssl::switch),
    Keyword("tls-tickets", 0, ssl::switch),
    Keyword("tls-ticket-keys", 1, ssl::tls_ticket_keys),
    Keyword("verify", 1, ssl::verify),
    Keyword("npn", 1, ssl::npn),
    Keyword("prefer-client-ciphers", 0, ssl::switch),
    Keyword("quic-force-retry", 0, ssl::switch),
    Keyword("quic-cc-algo", 1, ssl::quic_cc_algo),
    Keyword("quic-socket", 1, ssl::quic_socket),
    Keyword("level", 1, level),
    Keyword("expose-fd", 1, expose_fd),
    Keyword("severity-output", 1, severity_output),
    Keyword("accept-netscaler-cip", 1, netscaler_cip),
    Keyword("accept-proxy", 0, switch),
    Keyword("backlog", 1, count),
    Keyword("guid-prefix", 1, guid_prefix),
    Keyword("http-hardening", 1, http_hardening),
    Keyword("id", 1, id),
    Keyword("idle-ping", 1, idle_ping),
    Keyword("label", 1, label),
    Keyword("maxconn", 1, count),
    Keyword("name", 1, name),
    Keyword("nbconn", 1, nbconn),
    Keyword("nice", 1, nice),
    Keyword("process", 1, process),
    Keyword("proto", 1, proto),
    Keyword("shards", 1, shards),
    Keyword("thread", 1, thread),
    Keyword("cc", 1, cc),
    Keyword("defer-accept", 0, switch),
    Keyword("interface", 1, interface),
    Keyword("mss", 1, mss),
    Keyword("tcp-md5sig", 1, tcp_md5sig),
    Keyword("tcp-ss", 1, tcp_ss),
    Keyword("tcp-ut", 1, tcp_ut),
    Keyword("tfo", 0, switch),
    Keyword("transparent", 0, switch),
    Keyword("v4v6", 0, switch),
    Keyword("v6only", 0, switch),
    Keyword("namespace", 1, namespace),
    Keyword("gid", 1, gid),
    Keyword("group", 1, group),
    Keyword("mode", 1, mode),
    Keyword("uid", 1, uid),
    Keyword("user", 1, user),
];

/// An option that was found.
pub(crate) struct Found {
    name: &'static str,
    parse: Parser,
    /// Words it takes after itself.
    pub values: usize,
}

impl Found {
    pub(crate) fn apply(
        &self,
        options: &mut Options,
        bind: &mut BindLine,
        word: &[u8],
        value: &[u8],
    ) -> Result<(), Error> {
        (self.parse)(options, bind, word, value)
    }

    pub(crate) fn for_reverse(&self) -> bool {
        FOR_REVERSE.contains(&self.name)
    }
}

/// The option `word`, or what to suggest instead of it.
pub(crate) fn find_option(word: &[u8]) -> Result<Found, Option<&'static [u8]>> {
    // `name(...)` is looked up by its name.
    let name = word.split(|&c| c == b'(').next().unwrap_or_default();
    KEYWORDS
        .iter()
        .find(|k| k.0.as_bytes() == name)
        .map(|&Keyword(name, values, parse)| Found {
            name,
            parse,
            values,
        })
        .ok_or_else(|| {
            let known = KEYWORDS.iter().map(|k| k.0.as_bytes());
            best_match(word, known.filter(|&k| k != word))
        })
}

impl BindLine {
    /// Some address is one of reverse HTTP, which all are then.
    pub(crate) fn reverse(&self) -> bool {
        self.listen
            .iter()
            .any(|l| l.address.address == Address::Rhttp)
    }
}

/// `str2listener()`: the comma-separated addresses of a bind line. `prefix` is
/// that of `unix-bind` for the sockets of proxies.
pub(crate) fn parse_listeners(
    context: &mut Context,
    argument: &[u8],
    prefix: Option<&[u8]>,
) -> Result<Vec<Listen>, Vec<u8>> {
    let mut listen: Vec<Listen> = Vec::new();
    let mut rest = argument;
    // C goes on while something is left, so a trailing comma adds nothing.
    while !rest.is_empty() {
        let (text, next) = match rest.iter().position(|&c| c == b',') {
            Some(comma) => (&rest[..comma], &rest[comma + 1..]),
            None => (rest, &rest[rest.len()..]),
        };
        rest = next;
        let request = AddrRequest {
            opts: AddrOpts::RESOLVE
                | AddrOpts::PORT_OK
                | AddrOpts::PORT_MAND
                | AddrOpts::PORT_RANGE
                | AddrOpts::SOCKET_FD
                | AddrOpts::STREAM
                | AddrOpts::XPRT,
            want_protocol: true,
            path_prefix: prefix,
            experimental: context.global.experimental_allowed,
            ..AddrRequest::default()
        };
        let env = ParserEnv {
            env: context.env,
            system: context.system,
            gai: context.global.getaddrinfo,
        };
        let address = parse_address(text, &request, &env)?;
        context.global.experimental_used |= address.used_experimental;
        let reverse = |a: &Address| *a == Address::Rhttp;
        if listen
            .iter()
            .any(|l| reverse(&l.address.address) != reverse(&address.address))
        {
            return Err(b"Cannot mix reverse HTTP bind with others.\n".to_vec());
        }
        listen.push(Listen {
            text: text.to_vec(),
            address,
        });
    }
    Ok(listen)
}

fn missing(word: &[u8], what: &str) -> Vec<u8> {
    [b"'", word, b"' : missing ", what.as_bytes()].concat()
}

fn required<'a>(word: &[u8], value: &'a [u8], what: &str) -> Result<&'a [u8], Error> {
    if value.is_empty() {
        return Err(missing(word, what).into());
    }
    Ok(value)
}

fn level(_: &mut Options, bind: &mut BindLine, word: &[u8], value: &[u8]) -> Result<(), Error> {
    bind.level = match required(word, value, "level")? {
        b"user" => AccessLevel::User,
        b"operator" => AccessLevel::Operator,
        b"admin" => AccessLevel::Admin,
        _ => {
            return Err([
                b"'",
                word,
                b"' only supports 'user', 'operator', and 'admin' (got '",
                value,
                b"')",
            ]
            .concat()
            .into());
        }
    };
    Ok(())
}

fn expose_fd(_: &mut Options, bind: &mut BindLine, word: &[u8], value: &[u8]) -> Result<(), Error> {
    if required(word, value, "fd type")? != b"listeners" {
        return Err([
            b"'",
            word,
            b"' only supports 'listeners' (got '",
            value,
            b"')",
        ]
        .concat()
        .into());
    }
    bind.expose_listeners = true;
    Ok(())
}

fn severity_output(
    _: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Error> {
    bind.severity_output = match required(word, value, "severity format")? {
        b"none" => SeverityOutput::None,
        b"number" => SeverityOutput::Number,
        b"string" => SeverityOutput::String,
        _ => {
            return Err([
                b"'",
                word,
                b"' only supports 'none', 'number', and 'string' (got '",
                value,
                b"')",
            ]
            .concat()
            .into());
        }
    };
    Ok(())
}

/// The options without value.
fn switch(_: &mut Options, bind: &mut BindLine, word: &[u8], _: &[u8]) -> Result<(), Error> {
    let slot = match word.split(|&c| c == b'(').next().unwrap_or_default() {
        b"accept-proxy" => &mut bind.accept_proxy,
        b"defer-accept" => &mut bind.defer_accept,
        b"tfo" => &mut bind.tfo,
        b"transparent" => &mut bind.transparent,
        b"v4v6" => &mut bind.v4v6,
        _ => &mut bind.v6only,
    };
    *slot = true;
    Ok(())
}

/// `backlog` and `maxconn`
fn count(_: &mut Options, bind: &mut BindLine, word: &[u8], value: &[u8]) -> Result<(), Error> {
    let number = atol(required(word, value, "value")?) as i32;
    let is_backlog = word.starts_with(b"backlog");
    let Ok(number) = u32::try_from(number) else {
        let bound = if is_backlog { "> 0" } else { ">= 0" };
        let tail = format!("' : invalid value {number}, must be {bound}");
        return Err([b"'", word, tail.as_bytes()].concat().into());
    };
    if is_backlog {
        bind.backlog = number;
    } else {
        bind.max_conn = number;
    }
    Ok(())
}

fn netscaler_cip(
    _: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Error> {
    let number = atol(required(word, value, "value")?) as u32;
    if number == 0 {
        return Err([b"'", word, b"' : invalid value 0, must be >= 0"]
            .concat()
            .into());
    }
    bind.netscaler_cip = Some(number);
    Ok(())
}

fn id(options: &mut Options, bind: &mut BindLine, word: &[u8], value: &[u8]) -> Result<(), Error> {
    if bind.sockets() != 1 {
        return Err([b"'", word, b"' can only be used with a single socket"]
            .concat()
            .into());
    }
    if value.is_empty() {
        return Err([b"'", word, b"' : expects an integer argument"]
            .concat()
            .into());
    }
    let (number, used) = strtol(value, 10);
    if used != value.len() {
        return Err([
            b"'",
            word,
            b"' : expects an integer argument, found '",
            value,
            b"'",
        ]
        .concat()
        .into());
    }
    let Some(number) = u32::try_from(number as i32).ok().filter(|&n| n > 0) else {
        return Err([b"'", word, b"' : custom id has to be > 0"].concat().into());
    };
    if let Some(other) = options.others.iter().find(|b| b.id == Some(number)) {
        let head = format!("' : custom id {number} already used at ");
        let at = format!(":{} ('bind ", other.line);
        return Err([
            b"'",
            word,
            head.as_bytes(),
            &other.file,
            at.as_bytes(),
            &other.argument,
            b"')",
        ]
        .concat()
        .into());
    }
    bind.id = Some(number);
    Ok(())
}

fn name(_: &mut Options, bind: &mut BindLine, word: &[u8], value: &[u8]) -> Result<(), Error> {
    bind.name = Some(required(word, value, "name")?.to_vec());
    Ok(())
}

fn interface(_: &mut Options, bind: &mut BindLine, word: &[u8], value: &[u8]) -> Result<(), Error> {
    bind.interface = Some(required(word, value, "interface name")?.to_vec());
    Ok(())
}

fn mss(_: &mut Options, bind: &mut BindLine, word: &[u8], value: &[u8]) -> Result<(), Error> {
    let mss = atol(required(word, value, "MSS value")?) as i32;
    if mss == 0 || mss.unsigned_abs() > 65535 {
        return Err([
            b"'",
            word,
            b"' : expects an MSS with and absolute value between 1 and 65535",
        ]
        .concat()
        .into());
    }
    bind.mss = mss;
    Ok(())
}

fn tcp_ut(
    options: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Error> {
    let value = required(word, value, "TCP User Timeout value")?;
    let parsed = parse_time(value, TimeUnit::Millis);
    options.notes.extend(
        parsed
            .warning
            .map(|w| Note::Warning(w.strip_suffix(b"\n").unwrap_or(&w).to_vec())),
    );
    bind.tcp_user_timeout = parsed.value.map_err(|error| {
        let limit = match error {
            TimeError::Overflow => "' (maximum value is 2147483647 ms or ~24.8 days)".to_string(),
            TimeError::Underflow => "' (minimum non-null value is 1 ms)".to_string(),
            TimeError::Invalid(_) => {
                return [b"'", word, b"' : expects a positive delay in milliseconds"].concat();
            }
        };
        let kind: &[u8] = if error == TimeError::Overflow {
            b"overflow"
        } else {
            b"underflow"
        };
        [
            b"timer ",
            kind,
            b" in argument '",
            value,
            b"' to '",
            word,
            limit.as_bytes(),
        ]
        .concat()
    })?;
    Ok(())
}

fn mode(_: &mut Options, bind: &mut BindLine, word: &[u8], value: &[u8]) -> Result<(), Error> {
    let (mode, used) = strtol(value, 8);
    bind.mode = mode as u32;
    if value.is_empty() || used != value.len() {
        return Err([
            b"'",
            word,
            b"' : missing or invalid mode '",
            value,
            b"' (octal integer expected)",
        ]
        .concat()
        .into());
    }
    Ok(())
}

/// A numeric id, where -1 means none.
fn owner(value: &[u8]) -> Option<u32> {
    Some(atol(value) as u32).filter(|&v| v != u32::MAX)
}

fn uid(_: &mut Options, bind: &mut BindLine, word: &[u8], value: &[u8]) -> Result<(), Error> {
    bind.uid = owner(required(word, value, "value")?);
    Ok(())
}

fn gid(_: &mut Options, bind: &mut BindLine, word: &[u8], value: &[u8]) -> Result<(), Error> {
    bind.gid = owner(required(word, value, "value")?);
    Ok(())
}

fn user(
    options: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Error> {
    let value = required(word, value, "user name")?;
    let uid = options.system.user_id(value).map_err(|_| {
        Error::Fatal([b"'", word, b"' : unknown user name '", value, b"'"].concat())
    })?;
    bind.uid = Some(uid);
    Ok(())
}

fn group(
    options: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Error> {
    let value = required(word, value, "group name")?;
    let gid = options.system.group_id(value).map_err(|_| {
        Error::Fatal([b"'", word, b"' : unknown group name '", value, b"'"].concat())
    })?;
    bind.gid = Some(gid);
    Ok(())
}

fn guid_prefix(
    _: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Error> {
    if value.is_empty() {
        return Err([b"'", word, b"' : expects an argument"].concat().into());
    }
    bind.guid_prefix = Some(value.to_vec());
    Ok(())
}

fn http_hardening(
    options: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Error> {
    if value.is_empty() {
        return Err([b"'", word, b"' : expects a profile name as argument"]
            .concat()
            .into());
    }
    bind.hardening = if value == b"auto" {
        None
    } else {
        Some(options.hardening.lookup(value).ok_or_else(|| {
            Error::Fatal(
                [
                    b"'",
                    word,
                    b"' : unknown http-hardening profile '",
                    value,
                    b"' (it must be declared before)",
                ]
                .concat(),
            )
        })?)
    };
    Ok(())
}

fn idle_ping(
    options: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Error> {
    if value.is_empty() {
        return Err([b"'", word, b"' expects an argument."].concat().into());
    }
    let parsed = parse_time(value, TimeUnit::Millis);
    options.notes.extend(
        parsed
            .warning
            .map(|w| Note::Warning(w.strip_suffix(b"\n").unwrap_or(&w).to_vec())),
    );
    bind.idle_ping = parsed.value.map_err(|error| {
        let (kind, limit): (&[u8], &str) = match error {
            TimeError::Overflow => (b"overflow", "maximum value is 2147483647 ms (~24.8 days)"),
            TimeError::Underflow => (b"underflow", "minimum non-null value is 1 ms"),
            TimeError::Invalid(at) => {
                let bad = value.get(at..=at).unwrap_or_default();
                return Error::Fatal(
                    [
                        b"unexpected character '",
                        bad,
                        b"' in '",
                        word,
                        b"' argument on bind line.",
                    ]
                    .concat(),
                );
            }
        };
        let tail = format!("> on bind line, {limit}.");
        Error::Fatal(
            [
                b"timer ",
                kind,
                b" in argument <",
                value,
                b"> to <",
                word,
                tail.as_bytes(),
            ]
            .concat(),
        )
    })?;
    Ok(())
}

fn label(_: &mut Options, bind: &mut BindLine, word: &[u8], value: &[u8]) -> Result<(), Error> {
    bind.label = Some(required(word, value, "label")?.to_vec());
    Ok(())
}

fn nbconn(
    options: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Error> {
    if !options.experimental_allowed {
        return Err([
            b"'",
            word,
            b"' is experimental, must be allowed via a global 'expose-experimental-directives'",
        ]
        .concat()
        .into());
    }
    options.experimental_used = true;
    if !bind.reverse() {
        return Err([b"'", word, b"' : only valid for reverse HTTP listeners."]
            .concat()
            .into());
    }
    if value.is_empty() {
        return Err([b"'", word, b"' : missing value."].concat().into());
    }
    let number = atol(value) as i32;
    let Some(number) = u32::try_from(number).ok().filter(|&n| n > 0) else {
        let tail = format!("' : invalid value {number}, must be > 0.");
        return Err([b"'", word, tail.as_bytes()].concat().into());
    };
    bind.nbconn = number;
    Ok(())
}

fn nice(_: &mut Options, bind: &mut BindLine, word: &[u8], value: &[u8]) -> Result<(), Error> {
    let number = atol(required(word, value, "value")?) as i32;
    if !(-1024..=1024).contains(&number) {
        let tail = format!("' : invalid value {number}, allowed range is -1024..1024");
        return Err([b"'", word, tail.as_bytes()].concat().into());
    }
    bind.nice = number;
    Ok(())
}

fn process(_: &mut Options, _: &mut BindLine, _: &[u8], value: &[u8]) -> Result<(), Error> {
    Err([
        b"'process ",
        value,
        b"' on 'bind' lines is not supported anymore, please use 'thread' instead.",
    ]
    .concat()
    .into())
}

/// `get_mux_proto()`. Whether it suits the line is checked with the proxy.
fn proto(
    options: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Error> {
    required(word, value, "value")?;
    bind.mux = MUXES.iter().find(|m| m.name.as_bytes() == value);
    let Some(mux) = bind.mux else {
        return Err([b"'", word, b"' :  unknown MUX protocol '", value, b"'"]
            .concat()
            .into());
    };
    if mux.experimental {
        if !options.experimental_allowed {
            return Err([
                b"'",
                word,
                b"' : '",
                value,
                b"' protocol is experimental, must be allowed via a global \
                  'expose-experimental-directives'.",
            ]
            .concat()
            .into());
        }
        options.experimental_used = true;
    }
    Ok(())
}

fn shards(_: &mut Options, bind: &mut BindLine, word: &[u8], value: &[u8]) -> Result<(), Error> {
    bind.shards = match required(word, value, "value")? {
        b"by-thread" => BindShards::ByThread,
        b"by-group" => BindShards::ByGroup,
        _ => {
            let number = atol(value) as i32;
            if !(1..=MAX_THREADS as i32).contains(&number) {
                let tail = format!(
                    "' : invalid value {number}, allowed range is 1..{MAX_THREADS} or 'by-thread'"
                );
                return Err([b"'", word, tail.as_bytes()].concat().into());
            }
            BindShards::Count(number as u32)
        }
    };
    bind.shards_given = true;
    Ok(())
}

/// Several `thread` options add up.
fn thread(_: &mut Options, bind: &mut BindLine, word: &[u8], value: &[u8]) -> Result<(), Error> {
    bind.threads.add(value)?;
    if bind.reverse() && bind.threads.groups() >= 2 {
        return Err([
            b"'",
            word,
            b"' : reverse HTTP bind cannot span multiple thread groups.",
        ]
        .concat()
        .into());
    }
    Ok(())
}

fn cc(_: &mut Options, bind: &mut BindLine, word: &[u8], value: &[u8]) -> Result<(), Error> {
    let what = "TCP congestion control algorithm";
    bind.cc = Some(required(word, value, what)?.to_vec());
    Ok(())
}

/// `TCP_MD5SIG_MAXKEYLEN`
const MD5_KEY: usize = 80;

fn tcp_md5sig(
    _: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Error> {
    let value = required(word, value, "TCP MD5 signature password")?;
    bind.tcp_md5sig = None;
    if value.len() > MD5_KEY {
        let tail = format!("' : password too long (at most {MD5_KEY} characters expected)");
        return Err(Error::Alert([b"'", word, tail.as_bytes()].concat()));
    }
    bind.tcp_md5sig = Some(value.to_vec());
    Ok(())
}

fn tcp_ss(_: &mut Options, bind: &mut BindLine, word: &[u8], value: &[u8]) -> Result<(), Error> {
    let number = if value.first().is_some_and(u8::is_ascii_digit) {
        atol(value) as i32
    } else {
        -1
    };
    let Some(number) = u8::try_from(number).ok().filter(|&n| n <= 2) else {
        return Err([
            b"'",
            word,
            b"' : TCP Save SYN option expects an integer argument from 0 to 2",
        ]
        .concat()
        .into());
    };
    bind.tcp_ss = number;
    Ok(())
}

/// `netns_store_insert()` opens the namespace's file.
fn namespace(
    options: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Error> {
    let value = required(word, value, "namespace id")?;
    let path = [b"/var/run/netns/", value].concat();
    let missing = crate::tls::read(options.system, &path);
    if missing.is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
        options.alert(&[b"Cannot open namespace '", value, b"'."]);
        return Err(Error::Unexplained);
    }
    bind.namespace = Some(value.to_vec());
    Ok(())
}
