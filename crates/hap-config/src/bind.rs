//! `bind` lines and their options, which `stats socket` shares.
//! C: cfgparse.c: str2listener(); listener.c, cfgparse-tcp.c,
//! cfgparse-unix.c, cli.c: bind keywords

mod certificates;
mod checks;
mod f_use;
mod options;
mod ssl;
#[cfg(test)]
mod tests;
mod threads;

use hap_core::addr::{AddrOpts, AddrRequest, Address, ParsedAddr, parse_address};
use hap_core::fingerprint::best_match;
use hap_core::netns::Netns;
use std::sync::Arc;

use hap_http::h1::LiveHardening;
use hap_tls::store::Report;

use crate::certificates::{self as loaded, Certificates};
use crate::env::Environment;
use crate::global::{Global, SslGlobal};
use crate::global::{ParserEnv, Shards, System};
use crate::parse::Context;
use crate::proxy::server::Mux;
use crate::sections::hardening::Profiles;
use crate::sections::namespaces::Namespaces;

pub use certificates::{CliBrackets, Instance};
pub(crate) use checks::{EntryVersions, Frontend, finalize, finish_line, prepare};
pub(crate) use f_use::{FUse, finish_f_use, parse_f_use};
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
    /// The `master-socket` of a worker: no stop or pause closes it, and the
    /// end of what it receives is the end of the master (`BC_O_NOSTOP`).
    pub unstoppable: bool,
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
    pub hardening: Option<LiveHardening>,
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
    pub namespace: Option<Arc<Netns>>,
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
    /// Worth a warning; the options go on.
    Warning(Vec<u8>),
    /// C says nothing more than which option it was.
    Unexplained,
}

impl From<Vec<u8>> for Error {
    fn from(message: Vec<u8>) -> Error {
        Error::Fatal(message)
    }
}

/// What an option may look at besides its line.
pub(crate) struct Options<'a> {
    pub system: &'a dyn System,
    /// The other `bind` lines of the frontend.
    pub others: &'a [BindLine],
    hardening: &'a Profiles,
    /// The namespaces read so far, and those this line is the first to name.
    namespaces: Option<&'a Namespaces>,
    pub opened: Vec<Arc<Netns>>,
    pub experimental_allowed: bool,
    /// An option that is experimental was used.
    pub experimental_used: bool,
    pub h2_frontend: bool,
    pub quic_interop: bool,
    /// What the `global` section says about TLS.
    pub ssl: &'a SslGlobal,
    /// Where `@system-ca` points.
    ca_dir: &'a [u8],
    env: &'a Environment,
    /// Taken out of the settings while the option loads into it.
    certificates: Certificates,
    /// Messages of its own that an option prints, before what it returns.
    notes: Vec<Report>,
}

impl<'a> Options<'a> {
    /// `certificates` are those of `context`, which [`Effects::apply`] puts
    /// back.
    pub(crate) fn new(
        context: &'a Context,
        others: &'a [BindLine],
        certificates: Certificates,
    ) -> Options<'a> {
        Options {
            ca_dir: context.env.get(b"SSL_CERT_DIR").unwrap_or(loaded::CA_DIR),
            certificates,
            env: context.env,
            ssl: &context.global.ssl,
            system: context.system,
            others,
            hardening: &context.sections.hardening,
            namespaces: Some(&context.sections.namespaces),
            opened: Vec::new(),
            experimental_allowed: context.global.experimental_allowed,
            experimental_used: false,
            h2_frontend: context.global.tune.h2_frontend,
            quic_interop: context.global.quic.interop,
            notes: Vec::new(),
        }
    }

    pub(crate) fn alert(&mut self, parts: &[&[u8]]) {
        self.notes.push(Report {
            alert: true,
            message: parts.concat(),
        });
    }

    fn say(&mut self, reports: Vec<Report>) {
        self.notes.extend(reports);
    }

    /// For a line the command line reads while the process runs.
    fn detached(
        global: &'a Global,
        system: &'a dyn System,
        env: &'a Environment,
        hardening: &'a Profiles,
    ) -> Options<'a> {
        Options {
            ca_dir: loaded::CA_DIR,
            certificates: Certificates::default(),
            env,
            ssl: &global.ssl,
            system,
            others: &[],
            hardening,
            namespaces: None,
            opened: Vec::new(),
            experimental_allowed: global.experimental_allowed,
            experimental_used: false,
            h2_frontend: global.tune.h2_frontend,
            quic_interop: global.quic.interop,
            notes: Vec::new(),
        }
    }

    /// The entry of a namespace which has been named already.
    pub(crate) fn netns(&self, name: &[u8]) -> Option<Arc<Netns>> {
        let known = self.namespaces.and_then(|n| n.lookup(name));
        known.or_else(|| self.opened.iter().find(|n| n.name == name).cloned())
    }

    pub(crate) fn effects(self) -> Effects {
        Effects {
            opened: self.opened,
            experimental: self.experimental_used,
            certificates: self.certificates,
            notes: self.notes,
        }
    }
}

/// What an option did besides changing its line.
pub(crate) struct Effects {
    opened: Vec<Arc<Netns>>,
    experimental: bool,
    certificates: Certificates,
    notes: Vec<Report>,
}

impl Effects {
    pub(crate) fn apply(self, context: &mut Context) {
        context.global.experimental_used |= self.experimental;
        context.global.tls = self.certificates;
        for netns in self.opened {
            context.sections.namespaces.insert(netns);
        }
        for (name, file, line) in std::mem::take(&mut context.global.tls.store.acme_uses) {
            context.sections.acme.used(&name, &file, line);
        }
        for note in self.notes {
            let message = loaded::message(&note.message);
            if note.alert {
                context.diag.alert(message);
            } else {
                context.diag.warning(message);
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

/// The keywords of TLS, which `-dK` marks. With [`OTHER_KEYWORDS`] they are in C's registration order, which
/// decides between equally good suggestions.
const TLS_KEYWORDS: &[Keyword] = &[
    Keyword("allow-0rtt", 0, ssl::switch),
    Keyword("alpn", 1, ssl::alpn),
    Keyword("ca-file", 1, certificates::store),
    Keyword("ca-verify-file", 1, certificates::store),
    Keyword("ca-ignore-err", 1, ssl::ignore_errors),
    Keyword("ca-sign-file", 1, ssl::ca_sign_file),
    Keyword("ca-sign-pass", 1, ssl::text),
    Keyword("ciphers", 1, ssl::text),
    Keyword("ciphersuites", 1, ssl::text),
    Keyword("client-sigalgs", 1, ssl::text),
    Keyword("crl-file", 1, certificates::store),
    Keyword("crt", 1, certificates::crt),
    Keyword("crt-ignore-err", 1, ssl::ignore_errors),
    Keyword("crt-list", 1, certificates::crt_list),
    Keyword("curves", 1, ssl::text),
    Keyword("default-crt", 1, certificates::crt),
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
];

/// Those which C does not register for TLS.
const OTHER_KEYWORDS: &[Keyword] = &[
    Keyword("quic-force-retry", 0, ssl::switch),
    Keyword("quic-cc-algo", 1, ssl::quic_cc_algo),
    Keyword("quic-socket", 1, ssl::quic_socket),
    Keyword("level", 1, options::level),
    Keyword("expose-fd", 1, options::expose_fd),
    Keyword("severity-output", 1, options::severity_output),
    Keyword("accept-netscaler-cip", 1, options::netscaler_cip),
    Keyword("accept-proxy", 0, options::switch),
    Keyword("backlog", 1, options::count),
    Keyword("guid-prefix", 1, options::guid_prefix),
    Keyword("http-hardening", 1, options::http_hardening),
    Keyword("id", 1, options::id),
    Keyword("idle-ping", 1, options::idle_ping),
    Keyword("label", 1, options::label),
    Keyword("maxconn", 1, options::count),
    Keyword("name", 1, options::name),
    Keyword("nbconn", 1, options::nbconn),
    Keyword("nice", 1, options::nice),
    Keyword("process", 1, options::process),
    Keyword("proto", 1, options::proto),
    Keyword("shards", 1, options::shards),
    Keyword("thread", 1, options::thread),
    Keyword("cc", 1, options::cc),
    Keyword("defer-accept", 0, options::switch),
    Keyword("interface", 1, options::interface),
    Keyword("mss", 1, options::mss),
    Keyword("tcp-md5sig", 1, options::tcp_md5sig),
    Keyword("tcp-ss", 1, options::tcp_ss),
    Keyword("tcp-ut", 1, options::tcp_ut),
    Keyword("tfo", 0, options::switch),
    Keyword("transparent", 0, options::switch),
    Keyword("v4v6", 0, options::switch),
    Keyword("v6only", 0, options::switch),
    Keyword("namespace", 1, options::namespace),
    Keyword("gid", 1, options::gid),
    Keyword("group", 1, options::group),
    Keyword("mode", 1, options::mode),
    Keyword("uid", 1, options::uid),
    Keyword("user", 1, options::user),
];

/// Keywords which are read as C reads them, but with which nothing starts, so `-dK` does not list them.
const UNSERVED: &[&str] = &[
    "cc",
    "idle-ping",
    "ktls",
    "namespace",
    "nice",
    "npn",
    "tcp-ss",
];

fn keywords() -> impl Iterator<Item = &'static Keyword> {
    TLS_KEYWORDS.iter().chain(OTHER_KEYWORDS)
}

/// The keywords `-dK` lists, those of TLS or the others, with the words each takes.
pub(crate) fn listed(tls: bool) -> impl Iterator<Item = (&'static str, isize)> {
    let table = if tls { TLS_KEYWORDS } else { OTHER_KEYWORDS };
    table
        .iter()
        .filter(|k| !UNSERVED.contains(&k.0))
        .map(|k| (k.0, k.1.cast_signed()))
}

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
    keywords()
        .find(|k| k.0.as_bytes() == name)
        .map(|&Keyword(name, values, parse)| Found {
            name,
            parse,
            values,
        })
        .ok_or_else(|| {
            let known = keywords().map(|k| k.0.as_bytes());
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

/// The keywords `-dK` lists for `crt-list` lines.
pub(crate) fn listed_brackets() -> impl Iterator<Item = (&'static str, isize)> {
    certificates::listed()
}

/// `str2listener()`: the comma-separated addresses of a bind line. `prefix` is
/// that of `unix-bind` for the sockets of proxies.
pub(crate) fn parse_listeners(
    context: &mut Context,
    argument: &[u8],
    prefix: Option<&[u8]>,
) -> Result<Vec<Listen>, Vec<u8>> {
    parse_addresses(context, argument, prefix, AddrOpts::STREAM)
}

/// `str2receiver()`: the same for the datagram sockets of a `dgram-bind` line.
pub(crate) fn parse_receivers(
    context: &mut Context,
    argument: &[u8],
    prefix: Option<&[u8]>,
) -> Result<Vec<Listen>, Vec<u8>> {
    parse_addresses(context, argument, prefix, AddrOpts::DGRAM)
}

fn parse_addresses(
    context: &mut Context,
    argument: &[u8],
    prefix: Option<&[u8]>,
    kind: AddrOpts,
) -> Result<Vec<Listen>, Vec<u8>> {
    let mut listen = Vec::new();
    add_addresses(context, argument, prefix, kind, &mut listen)?;
    Ok(listen)
}

/// [`parse_listeners`] onto the listeners a line has already, which keeps
/// those read before an address that cannot be.
pub(crate) fn add_listeners(
    context: &mut Context,
    argument: &[u8],
    prefix: Option<&[u8]>,
    listen: &mut Vec<Listen>,
) -> Result<(), Vec<u8>> {
    add_addresses(context, argument, prefix, AddrOpts::STREAM, listen)
}

fn add_addresses(
    context: &mut Context,
    argument: &[u8],
    prefix: Option<&[u8]>,
    kind: AddrOpts,
    listen: &mut Vec<Listen>,
) -> Result<(), Vec<u8>> {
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
                | kind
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
    Ok(())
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
