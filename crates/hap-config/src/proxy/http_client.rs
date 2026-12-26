//! The internal proxies which requests of the proxy's own go through: two
//! servers each, one of them with TLS, and the rules which resolve the host of
//! a request. One is for the command line and Lua, the others are those of
//! OCSP's updates and checks, which differ in their names.
//! C: http_client.c: httpclient_create_proxy, httpclient_resolve_init,
//! httpclient_postcheck_proxy

use hap_sample::logformat::LogFormat;

use super::connections::RetryOn;
use super::http_rules::{self, RuleSet};
use super::logging::{Format, FormatLine};
use super::options::Flags;
use super::server::Name;
use super::{Caps, Mode, Proxy, Timeouts, keywords};
use crate::global::{AddressFamily, ServerVerify};
use crate::parse::{Context, Statement};

/// The name of the proxy which the command line and Lua use.
pub const NAME: &[u8] = b"<HTTPCLIENT>";
pub const OCSP_UPDATE: &[u8] = b"<OCSP-UPDATE>";
/// All of them, in the order C makes them.
pub const PROXIES: [&[u8]; 3] = [NAME, OCSP_UPDATE, b"<CLT-OCSP-CHK>"];
/// Its server without TLS, and the one with.
pub const RAW_SERVER: &[u8] = b"<HTTPCLIENT>";
pub const TLS_SERVER: &[u8] = b"<HTTPSCLIENT>";

const LOG_FORMAT: &[u8] = b"%ci:%cp [%tr] %ft -/- %TR/%Tw/%Tc/%Tr/%Ta %ST %B %CC %CS %tsc \
%ac/%fc/%bc/%sc/%rc %sq/%bq %hr %hs %{+Q}r";

/// The client of the `acme` sections, whose requests are logged as going to a
/// server with TLS.
pub const ACME: &[u8] = b"<ACME>";

const ACME_LOG_FORMAT: &[u8] = b"%ci:%cp [%tr] %ft -/- %TR/%Tw/%Tc/%Tr/%Ta %ST %B %CC %CS %tsc \
%ac/%fc/%bc/%sc/%rc %sq/%bq %hr %hs %{+Q}r %[bc_err]/%[ssl_bc_err,hex]/%[ssl_c_err]/\
%[ssl_c_ca_err]/%[ssl_bc_is_resumed] %[ssl_bc_sni]/%[ssl_bc_protocol]/%[ssl_bc_cipher]";

const CA_FILE: &[u8] = b"@system-ca";

fn words(line: &[&[u8]]) -> Statement {
    Statement::from_words(line.iter().map(|w| w.to_vec()).collect())
}

/// Adds a server of the proxy, under a name no line could give it.
fn add_server(context: &mut Context, proxy: &mut Proxy, name: &[u8], options: &[&[u8]]) {
    let mut line: Vec<&[u8]> = vec![b"server", b"client", b"0.0.0.0", b"weight", b"0"];
    line.extend_from_slice(options);
    let before = proxy.servers.len();
    keywords::server_line(context, proxy, &words(&line), "backend");
    if proxy.servers.len() > before
        && let Some(server) = proxy.servers.last_mut()
    {
        server.name = Name::from(name.to_vec());
    }
}

/// The rules which give a request the address of its host, in the order they
/// run.
fn resolve_rules(context: &mut Context, proxy: &mut Proxy) {
    let tune = &context.global.httpclient;
    let id = tune
        .resolvers_id
        .clone()
        .unwrap_or_else(|| b"default".to_vec());
    let mut action = [b"do-resolve(txn.hc_ip,", &id[..]].concat();
    match tune.prefer {
        Some(AddressFamily::Ipv4) => action.extend_from_slice(b",ipv4"),
        Some(AddressFamily::Ipv6) => action.extend_from_slice(b",ipv6"),
        None => {}
    }
    action.push(b')');
    let unresolved: [&[u8]; 7] = [
        b"if",
        b"{",
        b"var(txn.hc_ip)",
        b"-m",
        b"ip",
        b"0.0.0.0",
        b"}",
    ];
    let rules: [Vec<&[u8]>; 5] = [
        vec![b"set-var(txn.hc_ip)", b"dst"],
        [&[&action[..], b"hdr(Host),host_only"][..], &unresolved].concat(),
        [&[&b"return"[..], b"status", b"503"][..], &unresolved].concat(),
        vec![b"capture", b"var(txn.hc_ip)", b"len", b"40"],
        vec![b"set-dst", b"var(txn.hc_ip)"],
    ];
    for rule in rules {
        let line = [&[&b"http-request"[..]][..], &rule].concat();
        http_rules::add(context, proxy, RuleSet::Request, &words(&line));
    }
}

/// The proxy `name` as C's pre-check makes it, to be checked with the others.
/// `resolves` says that the section its rule names exists.
pub(crate) fn make(context: &mut Context, name: &[u8], resolves: bool) -> Proxy {
    let global = &*context.global;
    let tune = global.httpclient.clone();
    let mut proxy = Proxy::internal(name, Caps::LISTEN | Caps::INT, 0);
    proxy.mode = Mode::Http;
    proxy.explicit_mode = true;
    proxy.file = b"httpclient".to_vec();
    proxy.uuid = u32::MAX;
    proxy.retries = tune.retries;
    proxy.timeouts = Timeouts {
        connect: tune.connect_timeout_ms,
        ..Timeouts::default()
    };
    let flags = Flags::HTTP_BUFFER_REQUEST | Flags::INDEPENDENT_STREAMS;
    proxy.options.on |= flags;
    if name == OCSP_UPDATE {
        proxy.options.on |= Flags::DONTLOG_NORMAL;
    }
    proxy.connections.retry_on = RetryOn::CONN_FAILED | RetryOn::DISCONNECTED | RetryOn::TIMEOUT;
    // The `log` lines of `global`.
    proxy.logging.loggers = global.loggers.clone();
    proxy.logging.format = Some(FormatLine {
        format: Format::Text(match name {
            ACME => ACME_LOG_FORMAT.to_vec(),
            _ => LOG_FORMAT.to_vec(),
        }),
        file: b"httpclient".to_vec(),
        line: 0,
        compiled: None::<Box<LogFormat>>,
    });

    add_server(context, &mut proxy, RAW_SERVER, &[]);

    let verify: &[u8] = match tune.ssl_verify {
        ServerVerify::None => b"none",
        _ => b"required",
    };
    let ca = tune.ca_file.as_deref().unwrap_or(CA_FILE);
    let mut options: Vec<&[u8]> = vec![
        b"ssl",
        b"alpn",
        b"h2,http/1.1",
        b"sni",
        b"req.hdr(host),field(1,:)",
        b"verify",
        verify,
    ];
    let required = tune.ssl_verify != ServerVerify::None;
    if required {
        options.extend([&b"ca-file"[..], ca]);
    }
    // Without settings for it a CA file which cannot be loaded leaves the
    // client without TLS; with them the start has ended before.
    let loads = !required || tune.ssl_configured || super::server::ca_loads(context, ca);
    if loads {
        add_server(context, &mut proxy, TLS_SERVER, &options);
    }

    if !tune.resolvers_disabled && resolves {
        resolve_rules(context, &mut proxy);
    }
    proxy
}
