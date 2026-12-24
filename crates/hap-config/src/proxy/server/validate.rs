//! What can only be said about servers once everything has been read.
//! C: proxy.c: proxy_finalize(), server.c: srv_apply_track(), srv_postinit(),
//! check.c: init_srv_check(), ssl_sock.c: ssl_sock_prepare_srv_ssl_ctx()

use std::net::IpAddr;

use hap_core::addr::{Address, ParsedAddr, SockType};
use hap_tls::algorithms;
use hap_tls::store::Store;

use super::Server;
use super::settings::{MuxMode, ProxyProtocol, SslSettings, TlsVersions, UseSource, Verify};
use super::target::{Prefix, lossy};
use crate::certificates::{self, Files};
use crate::diag::{Diagnostics, ErrorCode};
use crate::global::{Global, ServerVerify};
use crate::proxy::connections::RetryOn;
use crate::proxy::options::Check;
use crate::proxy::{Caps, Mode, Proxy};

/// How the checks of a proxy's servers went.
pub(in crate::proxy) struct Outcome {
    pub errors: usize,
    /// The proxy's checks end here.
    pub stopped: bool,
}

/// The server of the built-in HTTP client, which C checks after all others.
pub(in crate::proxy) const HTTP_CLIENT: &[u8] = b"'server <HTTPCLIENT>/<HTTPCLIENT>' : ";

/// The checks of the servers of `list[at]`. `fatal` says that something was
/// fatal before, such as a `healthcheck` that was not found, after which every
/// proxy gives up at its first server (`proxy_finalize()` looks at the error
/// code it was handed); it is set when a check is not found here.
pub(in crate::proxy) fn check_servers(
    list: &mut [Proxy],
    at: usize,
    global: &Global,
    files: Files,
    store: &mut Store,
    diag: &mut Diagnostics,
    fatal: &mut bool,
) -> Outcome {
    let mut errors = 0;
    let give_up = |errors| Outcome {
        errors,
        stopped: true,
    };
    for index in 0..list[at].servers.len() {
        let proxy = &mut list[at];
        let settings = &mut proxy.servers[index].settings;
        if settings.min_conn > settings.max_conn {
            settings.max_conn = settings.min_conn;
        } else if settings.max_conn != 0 && settings.min_conn == 0 {
            settings.min_conn = settings.max_conn;
        }
        let server = &proxy.servers[index];
        let mut prefix = Prefix::new(server.label(&proxy.name));

        if let Some(section) = &server.settings.check.healthcheck {
            // There are no `healthcheck` sections yet.
            let place = format!(":{}]: healthcheck section '", server.line);
            let message = [
                b"parsing [",
                &server.file[..],
                place.as_bytes(),
                section,
                b"' not found for server '",
                &server.name,
                b"'.",
            ]
            .concat();
            prefix.alert(diag, &message);
            *fatal = true;
            return give_up(errors);
        }
        if *fatal {
            // Nothing has used up what was to go in front of a message.
            diag.set_context(server.label(&proxy.name));
            return give_up(errors);
        }

        let ssl = &server.settings.ssl;
        if ssl.enabled == 1
            || server.settings.check.use_ssl == 1
            || (ssl.inherited && ssl.enabled != 1)
        {
            errors += check_tls(proxy, server, global, files, store, &mut prefix, diag);
        }

        let replayable = RetryOn::DISCONNECTED | RetryOn::TIMEOUT;
        if server.settings.fast_open && !proxy.connections.retry_on.contains(replayable) {
            prefix.warning(
                diag,
                b"server has tfo activated, the backend should be configured with at least \
                  'conn-failure', 'empty-response' and 'response-timeout' or we wouldn't be able \
                  to retry the connection on failure.",
            );
        }

        if server.settings.track.is_some() {
            match track(list, at, index) {
                Ok(target) => list[at].servers[index].tracked = Some(target),
                Err(message) => {
                    prefix.alert(diag, &message);
                    errors += 1;
                }
            }
        }
    }

    Outcome {
        errors,
        stopped: false,
    }
}

/// Whether the servers fit the proxy's mode, which C looks at after the rules.
/// Returns the number of errors.
pub(in crate::proxy) fn check_modes(proxy: &mut Proxy, diag: &mut Diagnostics) -> usize {
    let mut errors = 0;
    let http = proxy.mode == Mode::Http;
    let about = format!("{} '{}' : ", proxy.type_name(), lossy(&proxy.name));
    for server in &mut proxy.servers {
        if !http && server.settings.redirect.is_some() {
            diag.alert(format!(
                "{about}server cannot have cookie or redirect prefix in non-HTTP mode."
            ));
            errors += 1;
        }
        if !http && server.settings.cookie.is_some() {
            diag.warning(format!(
                "{about}ignoring cookie for server '{}' as HTTP mode is disabled.",
                lossy(&server.name)
            ));
        }
        if server.map_ports && proxy.persistence.rdp {
            diag.warning(format!(
                "{about}RDP cookie persistence will not work for server '{}' because it lacks \
                 an explicit port number.",
                lossy(&server.name)
            ));
        }
        if !http
            && let Some(UseSource::Header { name, occurrence }) = &mut server.settings.source.usesrc
            && *occurrence != 0
        {
            *occurrence = 0;
            diag.warning(format!(
                "{about}server {} cannot use header {} as source IP in non-HTTP mode.",
                lossy(&server.name),
                lossy(name)
            ));
        }
        if !http && server.address.address == Address::Rhttp {
            diag.alert(format!(
                "{about}server {} uses reverse HTTP addressing which can only be used with HTTP \
                 mode.",
                lossy(&server.name)
            ));
            return errors + 1;
        }
    }

    let kind = match proxy.mode {
        Mode::Http => MuxMode::Http,
        Mode::Spop => MuxMode::Spop,
        _ => MuxMode::Tcp,
    };
    for server in &proxy.servers {
        let Some(mux) = server.settings.mux else {
            continue;
        };
        if mux.mode != kind || mux.framed {
            let tail = format!("' at [{}:{}].", lossy(&server.file), server.line);
            diag.alert(format!(
                "{about}MUX protocol '{}' is not usable for server '{}{tail}",
                mux.name,
                lossy(&server.name)
            ));
            errors += 1;
        }
    }
    errors
}

/// What messages call a server and its proxy.
#[derive(Clone, Copy)]
struct Names<'a> {
    kind: &'static str,
    proxy: &'a [u8],
    server: &'a [u8],
}

/// The TLS versions the server is left with.
fn check_versions(
    names: Names,
    versions: TlsVersions,
    prefix: &mut Prefix,
    diag: &mut Diagnostics,
) -> usize {
    let mut disabled = versions.disabled;
    if disabled != 0 && (versions.min != 0 || versions.max != 0) {
        prefix.warning(
            diag,
            b"no-sslv3/no-tlsv1x are ignored for this server. Use only 'ssl-min-ver' and \
              'ssl-max-ver' to fix.",
        );
        disabled = 0;
    }
    if versions.min != 0 {
        disabled |= (1u8 << (versions.min - 1)) - 1;
    }
    if versions.max != 0 {
        disabled |= !((1u8 << versions.max) - 1);
    }
    let range = crate::tls::version_range(disabled);
    for hole in range.holes {
        let message = format!(
            "{} '{}': SSL/TLS versions range not contiguous for server '{}'. Hole find for \
             {hole}. Use only 'ssl-min-ver' and 'ssl-max-ver' to fix.",
            names.kind,
            lossy(names.proxy),
            lossy(names.server)
        );
        prefix.warning(diag, message.as_bytes());
    }
    if range.any {
        return 0;
    }
    let message = format!(
        "{} '{}': all SSL/TLS versions are disabled for server '{}'.",
        names.kind,
        lossy(names.proxy),
        lossy(names.server)
    );
    prefix.alert(diag, message.as_bytes());
    1
}

/// What preparing the TLS context complains about.
fn check_tls(
    proxy: &Proxy,
    server: &Server,
    global: &Global,
    files: Files,
    store: &mut Store,
    prefix: &mut Prefix,
    diag: &mut Diagnostics,
) -> usize {
    let ssl = &server.settings.ssl;
    let mut errors = 0;
    if let Some(certificate) = &ssl.client_crt {
        let mut reports = Vec::new();
        let loaded = store.server_certificate(&files, certificate, &mut reports);
        for report in reports {
            prefix.alert(diag, certificates::message(&report.message));
        }
        if let Err(message) = loaded {
            prefix.alert(diag, certificates::message(&message));
            errors += 1;
        }
    }
    let names = Names {
        kind: proxy.type_name(),
        proxy: &proxy.name,
        server: &server.name,
    };
    errors += check_versions(names, ssl.versions, prefix, diag);
    let required = global.ssl_server_verify == ServerVerify::Required;
    let verify = match ssl.verify {
        Verify::Required => true,
        Verify::None => false,
        Verify::Unset => required,
    };
    if verify && ssl.ca_file.is_none() {
        let message: &[u8] = if required {
            b"verify is enabled by default but no CA file specified. If you're running on a LAN \
              where you're certain to trust the server's certificate, please set an explicit \
              'verify none' statement on the 'server' line, or use 'ssl-server-verify none' in the \
              global section to disable server-side verifications by default."
        } else {
            b"verify is enabled but no CA file specified."
        };
        prefix.alert(diag, message);
        errors += 1;
    }
    for message in refused_lists(names, ssl) {
        prefix.alert(diag, &message);
        errors += 1;
    }
    if ssl.post_handshake_auth && ssl.client_crt.is_none() {
        let message = [
            b"Proxy '",
            &proxy.name[..],
            b"': 'pha' option requires a 'crt' parameter.",
        ]
        .concat();
        prefix.alert(diag, &message);
        errors += 1;
    }
    errors
}

/// What OpenSSL does not accept of the server's lists, in the order of
/// `ssl_sock_prepare_srv_ssl_ctx()`.
fn refused_lists(names: Names, ssl: &SslSettings) -> Vec<Vec<u8>> {
    let refused = |list: &Option<Vec<u8>>, accepts: fn(&[u8]) -> bool| {
        list.as_ref().filter(|l| !accepts(l)).cloned()
    };
    let signature: fn(&[u8]) -> bool = |v| algorithms::sigalgs(v).is_some();
    let mut messages = Vec::new();
    let unnamed = [
        (
            "SSL cipher list",
            refused(&ssl.ciphers, |v| algorithms::ciphers(v).is_some()),
        ),
        (
            "TLS 1.3 cipher suites",
            refused(&ssl.ciphersuites, |v| algorithms::ciphersuites(v).is_some()),
        ),
    ];
    for (what, list) in unnamed {
        if let Some(list) = list {
            let head = format!("unable to set {what} to '");
            messages.push([head.as_bytes(), &list, b"'."].concat());
        }
    }
    let named = [
        (
            "SSL Signature Algorithm list",
            refused(&ssl.sigalgs, signature),
        ),
        (
            "SSL Client Signature Algorithm list",
            refused(&ssl.client_sigalgs, signature),
        ),
        (
            "SSL curves list",
            refused(&ssl.curves, |v| algorithms::groups(v).is_some()),
        ),
    ];
    for (what, list) in named {
        if let Some(list) = list {
            let middle = format!("': unable to set {what} to '");
            messages.push(
                [
                    b"Proxy '",
                    names.proxy,
                    middle.as_bytes(),
                    &list,
                    b"' for server '",
                    names.server,
                    b"'.",
                ]
                .concat(),
            );
        }
    }
    messages
}

/// The HTTP clients C creates for itself, in the order it checks them.
const HTTP_CLIENTS: [&str; 3] = ["<CLT-OCSP-CHK>", "<OCSP-UPDATE>", "<HTTPCLIENT>"];

/// Their servers with TLS take what `ssl-default-server-*` say, which is
/// where a mistake in those is first seen. True ends the checks.
pub(in crate::proxy) fn check_http_clients(global: &Global, diag: &mut Diagnostics) -> bool {
    let defaults = &global.ssl.server;
    let ssl = SslSettings {
        ciphers: defaults.ciphers.clone(),
        ciphersuites: defaults.ciphersuites.clone(),
        curves: defaults.curves.clone(),
        sigalgs: defaults.sigalgs.clone(),
        client_sigalgs: defaults.client_sigalgs.clone(),
        ..SslSettings::default()
    };
    // Without any algorithm there is no context to make.
    let query = global.ssl.property_query.as_deref();
    let no_context = query.and_then(algorithms::property_query) == Some(true);
    for proxy in HTTP_CLIENTS {
        let mut prefix = Prefix::new(format!("'server {proxy}/<HTTPSCLIENT>' : ").into_bytes());
        if no_context {
            prefix.alert(diag, b"unable to allocate ssl context.");
            return true;
        }
        let names = Names {
            kind: "proxy",
            proxy: proxy.as_bytes(),
            server: b"<HTTPSCLIENT>",
        };
        let mut errors = check_versions(names, defaults.versions, &mut prefix, diag);
        for message in refused_lists(names, &ssl) {
            prefix.alert(diag, &message);
            errors += 1;
        }
        if errors > 0 {
            return true;
        }
    }
    false
}

/// `srv_apply_track()`: the server `list[at].servers[index]` follows.
fn track(list: &[Proxy], at: usize, index: usize) -> Result<(usize, usize), Vec<u8>> {
    let proxy = &list[at];
    let text = proxy.servers[index]
        .settings
        .track
        .clone()
        .unwrap_or_default();
    let (backend, name) = match text.iter().rposition(|&c| c == b'/') {
        Some(slash) => (Some(&text[..slash]), &text[slash + 1..]),
        None => (None, &text[..]),
    };
    let target = match backend {
        Some(backend) => list
            .iter()
            .position(|p| p.name == backend && p.caps.contains(Caps::BE))
            .ok_or_else(|| {
                [
                    b"unable to find required proxy '",
                    backend,
                    b"' for tracking.",
                ]
                .concat()
            })?,
        None => at,
    };
    let other = &list[target];
    let Some(found) = other.servers.iter().position(|s| s.name == name) else {
        return Err([
            b"unable to find required server '",
            name,
            b"' for tracking.",
        ]
        .concat());
    };
    let followed = &other.servers[found];
    let shown = [&other.name[..], b"/", &followed.name].concat();
    let settings = &followed.settings;
    if !settings.check.enabled
        && !settings.agent.enabled
        && followed.tracked.is_none()
        && settings.track.is_none()
    {
        return Err([
            b"unable to use ",
            &shown[..],
            b" for tracking as it does not have any check nor agent enabled.",
        ]
        .concat());
    }
    let mut looped = followed.tracked;
    while let Some((p, s)) = looped {
        if (p, s) == (at, index) {
            break;
        }
        looped = list[p].servers[s].tracked;
    }
    if (target, found) == (at, index) || looped.is_some() {
        let back = match looped {
            Some((p, s)) if (target, found) != (at, index) => &list[p].servers[s].name,
            _ => &followed.name,
        };
        return Err([
            b"unable to track ",
            &shown[..],
            b" as it belongs to a tracking chain looping back to ",
            &other.name,
            b"/",
            back,
            b".",
        ]
        .concat());
    }
    Ok((target, found))
}

/// `get_host_port()` of an address that may be absent.
fn port_of(address: Option<&ParsedAddr>) -> i32 {
    address
        .filter(|a| a.address.ip().is_some())
        .map_or(0, |a| a.port)
}

/// `is_addr()`: something that can be connected to without a port.
fn is_address(address: Option<&ParsedAddr>) -> bool {
    address.is_some_and(|a| match a.address {
        Address::Unresolved(_) => false,
        _ => a.address.ip().is_none_or(|ip| !ip.is_unspecified()),
    })
}

/// `is_inet_addr()`
fn is_inet(ip: Option<IpAddr>) -> bool {
    ip.is_some_and(|ip| !ip.is_unspecified())
}

/// Whether a health check of the server knows where to go.
fn has_check_port(server: &Server) -> bool {
    let settings = &server.settings;
    let check = settings.check.address.as_ref();
    let port = if settings.check.port > 0 {
        settings.check.port
    } else if port_of(check) > 0 {
        port_of(check)
    } else if server.map_ports {
        0
    } else {
        server.address.port
    };
    let check_is_inet = is_inet(check.and_then(|a| a.address.ip()));
    port != 0 || (!check_is_inet && (is_address(check) || !is_inet(server.address.address.ip())))
}

/// What `srv_postinit()` says about the proxy's mode. True on an error.
fn check_mode(proxy: &Proxy, server: &mut Server, diag: &mut Diagnostics) -> bool {
    let place = format!(":{}] : ", server.line);
    let mut prefix = Prefix::new([b"[", &server.file[..], place.as_bytes()].concat());
    let address = &server.address;
    if proxy.mode == Mode::Log {
        if !matches!(
            address.address,
            Address::Unresolved(_) | Address::V4(_) | Address::V6(_)
        ) {
            prefix.alert(
                diag,
                b"log server address family not supported for log backend server.",
            );
            return true;
        }
        if address.transport != address.sock_type {
            prefix.alert(
                diag,
                b"log server address type not supported for log backend server.",
            );
            return true;
        }
    } else if address.transport != SockType::Stream {
        let message = format!(
            "unsupported transport for server address in '{}' backend.",
            proxy.mode.name()
        );
        prefix.alert(diag, message.as_bytes());
        return true;
    }
    if !matches!(proxy.mode, Mode::Tcp | Mode::Http) && !server.settings.proxy_protocol.is_empty() {
        server.settings.proxy_protocol = ProxyProtocol::empty();
        prefix.warning(
            diag,
            b"'send-proxy*' server option is unsupported there, ignoring it",
        );
    }
    false
}

/// The checks that follow all others, for one proxy that is not disabled.
/// Returns the sockets its checks need, or `None` if the start ends here.
pub(in crate::proxy) fn post_check(
    proxy: &mut Proxy,
    default_rules: bool,
    diag: &mut Diagnostics,
) -> Option<usize> {
    let mut servers = std::mem::take(&mut proxy.servers);
    let result = post_check_servers(proxy, &mut servers, default_rules, diag);
    proxy.servers = servers;
    result
}

fn post_check_servers(
    proxy: &Proxy,
    servers: &mut [Server],
    default_rules: bool,
    diag: &mut Diagnostics,
) -> Option<usize> {
    for server in servers.iter_mut() {
        if check_mode(proxy, server, diag) {
            return None;
        }
    }
    if !proxy.caps.contains(Caps::BE) {
        return Some(0);
    }
    let about = format!(
        "config: {} '{}': server '",
        proxy.type_name(),
        lossy(&proxy.name)
    );
    let mut sockets = 0;
    for server in servers.iter().filter(|s| s.settings.check.enabled) {
        // `option external-check` connects nowhere.
        if matches!(proxy.options.check, Some(Check::External)) {
            sockets += 1;
            continue;
        }
        // C: init_srv_check(): HTTP and SPOP muxes serve their own checks
        // only, and the TCP one all but HTTP checks.
        let http = matches!(proxy.options.check, Some(Check::Http { .. }));
        let spop = matches!(proxy.options.check, Some(Check::Spop));
        let mux = server.settings.check.mux;
        if mux.is_some_and(|m| match m.mode {
            MuxMode::Http => !http,
            MuxMode::Spop => !spop,
            MuxMode::Tcp => http,
        }) {
            diag.alert(format!(
                "{about}{}' uses an incompatible MUX protocol for the selected check type",
                lossy(&server.name)
            ));
            return None;
        }
        if !has_check_port(server) {
            // The rules of an option have a `connect` or a `send` of their
            // own; `tcp-check` alone brings none.
            let has_rules = match proxy.options.check {
                None => default_rules,
                Some(Check::Tcp) => false,
                Some(_) => true,
            };
            let rules = if has_rules {
                " nor tcp_check rule 'connect' with port information"
            } else {
                ""
            };
            diag.alert(format!(
                "{about}{}' has neither service port nor check port{rules}.",
                lossy(&server.name)
            ));
            return None;
        }
        sockets += 1;
    }
    sockets += servers.iter().filter(|s| s.settings.agent.enabled).count();
    Some(sockets)
}

/// The `resolvers` sections that servers name, which come last
/// (`resolvers.c`). The one called `default` always exists.
pub(in crate::proxy) fn check_resolvers(list: &[Proxy], diag: &mut Diagnostics) -> ErrorCode {
    let mut status = ErrorCode::empty();
    for proxy in list {
        for server in &proxy.servers {
            let Some(name) = &server.settings.resolvers else {
                continue;
            };
            if name != b"default" {
                let message = [
                    proxy.type_name().as_bytes(),
                    b" '",
                    &proxy.name,
                    b"', server '",
                    &server.name,
                    b"': unable to find required resolvers '",
                    name,
                    b"'",
                ]
                .concat();
                diag.alert(message);
                status |= ErrorCode::ALERT_FATAL;
            }
        }
    }
    status
}
