//! What can only be said about servers once everything has been read.
//! C: proxy.c: proxy_finalize(), server.c: srv_apply_track(), srv_postinit(),
//! check.c: init_srv_check(), ssl_sock.c: ssl_sock_prepare_srv_ssl_ctx()

use hap_core::addr::{Address, SockType};
use hap_core::msg;
use hap_core::slots::Slots;
use hap_tls::algorithms;
use hap_tls::store::{CaKind, Store};

use super::settings::{
    MUXES, Mux, MuxMode, ProxyProtocol, SslSettings, TlsVersions, UseSource, Verify,
};
use super::target::Prefix;
use super::{Server, ServerSettings, is_quic};
use crate::certificates::{self, CA_DIR, Certificates, Files};
use crate::diag::Diagnostics;
use crate::env::Environment;
use crate::global::{Global, ServerVerify, System};
use crate::parse::Context;
use crate::proxy::checks::{Rulesets, finalize, init_server_check};
use crate::proxy::connections::RetryOn;
use crate::proxy::{Caps, Mode, Proxy};

/// How the checks of a proxy's servers went.
pub(in crate::proxy) struct Outcome {
    pub errors: usize,
    /// The proxy's checks end here.
    pub stopped: bool,
    /// Preparing TLS over QUIC is the use of something experimental.
    pub experimental: bool,
}

/// The server of the built-in HTTP client, which C checks after all others.
pub(in crate::proxy) const HTTP_CLIENT: &[u8] = b"'server <HTTPCLIENT>/<HTTPCLIENT>' : ";

/// The checks of the servers of `list[at]`. `fatal` says that something was
/// fatal before, such as a `healthcheck` that was not found, after which every
/// proxy gives up at its first server (`proxy_finalize()` looks at the error
/// code it was handed); it is set when a check is not found here.
#[expect(clippy::too_many_arguments, reason = "one borrow of each thing")]
pub(in crate::proxy) fn check_servers(
    list: &mut [Proxy],
    at: usize,
    // Those before it have been checked already.
    first: usize,
    global: &Global,
    files: Files,
    store: &mut Store,
    diag: &mut Diagnostics,
    fatal: &mut bool,
    rulesets: &mut Rulesets,
) -> Outcome {
    let mut errors = 0;
    let mut experimental = false;
    let give_up = |errors, experimental| Outcome {
        errors,
        stopped: true,
        experimental,
    };
    for index in first..list[at].servers.len() {
        let proxy = &mut list[at];
        let settings = &mut proxy.servers[index].settings;
        if settings.min_conn > settings.max_conn {
            settings.max_conn = settings.min_conn;
        } else if settings.max_conn != 0 && settings.min_conn == 0 {
            settings.min_conn = settings.max_conn;
        }
        let server = &proxy.servers[index];
        let mut prefix = Prefix::new(server.label(&proxy.name));

        let mut uses_tls = proxy.checks.uses_tls;
        let mut healthcheck = None;
        if let Some(name) = &server.settings.check.healthcheck {
            let found = rulesets.find(name).and_then(|id| {
                let ruleset = rulesets.get_mut(id)?;
                let section = ruleset.section.as_ref()?;
                uses_tls = section.uses_tls;
                finalize(ruleset);
                Some(id)
            });
            if found.is_none() {
                let place = msg!(":{}]: healthcheck section '", server.line);
                // One added at run time has no file, as C prints one.
                let file = match &server.file[..] {
                    b"" => &b"(null)"[..],
                    file => file,
                };
                let message = [
                    b"parsing [",
                    file,
                    place.as_slice(),
                    name,
                    b"' not found for server '",
                    &server.name,
                    b"'.",
                ]
                .concat();
                prefix.alert(diag, &message);
                *fatal = true;
                return give_up(errors, experimental);
            }
            healthcheck = found;
        }
        if *fatal {
            // Nothing has used up what was to go in front of a message.
            diag.set_context(server.label(&proxy.name));
            return give_up(errors, experimental);
        }

        let ssl = &server.settings.ssl;
        if ssl.enabled == 1
            || server.settings.check.use_ssl == 1
            || uses_tls
            || (ssl.inherited && ssl.enabled != 1)
        {
            // Only one added at run time has no file.
            let (name, added) = (&server.name, server.file.is_empty());
            experimental |= ssl.enabled == 1 && is_quic(&server.address);
            errors += check_tls(
                proxy,
                name,
                added,
                is_quic(&server.address),
                ssl,
                global,
                files,
                store,
                &mut prefix,
                diag,
            );
        }

        proxy.servers[index].healthcheck = healthcheck;
        let proxy = &list[at];
        let server = &proxy.servers[index];

        let replayable = RetryOn::DISCONNECTED | RetryOn::TIMEOUT;
        if !server.file.is_empty()
            && server.settings.fast_open
            && !proxy.connections.retry_on.contains(replayable)
        {
            prefix.warning(
                diag,
                b"server has tfo activated, the backend should be configured with at least \
                  'conn-failure', 'empty-response' and 'response-timeout' or we wouldn't be able \
                  to retry the connection on failure.",
            );
        }

        // For one added at run time C stops at the first step which fails.
        if server.settings.track.is_some() && (!server.file.is_empty() || errors == 0) {
            match track(list, at, index, rulesets) {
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
        experimental,
    }
}

/// Whether the servers fit the proxy's mode, which C looks at after the rules.
/// Returns the number of errors.
/// What comes before the filters are checked; `Err` ends the checks of the
/// proxy, the filters included.
pub(in crate::proxy) fn check_modes(
    proxy: &mut Proxy,
    global: &Global,
    diag: &mut Diagnostics,
) -> Result<usize, usize> {
    let mut errors = 0;
    let http = proxy.mode == Mode::Http;
    let about = msg!("{} '{}' : ", proxy.type_name(), &proxy.name);
    for server in &mut proxy.servers {
        if !http && server.settings.redirect.is_some() {
            diag.alert(msg!(
                "{}server cannot have cookie or redirect prefix in non-HTTP mode.",
                about
            ));
            errors += 1;
        }
        if !http && server.settings.cookie.is_some() {
            diag.warning(msg!(
                "{}ignoring cookie for server '{}' as HTTP mode is disabled.",
                about,
                &server.name
            ));
        }
        if server.map_ports && proxy.persistence.rdp {
            diag.warning(msg!(
                "{}RDP cookie persistence will not work for server '{}' because it lacks \
                 an explicit port number.",
                about,
                &server.name
            ));
        }
        if !http
            && let Some(UseSource::Header { name, occurrence }) = &mut server.settings.source.usesrc
            && *occurrence != 0
        {
            *occurrence = 0;
            diag.warning(msg!(
                "{}server {} cannot use header {} as source IP in non-HTTP mode.",
                about,
                &server.name,
                name
            ));
        }
        let apart = global.no_effect.fd_tables_per_thread_group && global.thread_groups.len() > 1;
        if apart && server.address.address == Address::Rhttp {
            diag.alert(msg!(
                "{}server {} uses reverse HTTP addressing which is incompatible with \
                 tune.fd.tables per-thread-group.",
                about,
                &server.name
            ));
            return Err(errors + 1);
        }
        if !http && server.address.address == Address::Rhttp {
            diag.alert(msg!(
                "{}server {} uses reverse HTTP addressing which can only be used with HTTP \
                 mode.",
                about,
                &server.name
            ));
            return Err(errors + 1);
        }
    }
    Ok(errors)
}

/// The protocols of the servers, which C checks after the filters.
pub(in crate::proxy) fn check_muxes(proxy: &mut Proxy, diag: &mut Diagnostics) -> usize {
    let mut errors = 0;
    let about = msg!("{} '{}' : ", proxy.type_name(), &proxy.name);
    let mode = proxy.mode;
    for server in &mut proxy.servers {
        let quic = is_quic(&server.address);
        let Some(mux) = chosen_mux(server.settings.mux, quic) else {
            continue;
        };
        // What `from srv:` copies at run time.
        server.settings.mux = Some(mux);
        if !mux_fits(mode, mux, quic) {
            let tail = msg!("' at [{}:{}].", &server.file, server.line);
            diag.alert(msg!(
                "{}MUX protocol '{}' is not usable for server '{}{}",
                about,
                mux.name,
                &server.name,
                tail
            ));
            errors += 1;
        }
    }
    errors
}

/// The mux of `proto`; a server over QUIC without one gets the one of QUIC.
pub(super) fn chosen_mux(named: Option<&'static Mux>, quic: bool) -> Option<&'static Mux> {
    named.or_else(|| MUXES.iter().find(|m| quic && m.name == "quic"))
}

/// Whether `proto` of a server suits its address and a proxy of this mode. The
/// muxes of the other kind of transport are not looked at, so none of them is
/// ever said to be incompatible with it.
pub(super) fn mux_fits(mode: Mode, mux: &Mux, quic: bool) -> bool {
    let kind = match mode {
        Mode::Http => MuxMode::Http,
        Mode::Spop => MuxMode::Spop,
        _ => MuxMode::Tcp,
    };
    mux.mode == kind && mux.framed == quic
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
        let message = msg!(
            "{} '{}': SSL/TLS versions range not contiguous for server '{}'. Hole find for \
             {}. Use only 'ssl-min-ver' and 'ssl-max-ver' to fix.",
            names.kind,
            names.proxy,
            names.server,
            hole
        );
        prefix.warning(diag, message.as_slice());
    }
    if range.any {
        return 0;
    }
    let message = msg!(
        "{} '{}': all SSL/TLS versions are disabled for server '{}'.",
        names.kind,
        names.proxy,
        names.server
    );
    prefix.alert(diag, message.as_slice());
    1
}

/// The same for the server of a peer, whose messages name no server.
pub(crate) fn prepare_peer_tls(
    frontend: &Proxy,
    name: &[u8],
    settings: &ServerSettings,
    global: &Global,
    system: &dyn System,
    certificates: &mut Certificates,
    diag: &mut Diagnostics,
) -> usize {
    let env = certificates.env.clone();
    let files = Files {
        system,
        ca_dir: env.get(b"SSL_CERT_DIR").unwrap_or(CA_DIR),
        env: &env,
    };
    let mut prefix = Prefix::new(Vec::new());
    let (ssl, store) = (&settings.ssl, &mut certificates.store);
    check_tls(
        frontend,
        name,
        false,
        false,
        ssl,
        global,
        files,
        store,
        &mut prefix,
        diag,
    )
}

/// What preparing the TLS context complains about.
#[expect(clippy::too_many_arguments, reason = "one borrow of each thing")]
fn check_tls(
    proxy: &Proxy,
    server: &[u8],
    added: bool,
    quic: bool,
    ssl: &SslSettings,
    global: &Global,
    files: Files,
    store: &mut Store,
    prefix: &mut Prefix,
    diag: &mut Diagnostics,
) -> usize {
    let mut errors = 0;
    // For one added at run time only what is loaded already will do.
    if added
        && let Some(certificate) = &ssl.client_crt
        && store.certificate(certificate).is_none()
    {
        // One made and never filled fails as it is used.
        let lines: &[(&str, &str)] = if store.knows_certificate(certificate) {
            &[
                ("unable to load SSL private key into SSL Context", "."),
                (
                    "unable to load SSL certificate into SSL Context",
                    ": passed a null parameter.",
                ),
            ]
        } else {
            &[("unable to stat SSL certificate", ".")]
        };
        for (head, tail) in lines {
            let parts = [head.as_bytes(), b" '", certificate, b"'", tail.as_bytes()];
            prefix.alert(diag, &parts.concat());
        }
        errors += 1;
    } else if let Some(certificate) = &ssl.client_crt {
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
        server,
    };
    // QUIC only has TLS 1.3, and the settings of versions are not looked at.
    if !quic {
        errors += check_versions(names, ssl.versions, prefix, diag);
    }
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
        // `ssl_sock_prepare_srv_ctx()` names no server: what reads a file
        // puts it there, which nothing does for one added at run time.
        if added {
            diag.alert(message);
        } else {
            prefix.alert(diag, message);
        }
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
            let head = msg!("unable to set {} to '", what);
            messages.push([head.as_slice(), &list, b"'."].concat());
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
            let middle = msg!("': unable to set {} to '", what);
            messages.push(
                [
                    b"Proxy '",
                    names.proxy,
                    middle.as_slice(),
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

/// The CA file of the built-in clients, which `httpclient_create_proxy()`
/// loads before anything is checked, once for each client until it is in the
/// store. False where it cannot be loaded: the start ends here. C goes on
/// without the clients and dies of it, or says that it cannot set up the one
/// of ACME.
pub(crate) fn load_http_client_ca(
    global: &mut Global,
    system: &dyn System,
    env: &Environment,
    acme: bool,
    diag: &mut Diagnostics,
) -> bool {
    let httpclient = &global.httpclient;
    if !httpclient.ssl_configured || httpclient.ssl_verify != ServerVerify::Required {
        return true;
    }
    let path = httpclient.ca_file.as_deref().unwrap_or(b"@system-ca");
    let loaded = &mut global.tls;
    let files = Files {
        system,
        ca_dir: env.get(b"SSL_CERT_DIR").unwrap_or(CA_DIR),
        env,
    };
    for _ in HTTP_CLIENTS {
        let mut reports = Vec::new();
        let found = loaded
            .store
            .load_ca_file(&files, path, CaKind::Certificates, &mut reports);
        certificates::say(diag, reports);
        if found {
            return true;
        }
        diag.alert(msg!(
            "httpclient: cannot initialize: cannot initialize SSL verify with 'ca-file \"{}\"'.",
            path
        ));
    }
    if acme {
        diag.alert("couldn't initialize the httpclient for ACME.");
        diag.alert("Fatal errors found in configuration.");
    }
    false
}

/// Whether the CA file of an HTTP client which nothing configures can be
/// loaded. Nothing is said of it.
pub(crate) fn ca_loads(context: &mut Context, path: &[u8]) -> bool {
    let env = &*context.env;
    let files = Files {
        system: context.system,
        ca_dir: env.get(b"SSL_CERT_DIR").unwrap_or(CA_DIR),
        env,
    };
    let store = &mut context.global.tls.store;
    store.load_ca_file(&files, path, CaKind::Certificates, &mut Vec::new())
}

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
        let mut prefix = Prefix::new(msg!("'server {}/<HTTPSCLIENT>' : ", proxy));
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
fn track(
    list: &[Proxy],
    at: usize,
    index: usize,
    rulesets: &Rulesets,
) -> Result<(usize, usize), Vec<u8>> {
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
    // One added at run time, which has no file, is not yet there to be found.
    let added = proxy.servers[index].file.is_empty();
    let itself = |found: usize| added && target == at && found == index;
    let found = other
        .servers
        .iter()
        .enumerate()
        .position(|(found, s)| !itself(found) && s.name == name);
    let Some(found) = found else {
        return Err([
            b"unable to find required server '",
            name,
            b"' for tracking.",
        ]
        .concat());
    };
    let followed = &other.servers[found];
    let shown = [&other.name[..], b"/", &followed.name].concat();
    // Only one added at run time has no file.
    if followed.file.is_empty() {
        let tail = b" for tracking as it is a dynamic server.";
        return Err([b"unable to use ", &shown[..], tail].concat());
    }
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
    // Nothing follows one added at run time, so there is no loop. What the
    // others follow is numbered as at run time, and `list` is not.
    let mut looped = followed.tracked.filter(|_| !added);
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
    let graceful = |proxy: &Proxy| {
        let ruleset = proxy.checks.rules.and_then(|id| rulesets.get(id));
        ruleset.is_some_and(|r| r.disable_on_404)
    };
    if target != at && graceful(proxy) != graceful(other) {
        return Err([
            b"unable to use ",
            &shown[..],
            b" fortracking: disable-on-404 option inconsistency.",
        ]
        .concat());
    }
    Ok((target, found))
}

/// What `srv_postinit()` says about the proxy's mode. True on an error.
pub(super) fn check_mode(proxy: &Proxy, server: &mut Server, diag: &mut Diagnostics) -> bool {
    let place = msg!(":{}] : ", server.line);
    let mut prefix = Prefix::new([b"[", &server.file[..], place.as_slice()].concat());
    let address = &server.address;
    // Only an unusable family keeps the PROXY protocol from being looked at.
    let mut failed = false;
    // The internal proxies of sinks are of mode log too, for the type only.
    if proxy.mode == Mode::Log && !proxy.caps.contains(Caps::INT) {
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
            failed = true;
        }
    } else if address.transport != SockType::Stream {
        let message = msg!(
            "unsupported transport for server address in '{}' backend.",
            proxy.mode.name()
        );
        prefix.alert(diag, &message);
        failed = true;
    }
    if !matches!(proxy.mode, Mode::Tcp | Mode::Http) && !server.settings.proxy_protocol.is_empty() {
        server.settings.proxy_protocol = ProxyProtocol::empty();
        prefix.warning(
            diag,
            b"'send-proxy*' server option is unsupported there, ignoring it",
        );
    }
    failed
}

/// The checks that follow all others, for one proxy that is not disabled.
/// Returns the sockets its checks need, or `None` if the start ends here.
pub(in crate::proxy) fn post_check(
    proxy: &mut Proxy,
    rulesets: &Rulesets,
    diag: &mut Diagnostics,
) -> Option<usize> {
    let mut servers = std::mem::take(&mut proxy.servers);
    let result = post_check_servers(proxy, &mut servers, rulesets, diag);
    proxy.servers = servers;
    result
}

fn post_check_servers(
    proxy: &Proxy,
    servers: &mut Slots<Server>,
    rulesets: &Rulesets,
    diag: &mut Diagnostics,
) -> Option<usize> {
    // Those of a ring were checked where they were declared.
    let checked = proxy.caps.contains(Caps::INT);
    for server in servers.iter_mut() {
        if !checked && check_mode(proxy, server, diag) {
            return None;
        }
    }
    if !proxy.caps.contains(Caps::BE) {
        return Some(0);
    }
    let mut sockets = 0;
    for server in servers.iter().filter(|s| s.settings.check.enabled) {
        if !init_server_check(proxy, server, rulesets, diag) {
            return None;
        }
        sockets += 1;
    }
    sockets += servers.iter().filter(|s| s.settings.agent.enabled).count();
    Some(sockets)
}
