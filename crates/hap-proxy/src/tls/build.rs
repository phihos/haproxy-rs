//! From the configuration to what `hap_tls::server` makes of a line. A line
//! which cannot be served as C would refuses the start.

use hap_core::slots::Slots;
use std::collections::BTreeMap;
use std::sync::Arc;

use hap_config::bind::{BindLine, BindTls, ClientVerify};
use hap_config::global::Global;
use hap_config::proxy::{Mode, Proxy};
use hap_tls::server::{
    Authority, BuildError, ContextSpec, Generated, Generator, Instance, InstanceSpec, LineSpec,
    Server, Sessions, TicketKeys, Verify,
};
use hap_tls::store::{CaFile, CertificateData};

use super::{Tls, forward_key};
use crate::server::tls::Clients;
use crate::server::tls::QUIC_CURVES;

/// `bufsize` below which C does not offer HTTP/2 on its own.
const HTTP2_BUFFER: u32 = 16384;

/// The names of a protocol list in its wire form.
fn protocols(wire: &[u8]) -> Vec<Vec<u8>> {
    let mut rest = wire;
    let mut names = Vec::new();
    while let Some((&length, tail)) = rest.split_first() {
        let Some((name, tail)) = tail.split_at_checked(length.into()) else {
            break;
        };
        names.push(name.to_vec());
        rest = tail;
    }
    names
}

/// What a line offers with ALPN.
fn alpn(global: &Global, mode: Mode, bind: &BindLine, entry: Option<&BindTls>) -> Vec<Vec<u8>> {
    let line = &bind.tls;
    let given = entry.and_then(|e| e.alpn.as_ref()).or(line.alpn.as_ref());
    let http = mode == Mode::Http;
    match given {
        Some(wire) => protocols(wire),
        // `proxy_finalize()` offers h2 and HTTP/1.1.
        None if http && line.npn.is_none() && global.tune.bufsize >= HTTP2_BUFFER => {
            if bind.quic_transport {
                // `bind_complete_thread_setup()`
                vec![b"h3".to_vec()]
            } else if global.tune.h2_frontend {
                vec![b"h2".to_vec(), b"http/1.1".to_vec()]
            } else {
                vec![b"http/1.1".to_vec()]
            }
        }
        None => Vec::new(),
    }
}

/// One context of a line: the line's options, with those of a certificate
/// which has its own.
fn context<'a, 'c: 'a>(
    ca_file: &dyn Fn(&[u8]) -> Option<&'c CaFile>,
    line: &'a BindTls,
    entry: Option<&'a BindTls>,
    versions: (bool, bool),
    alpn: &'a [Vec<u8>],
    quic: bool,
) -> ContextSpec<'a> {
    let text = |of: fn(&BindTls) -> &Option<Vec<u8>>| {
        entry
            .and_then(|e| of(e).as_deref())
            .or_else(|| of(line).as_deref())
    };
    let file = |of: fn(&BindTls) -> &Option<Vec<u8>>| text(of).and_then(ca_file);
    let verify = match entry.filter(|e| e.verify_given) {
        Some(entry) => entry.verify,
        None => line.verify,
    };
    ContextSpec {
        tls12: versions.0,
        tls13: versions.1,
        ciphers: text(|t| &t.ciphers),
        ciphersuites: text(|t| &t.ciphersuites),
        // A QUIC line has `default_quic_curves` of its own, which have no
        // tuples: no client is asked for another key share.
        groups: text(|t| &t.curves)
            .or_else(|| text(|t| &t.ecdhe))
            .or(quic.then_some(QUIC_CURVES)),
        sigalgs: text(|t| &t.sigalgs),
        client_sigalgs: text(|t| &t.client_sigalgs),
        alpn,
        verify: match verify {
            ClientVerify::None => Verify::None,
            ClientVerify::Optional => Verify::Optional,
            ClientVerify::Required => Verify::Required,
        },
        ca_file: file(|t| &t.ca_file),
        ca_verify_file: file(|t| &t.ca_verify_file),
        crl_file: file(|t| &t.crl_file),
        no_ca_names: line.no_ca_names || entry.is_some_and(|e| e.no_ca_names),
        prefer_client_ciphers: line.prefer_client_ciphers,
        tickets: !line.no_tickets,
    }
}

/// The keys of a `tls-ticket-keys` file, which the configuration has checked.
fn ticket_keys(content: &[u8]) -> Option<TicketKeys> {
    let lines: Vec<Vec<u8>> = content
        .split(|&c| c == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
        .filter(|l| !l.is_empty())
        .filter_map(|l| hap_core::base64::decode(l).ok())
        .collect();
    TicketKeys::from_file(&lines)
}

/// A `bind` line as contexts of its certificates are made while the process
/// runs.
pub(crate) struct ServedLine<'a> {
    pub server: Arc<Server>,
    global: &'a Global,
    mode: Mode,
    bind: &'a BindLine,
}

/// The line `number` of `proxy`, if it serves TLS.
pub(crate) fn served_line<'a>(
    tls: &Tls,
    global: &'a Global,
    proxies: &'a Slots<Proxy>,
    proxy: usize,
    number: usize,
) -> Option<ServedLine<'a>> {
    let server = tls.line(proxy, number)?;
    let proxy = &proxies[proxy];
    Some(ServedLine {
        server,
        global,
        mode: proxy.mode,
        bind: &proxy.binds[number],
    })
}

impl ServedLine<'_> {
    /// What the line serves for one certificate with the options and names
    /// of its `crt-list` entry.
    pub fn instance<'c>(
        &self,
        data: &CertificateData,
        name: &[u8],
        entry: Option<&BindTls>,
        filters: &[Vec<u8>],
        ca_file: &dyn Fn(&[u8]) -> Option<&'c CaFile>,
    ) -> Result<Arc<Instance>, BuildError> {
        let tls = &self.bind.tls;
        let alpn = alpn(self.global, self.mode, self.bind, entry);
        let versions = self.bind.tls_versions(entry);
        self.server.prepare(&InstanceSpec {
            data,
            name,
            filters,
            context: context(
                ca_file,
                tls,
                entry,
                versions,
                &alpn,
                self.bind.quic_transport,
            ),
        })
    }
}

fn line(
    global: &Global,
    proxy: &Proxy,
    bind: &BindLine,
    sessions: &Arc<Sessions>,
    keys: &Arc<TicketKeys>,
    ticket_files: &[(Vec<u8>, Arc<TicketKeys>)],
    generated: &Arc<Generated>,
) -> Result<Server, String> {
    let tls = &bind.tls;
    let store = &global.tls.store;
    let ca_file = |path: &[u8]| store.ca_file(path).map(Arc::as_ref);
    let entries: Vec<Option<&BindTls>> = tls
        .instances
        .iter()
        .map(|i| i.entry.settings.as_deref())
        .collect();
    let line_alpn = alpn(global, proxy.mode, bind, None);
    let alpns: Vec<_> = entries
        .iter()
        .map(|entry| alpn(global, proxy.mode, bind, *entry))
        .collect();
    let mut instances = Vec::new();
    for ((instance, entry), alpn) in tls.instances.iter().zip(&entries).zip(&alpns) {
        let Some(data) = &instance.entry.certificate else {
            return Err("a certificate which could not be loaded".to_string());
        };
        // C sends them on a line which is not QUIC's.
        if data.sctl.is_some() && !bind.quic_transport {
            return Err("signed certificate timestamps ('.sctl'), which rustls cannot send".into());
        }
        let versions = bind.tls_versions(*entry);
        instances.push(InstanceSpec {
            data,
            name: &instance.entry.path,
            filters: &instance.entry.filters,
            context: context(&ca_file, tls, *entry, versions, alpn, bind.quic_transport),
        });
    }
    let keys = match &tls.ticket_keys {
        Some(path) => ticket_files
            .iter()
            .find(|(name, _)| name == path)
            .map(|(_, keys)| keys.clone())
            .ok_or_else(|| "the keys of 'tls-ticket-keys'".to_string())?,
        None => keys.clone(),
    };
    let ssl = &global.ssl;
    let max_record = [ssl.hard_max_record, ssl.max_record]
        .into_iter()
        .filter(|&n| n > 0)
        .min()
        .unwrap_or(0);
    hap_net::limit_key_updates(ssl.keyupdate_rate_limit);
    let spec = LineSpec {
        instances,
        names: &tls.sni,
        line: context(
            &ca_file,
            tls,
            None,
            bind.tls_versions(None),
            &line_alpn,
            bind.quic_transport,
        ),
        strict_sni: tls.strict_sni,
        ignore_ca: tls.ca_ignore_errors,
        ignore_crt: tls.crt_ignore_errors,
        kernel: tls.ktls && global.tune.ktls,
        max_record,
        // `ssl_sock_init()`: what fits in a buffer with room to rewrite. It
        // goes by the line, never by a certificate's `allow-0rtt`.
        early_data: tls.early_data.then(|| {
            let rewrite = global.tune.max_rewrite.max(0) as u32;
            global.tune.bufsize.saturating_sub(rewrite)
        }),
        generator: match tls
            .ca_sign_file
            .as_ref()
            .filter(|_| tls.generate_certificates)
        {
            Some(path) => {
                let authority = store.signing_ca(path).and_then(|ca| Authority::new(ca));
                let authority = authority.ok_or("a CA key rustls cannot sign with")?;
                Some(Generator::new(
                    Arc::new(authority),
                    generated.clone(),
                    ssl.default_dh_param,
                    store.options.security_level,
                ))
            }
            None => None,
        },
        security_level: store.options.security_level,
        dh_parameters: ssl.dh_parameters.clone(),
        default_dh_param: ssl.default_dh_param,
        skip_self_issued_ca: ssl.skip_self_issued_ca,
        sessions: sessions.clone(),
        ticket_keys: keys,
    };
    Server::new(spec).map_err(|why| why.to_string())
}

impl Tls {
    /// Makes the clients of the servers of the proxies of the HTTP client,
    /// which follow the `first` others in the runtime.
    pub fn add_http_clients(
        &mut self,
        global: &Global,
        first: usize,
        proxies: &[Proxy],
    ) -> Result<(), String> {
        for (at, proxy) in (first..).zip(proxies) {
            for (number, server) in proxy.servers.iter().enumerate() {
                let at = (at, number);
                let store = &global.tls.store;
                self.servers.add(global, proxy, at, server, store)?;
            }
        }
        Ok(())
    }

    /// Makes what the `bind` lines with `ssl` of the `log-forward` sections
    /// serve, `sections` being theirs in order.
    pub fn add_forwards(
        &mut self,
        global: &Global,
        sections: &[(&Proxy, &[BindLine])],
    ) -> Result<(), String> {
        for (at, &(proxy, binds)) in sections.iter().enumerate() {
            for (number, bind) in binds.iter().enumerate() {
                if !bind.tls.enabled {
                    continue;
                }
                let keys = TicketKeys::random().map(Arc::new);
                let keys = keys.ok_or("Cannot get random numbers for TLS tickets.")?;
                let server = line(
                    global,
                    proxy,
                    bind,
                    &self.sessions,
                    &keys,
                    &self.ticket_files,
                    &self.generated,
                )
                .map_err(|why| {
                    format!(
                        "Proxy '{}': cannot serve bind '{}' at [{}:{}]: {why}.",
                        String::from_utf8_lossy(&proxy.name),
                        String::from_utf8_lossy(&bind.argument),
                        String::from_utf8_lossy(&bind.file),
                        bind.line
                    )
                })?;
                let server = parking_lot::RwLock::new(Arc::new(server));
                self.lines.insert((forward_key(at), number), server);
            }
        }
        Ok(())
    }

    /// Makes what every `bind` line with `ssl` of `proxies` serves.
    /// `ticket_files` has the content of each `tls-ticket-keys` file. The
    /// error is what the start says.
    pub fn new(
        global: &Global,
        proxies: &[Proxy],
        ticket_files: &BTreeMap<Vec<u8>, Vec<u8>>,
    ) -> Result<Tls, String> {
        let ssl = &global.ssl;
        let sessions = Arc::new(Sessions::new(ssl.cache_size as usize, ssl.lifetime_s));
        let generated = Arc::new(Generated::new(ssl.ctx_cache_size as usize));
        let mut tls = Tls {
            generated: generated.clone(),
            sessions: sessions.clone(),
            ..Tls::default()
        };
        // C numbers the files from the last one a line names first.
        let named = proxies.iter().flat_map(|p| &p.binds);
        for path in named.filter_map(|b| b.tls.ticket_keys.as_ref()) {
            let known = tls.ticket_files.iter().any(|(name, _)| name == path);
            let made = ticket_files.get(path).and_then(|c| ticket_keys(c));
            if let (false, Some(made)) = (known, made) {
                tls.ticket_files.insert(0, (path.clone(), Arc::new(made)));
            }
        }
        let mut keys = None;
        for (at, proxy) in proxies.iter().enumerate() {
            if proxy.disabled {
                continue;
            }
            for (number, bind) in proxy.binds.iter().enumerate() {
                if !bind.tls.enabled {
                    continue;
                }
                // It selects among OpenSSL's providers, which are not there.
                if ssl.property_query.is_some() {
                    return Err("'ssl-propquery' is not served.".to_string());
                }
                let keys = match &keys {
                    Some(keys) => Arc::clone(keys),
                    None => {
                        let made = TicketKeys::random().map(Arc::new);
                        let made = made.ok_or("Cannot get random numbers for TLS tickets.")?;
                        keys = Some(made.clone());
                        made
                    }
                };
                let files = &tls.ticket_files;
                let made = line(global, proxy, bind, &sessions, &keys, files, &generated);
                let server = made.map_err(|why| {
                    format!(
                        "Proxy '{}': cannot serve bind '{}' at [{}:{}]: {why}.",
                        String::from_utf8_lossy(&proxy.name),
                        String::from_utf8_lossy(&bind.argument),
                        String::from_utf8_lossy(&bind.file),
                        bind.line
                    )
                })?;
                let server = parking_lot::RwLock::new(Arc::new(server));
                tls.lines.insert((at, number), server);
            }
        }
        crate::checks::refusal(proxies)?;
        tls.servers = Clients::new(global, proxies)?;
        tls.certificates = crate::cli::ssl::Certificates::new(global, proxies);
        Ok(tls)
    }
}
