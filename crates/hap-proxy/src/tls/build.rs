//! From the configuration to what `hap_tls::server` makes of a line. A line
//! which cannot be served as C would refuses the start.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use hap_config::bind::{BindLine, BindTls, ClientVerify};
use hap_config::global::Global;
use hap_config::proxy::{Mode, Proxy};
use hap_tls::server::{ContextSpec, InstanceSpec, LineSpec, Server, Sessions, TicketKeys, Verify};
use hap_tls::store::Store;

use super::Tls;
use crate::server::tls::Clients;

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

/// What a line offers with ALPN, HTTP/2 not being served yet in `mode http`.
/// `None` where nothing else would be left of the protocols it asks for.
fn alpn(
    global: &Global,
    mode: Mode,
    line: &BindTls,
    entry: Option<&BindTls>,
) -> Option<Vec<Vec<u8>>> {
    let given = entry.and_then(|e| e.alpn.as_ref()).or(line.alpn.as_ref());
    let http = mode == Mode::Http;
    let mut names = match given {
        Some(wire) => protocols(wire),
        // `proxy_finalize()` offers h2 and HTTP/1.1.
        None if http && line.npn.is_none() && global.tune.bufsize >= HTTP2_BUFFER => {
            vec![b"http/1.1".to_vec()]
        }
        None => Vec::new(),
    };
    if http && names.iter().any(|n| n == b"h2") {
        names.retain(|n| n != b"h2");
        if names.is_empty() {
            return None;
        }
    }
    Some(names)
}

/// One context of a line: the line's options, with those of a certificate
/// which has its own.
fn context<'a>(
    store: &'a Store,
    line: &'a BindTls,
    entry: Option<&'a BindTls>,
    versions: (bool, bool),
    alpn: &'a [Vec<u8>],
) -> ContextSpec<'a> {
    let text = |of: fn(&BindTls) -> &Option<Vec<u8>>| {
        entry
            .and_then(|e| of(e).as_deref())
            .or_else(|| of(line).as_deref())
    };
    let file = |of: fn(&BindTls) -> &Option<Vec<u8>>| {
        text(of).and_then(|path| store.ca_file(path).map(Arc::as_ref))
    };
    let verify = match entry.filter(|e| e.verify_given) {
        Some(entry) => entry.verify,
        None => line.verify,
    };
    ContextSpec {
        tls12: versions.0,
        tls13: versions.1,
        ciphers: text(|t| &t.ciphers),
        ciphersuites: text(|t| &t.ciphersuites),
        groups: text(|t| &t.curves).or_else(|| text(|t| &t.ecdhe)),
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

fn line(
    global: &Global,
    proxy: &Proxy,
    bind: &BindLine,
    sessions: &Arc<Sessions>,
    keys: &Arc<TicketKeys>,
    ticket_files: &HashMap<Vec<u8>, Vec<u8>>,
) -> Result<Server, String> {
    let tls = &bind.tls;
    let store = &global.tls.store;
    let h2_only = || "'alpn h2' without http/1.1 (HTTP/2 is not served yet)".to_string();
    let entries: Vec<Option<&BindTls>> = tls
        .instances
        .iter()
        .map(|i| i.entry.settings.as_deref())
        .collect();
    let line_alpn = alpn(global, proxy.mode, tls, None).ok_or_else(h2_only)?;
    let alpns = entries
        .iter()
        .map(|entry| alpn(global, proxy.mode, tls, *entry).ok_or_else(h2_only))
        .collect::<Result<Vec<_>, _>>()?;
    let mut instances = Vec::new();
    for ((instance, entry), alpn) in tls.instances.iter().zip(&entries).zip(&alpns) {
        let Some(data) = &instance.entry.certificate else {
            return Err("a certificate which could not be loaded".to_string());
        };
        let versions = bind.tls_versions(*entry);
        instances.push(InstanceSpec {
            data,
            name: &instance.entry.path,
            context: context(store, tls, *entry, versions, alpn),
        });
    }
    let keys = match &tls.ticket_keys {
        Some(path) => ticket_files
            .get(path)
            .and_then(|content| ticket_keys(content))
            .map(Arc::new)
            .ok_or_else(|| "the keys of 'tls-ticket-keys'".to_string())?,
        None => keys.clone(),
    };
    let ssl = &global.ssl;
    let max_record = [ssl.hard_max_record, ssl.max_record]
        .into_iter()
        .filter(|&n| n > 0)
        .min()
        .unwrap_or(0);
    let spec = LineSpec {
        instances,
        names: &tls.sni,
        line: context(store, tls, None, bind.tls_versions(None), &line_alpn),
        strict_sni: tls.strict_sni,
        ignore_ca: tls.ca_ignore_errors,
        ignore_crt: tls.crt_ignore_errors,
        max_record,
        security_level: store.options.security_level,
        skip_self_issued_ca: ssl.skip_self_issued_ca,
        sessions: sessions.clone(),
        ticket_keys: keys,
    };
    Server::new(spec).map_err(|why| why.to_string())
}

impl Tls {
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
        let mut tls = Tls {
            sessions: sessions.clone(),
            ..Tls::default()
        };
        let ticket_files: HashMap<Vec<u8>, Vec<u8>> = ticket_files
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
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
                let server =
                    line(global, proxy, bind, &sessions, &keys, &ticket_files).map_err(|why| {
                        format!(
                            "Proxy '{}': cannot serve bind '{}' at [{}:{}]: {why}.",
                            String::from_utf8_lossy(&proxy.name),
                            String::from_utf8_lossy(&bind.argument),
                            String::from_utf8_lossy(&bind.file),
                            bind.line
                        )
                    })?;
                tls.lines.insert((at, number), server);
            }
        }
        tls.servers = Clients::new(global, proxies)?;
        Ok(tls)
    }
}
