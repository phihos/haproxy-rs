//! The TLS options. Certificates and the like are only checked for being
//! there: loading them belongs to the TLS implementation.
//! C: cfgparse-ssl.c: srv_kws, cfgparse-quic.c: srv_parse_quic_cc_algo()

use std::io::ErrorKind;

use super::network::{path, read};
use super::options::number;
use super::settings::{Congestion, ProxyProtocol, TLS_VERSIONS, Verify};
use super::target::{Problem, Target, fatal, lossy};
use crate::text::os_error;

fn missing<T>(t: &Target, what: &str) -> Result<T, Problem> {
    fatal(format!("'{}' : missing {what}", t.keyword()))
}

/// A value that only has to be there.
fn text(t: &mut Target, what: &str) -> Result<Vec<u8>, Problem> {
    if t.value().is_empty() {
        return missing(t, what);
    }
    Ok(t.value().to_vec())
}

pub(super) fn ssl(t: &mut Target) -> Result<(), Problem> {
    t.settings.ssl.enabled = 1;
    Ok(())
}

pub(super) fn no_ssl(t: &mut Target) -> Result<(), Problem> {
    if t.settings.ssl.enabled != 1 {
        t.settings.ssl.ciphers = None;
    }
    t.settings.ssl.enabled = -1;
    Ok(())
}

pub(super) fn check_ssl(t: &mut Target) -> Result<(), Problem> {
    t.settings.check.use_ssl = 1;
    Ok(())
}

pub(super) fn no_check_ssl(t: &mut Target) -> Result<(), Problem> {
    t.settings.check.use_ssl = -1;
    t.settings.ssl.ciphers = None;
    Ok(())
}

pub(super) fn verify(t: &mut Target) -> Result<(), Problem> {
    let value = text(t, "verify method")?;
    t.settings.ssl.verify = match value.as_slice() {
        b"none" => Verify::None,
        b"required" => Verify::Required,
        _ => {
            return fatal(format!(
                "'{}' : unknown verify method '{}', only 'none' and 'required' are supported",
                t.keyword(),
                lossy(&value)
            ));
        }
    };
    Ok(())
}

pub(super) fn verify_host(t: &mut Target) -> Result<(), Problem> {
    t.settings.ssl.verify_host = Some(text(t, "hostname to verify against")?);
    Ok(())
}

/// `ssl_store_load_locations_file()`: a CA or CRL file, or a directory of
/// them.
fn store(t: &mut Target, what: &str) -> Result<Vec<u8>, Problem> {
    let value = text(t, what)?;
    if value == b"@system-ca" {
        return Ok(value);
    }
    let reason = match read(t, &value) {
        Ok(content) if pem_object(&content) => return Ok(value),
        Ok(_) => "no certificate or crl found".to_string(),
        Err(e) if e.kind() == ErrorKind::IsADirectory => return Ok(value),
        Err(e) => os_error(&e),
    };
    t.alert(
        &[
            b"Couldn't open the ca-file '",
            &value[..],
            format!("' ({reason}).").as_bytes(),
        ]
        .concat(),
    );
    let keyword = t.keyword();
    fatal(format!("'{keyword}' : unable to load {}", lossy(&value)))
}

/// Whether there is anything a certificate store would take.
fn pem_object(content: &[u8]) -> bool {
    content
        .split(|&c| c == b'\n')
        .any(|line| line.starts_with(b"-----BEGIN ") && line.ends_with(b"-----"))
}

pub(super) fn ca_file(t: &mut Target) -> Result<(), Problem> {
    t.settings.ssl.ca_file = Some(store(t, "CAfile path")?);
    Ok(())
}

pub(super) fn crl_file(t: &mut Target) -> Result<(), Problem> {
    t.settings.ssl.crl_file = Some(store(t, "CRLfile path")?);
    Ok(())
}

pub(super) fn crt(t: &mut Target) -> Result<(), Problem> {
    t.settings.ssl.client_crt = Some(text(t, "certificate file path")?);
    Ok(())
}

/// `ssl_sock_load_srv_cert()`: why the client certificate cannot be had.
pub(super) fn missing_certificate(
    system: &dyn crate::global::System,
    name: &[u8],
) -> Option<String> {
    match system.read_file(path(name).as_ref()) {
        Err(e) if e.kind() != ErrorKind::IsADirectory => Some(format!(
            "unable to stat SSL certificate from file '{}' : {}.",
            lossy(name),
            os_error(&e)
        )),
        _ => None,
    }
}

pub(super) fn ciphers(t: &mut Target) -> Result<(), Problem> {
    t.settings.ssl.ciphers = Some(text(t, "cipher suite")?);
    Ok(())
}

pub(super) fn ciphersuites(t: &mut Target) -> Result<(), Problem> {
    t.settings.ssl.ciphersuites = Some(text(t, "cipher suite")?);
    Ok(())
}

pub(super) fn curves(t: &mut Target) -> Result<(), Problem> {
    t.settings.ssl.curves = Some(text(t, "curves list")?);
    Ok(())
}

pub(super) fn sigalgs(t: &mut Target) -> Result<(), Problem> {
    t.settings.ssl.sigalgs = Some(text(t, "signature algorithm list")?);
    Ok(())
}

pub(super) fn client_sigalgs(t: &mut Target) -> Result<(), Problem> {
    t.settings.ssl.client_sigalgs = Some(text(t, "signature algorithm list")?);
    Ok(())
}

pub(super) fn sni(t: &mut Target) -> Result<(), Problem> {
    t.settings.ssl.sni = Some(text(t, "sni expression")?);
    Ok(())
}

pub(super) fn check_sni(t: &mut Target) -> Result<(), Problem> {
    t.settings.check.sni = Some(text(t, "SNI")?);
    Ok(())
}

/// The wire form of a list of protocols, `ssl_sock_parse_alpn()`.
fn protocols(value: &[u8]) -> Result<Vec<u8>, Vec<u8>> {
    let mut out = Vec::with_capacity(value.len() + 1);
    let mut names = value.split(|&c| c == b',').peekable();
    while let Some(name) = names.next() {
        // A final comma ends the list.
        if name.is_empty() && names.peek().is_none() && !out.is_empty() {
            break;
        }
        if name.len() > 255 {
            return Err(name.to_vec());
        }
        out.push(name.len() as u8);
        out.extend_from_slice(name);
    }
    Ok(out)
}

fn alpn_list(t: &mut Target) -> Result<Vec<u8>, Problem> {
    let keyword = t.keyword();
    if t.value().is_empty() {
        return fatal(format!(
            "'{keyword}' : missing the comma-delimited ALPN protocol suite"
        ));
    }
    protocols(t.value()).or_else(|name| {
        fatal(format!(
            "'{keyword}' : ALPN protocol name too long : '{}'",
            lossy(&name)
        ))
    })
}

pub(super) fn alpn(t: &mut Target) -> Result<(), Problem> {
    t.settings.ssl.alpn = Some(alpn_list(t)?);
    Ok(())
}

pub(super) fn check_alpn(t: &mut Target) -> Result<(), Problem> {
    t.settings.check.alpn = Some(alpn_list(t)?);
    Ok(())
}

pub(super) fn npn(t: &mut Target) -> Result<(), Problem> {
    let keyword = t.keyword();
    if t.value().is_empty() {
        return fatal(format!(
            "'{keyword}' : missing the comma-delimited NPN protocol suite"
        ));
    }
    let list = protocols(t.value()).or_else(|name| {
        fatal(format!(
            "'{keyword}' : NPN protocol name too long : '{}'",
            lossy(&name)
        ))
    })?;
    t.settings.ssl.npn = Some(list);
    Ok(())
}

pub(super) fn ktls(t: &mut Target) -> Result<(), Problem> {
    let keyword = t.keyword();
    if t.value().is_empty() {
        return fatal(format!(
            "'{keyword}' expects \"on\" or \"off\" as an argument."
        ));
    }
    if !t.context.global.experimental_allowed {
        return fatal(format!(
            "'{keyword}' directive is experimental, must be allowed via a global \
             'expose-experimental-directives'"
        ));
    }
    if t.value().eq_ignore_ascii_case(b"on") {
        t.settings.ssl.ktls = true;
    } else if t.value().eq_ignore_ascii_case(b"off") {
        t.settings.ssl.ktls = false;
    } else {
        return fatal(format!(
            "'{keyword}' expects \"on\" or \"off\" as an argument, got '{}'.",
            lossy(t.value())
        ));
    }
    t.context.global.experimental_used = true;
    Ok(())
}

/// `force-tlsv1x` and `no-tlsv1x`
pub(super) fn tls_method(t: &mut Target) -> Result<(), Problem> {
    let word = t.keyword();
    let version = word
        .split_once('-')
        .and_then(|(_, v)| {
            TLS_VERSIONS
                .iter()
                .position(|known| v == known.to_ascii_lowercase().replace('.', ""))
        })
        .map(|at| at as u8 + 1);
    match version {
        Some(v) if word.starts_with("no-") => t.settings.ssl.versions.disabled |= 1 << (v - 1),
        Some(v) if word.starts_with("force-") => {
            (t.settings.ssl.versions.min, t.settings.ssl.versions.max) = (v, v);
        }
        _ => return fatal(format!("'{word}' : option not implemented")),
    }
    Ok(())
}

/// `ssl-min-ver` and `ssl-max-ver`
pub(super) fn tls_version(t: &mut Target) -> Result<(), Problem> {
    let keyword = t.keyword();
    if t.value().is_empty() {
        return fatal(format!("'{keyword}' : missing the ssl/tls version"));
    }
    let Some(at) = TLS_VERSIONS.iter().position(|v| v.as_bytes() == t.value()) else {
        return fatal(format!("'{}' : unknown ssl/tls version", lossy(t.value())));
    };
    let version = at as u8 + 1;
    if keyword == "ssl-min-ver" {
        t.settings.ssl.versions.min = version;
    } else {
        t.settings.ssl.versions.max = version;
    }
    Ok(())
}

pub(super) fn renegotiate(t: &mut Target) -> Result<(), Problem> {
    t.settings.ssl.renegotiate = Some(true);
    Ok(())
}

pub(super) fn no_renegotiate(t: &mut Target) -> Result<(), Problem> {
    // C looks at the first word of the line, `server`, not at the keyword.
    t.settings.ssl.renegotiate = Some(true);
    Ok(())
}

pub(super) fn allow_0rtt(t: &mut Target) -> Result<(), Problem> {
    t.settings.ssl.early_data = true;
    Ok(())
}

pub(super) fn no_ssl_reuse(t: &mut Target) -> Result<(), Problem> {
    t.settings.ssl.no_reuse = true;
    Ok(())
}

pub(super) fn ssl_reuse(t: &mut Target) -> Result<(), Problem> {
    t.settings.ssl.no_reuse = false;
    Ok(())
}

pub(super) fn no_tls_tickets(t: &mut Target) -> Result<(), Problem> {
    t.settings.ssl.no_tickets = true;
    Ok(())
}

pub(super) fn tls_tickets(t: &mut Target) -> Result<(), Problem> {
    t.settings.ssl.no_tickets = false;
    Ok(())
}

pub(super) fn pha(t: &mut Target) -> Result<(), Problem> {
    t.settings.ssl.post_handshake_auth = true;
    Ok(())
}

pub(super) fn no_pha(t: &mut Target) -> Result<(), Problem> {
    t.settings.ssl.post_handshake_auth = false;
    Ok(())
}

pub(super) fn sni_auto(t: &mut Target) -> Result<(), Problem> {
    t.settings.ssl.no_auto_sni = false;
    Ok(())
}

pub(super) fn no_sni_auto(t: &mut Target) -> Result<(), Problem> {
    t.settings.ssl.no_auto_sni = true;
    Ok(())
}

pub(super) fn check_sni_auto(t: &mut Target) -> Result<(), Problem> {
    t.settings.ssl.no_check_auto_sni = false;
    Ok(())
}

pub(super) fn no_check_sni_auto(t: &mut Target) -> Result<(), Problem> {
    t.settings.ssl.no_check_auto_sni = true;
    Ok(())
}

pub(super) fn send_proxy_ssl(t: &mut Target) -> Result<(), Problem> {
    t.settings.proxy_protocol |= ProxyProtocol::V2 | ProxyProtocol::SSL;
    Ok(())
}

pub(super) fn send_proxy_cn(t: &mut Target) -> Result<(), Problem> {
    t.settings.proxy_protocol |= ProxyProtocol::V2 | ProxyProtocol::SSL | ProxyProtocol::SSL_CN;
    Ok(())
}

pub(super) fn no_send_proxy_ssl(t: &mut Target) -> Result<(), Problem> {
    t.settings
        .proxy_protocol
        .remove(ProxyProtocol::V2 | ProxyProtocol::SSL);
    Ok(())
}

pub(super) fn no_send_proxy_cn(t: &mut Target) -> Result<(), Problem> {
    t.settings
        .proxy_protocol
        .remove(ProxyProtocol::V2 | ProxyProtocol::SSL | ProxyProtocol::SSL_CN);
    Ok(())
}

/// The window of `quic-cc-algo name(window,)`.
fn window(t: &Target, text: &[u8]) -> Result<(u64, usize), Problem> {
    let keyword = t.keyword();
    let (value, mut end) = number(text);
    if end == 0 {
        return fatal(format!(
            "'{keyword}' : could not parse congestion window value"
        ));
    }
    let mut size = value as u64;
    let shift = match text.get(end) {
        Some(b'k') => 10,
        Some(b'm') => 20,
        Some(b'g') => 30,
        _ => 0,
    };
    if shift > 0 {
        size = size.wrapping_shl(shift);
        end += 1;
    }
    if !(10240..=4 << 30).contains(&size) {
        return fatal(format!("'{keyword}' : should be between 10k and 4g"));
    }
    Ok((size, end))
}

pub(super) fn quic_cc_algo(t: &mut Target) -> Result<(), Problem> {
    let keyword = t.keyword();
    if t.value().is_empty() {
        return fatal(format!(
            "'{keyword}' : missing control congestion algorithm"
        ));
    }
    let value = t.value().to_vec();
    let name_len = value.iter().position(|&c| c == b'(').unwrap_or(value.len());
    let algorithm = match &value[..name_len] {
        b"newreno" => "newreno",
        b"cubic" => "cubic",
        b"bbr" => "bbr",
        b"nocc" => {
            if !t.context.global.experimental_allowed {
                t.alert(
                    &[
                        b"'",
                        &value[..],
                        b"' algo is experimental, must be allowed via a global \
                      'expose-experimental-directives'",
                    ]
                    .concat(),
                );
                return Err(Problem::Unexplained(t.word().to_vec()));
            }
            t.context.global.experimental_used = true;
            "nocc"
        }
        _ => {
            return fatal(format!(
                "'{}' : unknown control congestion algorithm",
                lossy(&value)
            ));
        }
    };
    let mut max_window = None;
    let mut at = name_len;
    if value.get(at) == Some(&b'(') {
        at += 1;
        if value.get(at) != Some(&b')') {
            let mut closed = false;
            if value.get(at) != Some(&b',') {
                let (size, used) = window(t, value.get(at..).unwrap_or_default())?;
                max_window = Some(size);
                at += used;
                match value.get(at) {
                    Some(b')') => closed = true,
                    Some(b',') => {}
                    _ => {
                        return fatal(format!(
                            "'{keyword}' : cannot parse max-window argument for '{algorithm}' \
                             algorithm"
                        ));
                    }
                }
            }
            if !closed && value.get(at + 1) != Some(&b')') {
                return fatal(format!(
                    "'{keyword}' : too many argument for '{algorithm}' algorithm"
                ));
            }
        }
    }
    t.settings.quic_cc = Some(Congestion {
        algorithm,
        max_window,
    });
    Ok(())
}
