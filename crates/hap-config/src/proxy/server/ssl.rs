//! The TLS options. CA files are loaded as they are named, the certificate
//! once all of the configuration is read, as C does.
//! C: cfgparse-ssl.c: srv_kws, cfgparse-quic.c: srv_parse_quic_cc_algo()

use super::settings::{ProxyProtocol, Verify};
use super::target::{Problem, Target, fatal, lossy};
use crate::certificates::{self, Files};
use crate::tls::{self, CcError};
use hap_tls::store::CaKind;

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
fn store(t: &mut Target, what: &str, kind: CaKind) -> Result<Vec<u8>, Problem> {
    let value = text(t, what)?;
    let files = Files {
        system: t.context.system,
        ca_dir: t
            .context
            .env
            .get(b"SSL_CERT_DIR")
            .unwrap_or(certificates::CA_DIR),
    };
    let mut reports = Vec::new();
    let store = &mut t.context.global.tls.store;
    let loaded = store.load_ca_file(&files, &value, kind, &mut reports);
    for report in reports {
        let message = certificates::message(&report.message);
        if report.alert {
            t.alert(message);
        } else {
            t.warning(message);
        }
    }
    if loaded {
        return Ok(value);
    }
    let keyword = t.keyword();
    fatal(format!("'{keyword}' : unable to load {}", lossy(&value)))
}

pub(super) fn ca_file(t: &mut Target) -> Result<(), Problem> {
    t.settings.ssl.ca_file = Some(store(t, "CAfile path", CaKind::Certificates)?);
    Ok(())
}

pub(super) fn crl_file(t: &mut Target) -> Result<(), Problem> {
    t.settings.ssl.crl_file = Some(store(t, "CRLfile path", CaKind::RevocationLists)?);
    Ok(())
}

pub(super) fn crt(t: &mut Target) -> Result<(), Problem> {
    t.settings.ssl.client_crt = Some(text(t, "certificate file path")?);
    Ok(())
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

fn alpn_list(t: &mut Target) -> Result<Vec<u8>, Problem> {
    let keyword = t.keyword();
    if t.value().is_empty() {
        return fatal(format!(
            "'{keyword}' : missing the comma-delimited ALPN protocol suite"
        ));
    }
    tls::protocols(t.value()).or_else(|name| {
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
    let list = tls::protocols(t.value()).or_else(|name| {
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
    let word = t.word().to_vec();
    if !tls::version_option(&word, &mut t.settings.ssl.versions) {
        return fatal(format!("'{}' : option not implemented", lossy(&word)));
    }
    Ok(())
}

/// `ssl-min-ver` and `ssl-max-ver`
pub(super) fn tls_version(t: &mut Target) -> Result<(), Problem> {
    let keyword = t.keyword();
    if t.value().is_empty() {
        return fatal(format!("'{keyword}' : missing the ssl/tls version"));
    }
    let Some(version) = tls::version(t.value()) else {
        return fatal(format!("'{}' : unknown ssl/tls version", lossy(t.value())));
    };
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

pub(super) fn quic_cc_algo(t: &mut Target) -> Result<(), Problem> {
    let allowed = t.context.global.experimental_allowed;
    match tls::congestion(&t.keyword(), t.value(), allowed) {
        Ok((congestion, experimental)) => {
            t.context.global.experimental_used |= experimental;
            t.settings.quic_cc = Some(congestion);
            Ok(())
        }
        Err(CcError::Message(message)) => Err(Problem::Fatal(message)),
        Err(CcError::Experimental(alert)) => {
            t.alert(&alert);
            Err(Problem::Unexplained(t.word().to_vec()))
        }
    }
}
