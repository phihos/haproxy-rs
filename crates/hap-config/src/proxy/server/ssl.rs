//! The TLS options. CA files are loaded as they are named, the certificate
//! once all of the configuration is read, as C does.
//! C: cfgparse-ssl.c: srv_kws, cfgparse-quic.c: srv_parse_quic_cc_algo()

use super::settings::{ProxyProtocol, ServerSettings, Verify};
use super::target::{Problem, Target, fatal};
use crate::certificates::{self, Files};
use crate::tls::{self, CcError};
use hap_core::msg;
use hap_tls::algorithms::support::Selection;
use hap_tls::store::CaKind;

fn missing<T>(t: &Target, what: &str) -> Result<T, Problem> {
    fatal(msg!("'{}' : missing {}", t.keyword(), what))
}

/// A value that only has to be there.
fn text(t: &mut Target, what: &str) -> Result<Vec<u8>, Problem> {
    if t.value().is_empty() {
        return missing(t, what);
    }
    Ok(t.value().to_vec())
}

/// `ssl_sock_init_srv()`: what `ssl-default-server-*` say, for what the
/// server does not have yet.
fn defaults(t: &mut Target) {
    let global = &t.context.global.ssl;
    let (defaults, ssl) = (&global.server, &mut t.settings.ssl);
    let fill = |mine: &mut Option<Vec<u8>>, default: &Option<Vec<u8>>| {
        if mine.is_none() {
            mine.clone_from(default);
        }
    };
    fill(&mut ssl.ciphers, &defaults.ciphers);
    fill(&mut ssl.ciphersuites, &defaults.ciphersuites);
    fill(&mut ssl.sigalgs, &defaults.sigalgs);
    fill(&mut ssl.client_sigalgs, &defaults.client_sigalgs);
    fill(&mut ssl.curves, &defaults.curves);
    ssl.no_tickets |= defaults.no_tickets;
    ssl.versions.add_defaults(&defaults.versions);
    ssl.renegotiate = ssl.renegotiate.or(global.renegotiate);
}

pub(super) fn ssl(t: &mut Target) -> Result<(), Problem> {
    t.settings.ssl.enabled = 1;
    defaults(t);
    Ok(())
}

/// What leaves rustls nothing of a server with TLS.
pub(in crate::proxy) fn unusable(settings: &ServerSettings) -> Vec<&'static str> {
    let ssl = &settings.ssl;
    if ssl.enabled != 1 && settings.check.use_ssl != 1 {
        return Vec::new();
    }
    let (tls12, tls13) = tls::served(&ssl.versions);
    let selection = Selection {
        ciphers: ssl.ciphers.as_deref(),
        ciphersuites: ssl.ciphersuites.as_deref(),
        curves: ssl.curves.as_deref(),
        sigalgs: ssl.sigalgs.as_deref(),
        client_sigalgs: ssl.client_sigalgs.as_deref(),
        to_server: true,
        tls12,
        tls13,
    };
    // Nothing is sent before the handshake of a QUIC connection ends.
    let early = (settings.quic && ssl.early_data).then_some("allow-0rtt over QUIC");
    selection.unusable().chain(early).collect()
}

pub(super) fn no_ssl(t: &mut Target) -> Result<(), Problem> {
    if t.settings.ssl.enabled == 1 {
        defaults(t);
    } else {
        t.settings.ssl.ciphers = None;
    }
    t.settings.ssl.enabled = -1;
    Ok(())
}

pub(super) fn check_ssl(t: &mut Target) -> Result<(), Problem> {
    t.settings.check.use_ssl = 1;
    defaults(t);
    Ok(())
}

pub(super) fn no_check_ssl(t: &mut Target) -> Result<(), Problem> {
    t.settings.check.use_ssl = -1;
    t.settings.ssl.ciphers = None;
    if t.context.global.ssl.server.no_tickets {
        t.settings.ssl.no_tickets = false;
    }
    Ok(())
}

pub(super) fn verify(t: &mut Target) -> Result<(), Problem> {
    let value = text(t, "verify method")?;
    t.settings.ssl.verify = match value.as_slice() {
        b"none" => Verify::None,
        b"required" => Verify::Required,
        _ => {
            return fatal(msg!(
                "'{}' : unknown verify method '{}', only 'none' and 'required' are supported",
                t.keyword(),
                &value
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
    let value = tls::based(t.context.global.ssl.ca_base.as_ref(), &value);
    let files = Files {
        env: t.context.env,
        system: t.context.system,
        ca_dir: t
            .context
            .env
            .get(b"SSL_CERT_DIR")
            .unwrap_or(certificates::CA_DIR),
    };
    let mut reports = Vec::new();
    let store = &mut t.context.global.tls.store;
    // For one added at run time only what is loaded already will do.
    let loaded = match t.added {
        true => store.ca_file(&value).is_some(),
        false => store.load_ca_file(&files, &value, kind, &mut reports),
    };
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
    fatal(msg!("'{}' : unable to load {}", keyword, &value))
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
    let value = text(t, "certificate file path")?;
    t.settings.ssl.client_crt = Some(tls::based(t.context.global.ssl.crt_base.as_ref(), &value));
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
        return fatal(msg!(
            "'{}' : missing the comma-delimited ALPN protocol suite",
            keyword
        ));
    }
    tls::protocols(t.value()).or_else(|name| {
        fatal(msg!(
            "'{}' : ALPN protocol name too long : '{}'",
            keyword,
            &name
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
        return fatal(msg!(
            "'{}' : missing the comma-delimited NPN protocol suite",
            keyword
        ));
    }
    let list = tls::protocols(t.value()).or_else(|name| {
        fatal(msg!(
            "'{}' : NPN protocol name too long : '{}'",
            keyword,
            &name
        ))
    })?;
    t.settings.ssl.npn = Some(list);
    Ok(())
}

pub(super) fn ktls(t: &mut Target) -> Result<(), Problem> {
    let keyword = t.keyword();
    if t.value().is_empty() {
        return fatal(msg!(
            "'{}' expects \"on\" or \"off\" as an argument.",
            keyword
        ));
    }
    if !t.context.global.experimental_allowed {
        return fatal(msg!(
            "'{}' directive is experimental, must be allowed via a global \
             'expose-experimental-directives'",
            keyword
        ));
    }
    if t.value().eq_ignore_ascii_case(b"on") {
        t.settings.ssl.ktls = true;
    } else if t.value().eq_ignore_ascii_case(b"off") {
        t.settings.ssl.ktls = false;
    } else {
        return fatal(msg!(
            "'{}' expects \"on\" or \"off\" as an argument, got '{}'.",
            keyword,
            t.value()
        ));
    }
    t.context.global.experimental_used = true;
    Ok(())
}

/// `force-tlsv1x` and `no-tlsv1x`
pub(super) fn tls_method(t: &mut Target) -> Result<(), Problem> {
    let word = t.word().to_vec();
    if !tls::version_option(&word, &mut t.settings.ssl.versions) {
        return fatal(msg!("'{}' : option not implemented", &word));
    }
    Ok(())
}

/// `ssl-min-ver` and `ssl-max-ver`
pub(super) fn tls_version(t: &mut Target) -> Result<(), Problem> {
    let keyword = t.keyword();
    if t.value().is_empty() {
        return fatal(msg!("'{}' : missing the ssl/tls version", keyword));
    }
    let Some(version) = tls::version(t.value()) else {
        return fatal(msg!("'{}' : unknown ssl/tls version", t.value()));
    };
    if keyword == b"ssl-min-ver" {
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
