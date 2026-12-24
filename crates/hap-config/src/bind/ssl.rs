//! The TLS and QUIC options of `bind` lines. Certificates, lists and keys are
//! only checked for being there: loading them belongs to the TLS
//! implementation.
//! C: cfgparse-ssl.c: bind_kws, cfgparse-quic.c: bind_kws

use super::{BindLine, Error, Options, required};
use crate::proxy::server::{Congestion, TlsVersions};
use crate::tls::{self, CcError};

/// `verify`
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum ClientVerify {
    #[default]
    None,
    Optional,
    Required,
}

/// `quic-socket`
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum QuicSocket {
    #[default]
    Connection,
    Listener,
}

/// What a `bind` line says about TLS.
#[derive(Debug, Default, Clone)]
pub struct BindTls {
    /// `ssl`, or implied by a QUIC address.
    pub enabled: bool,
    /// The wire form; empty after `no-alpn`.
    pub alpn: Option<Vec<u8>>,
    pub npn: Option<Vec<u8>>,
    pub versions: TlsVersions,
    pub verify: ClientVerify,
    pub ca_file: Option<Vec<u8>>,
    pub ca_verify_file: Option<Vec<u8>>,
    pub ca_sign_file: Option<Vec<u8>>,
    pub ca_sign_pass: Option<Vec<u8>>,
    pub crl_file: Option<Vec<u8>>,
    pub ciphers: Option<Vec<u8>>,
    pub ciphersuites: Option<Vec<u8>>,
    pub curves: Option<Vec<u8>>,
    pub ecdhe: Option<Vec<u8>>,
    pub sigalgs: Option<Vec<u8>>,
    pub client_sigalgs: Option<Vec<u8>>,
    /// `crt` and `default-crt`, in order.
    pub certificates: Vec<Vec<u8>>,
    pub crt_lists: Vec<Vec<u8>>,
    /// Certificates the lines of the `crt-list` files name.
    pub listed_certificates: usize,
    /// A `default-crt` was given.
    pub default_certificate: bool,
    pub ticket_keys: Option<Vec<u8>>,
    /// The verification errors of the client's certificate to go on after,
    /// one bit for each.
    pub crt_ignore_errors: u128,
    pub ca_ignore_errors: u128,
    pub ktls: bool,
    pub early_data: bool,
    pub no_ca_names: bool,
    pub strict_sni: bool,
    pub prefer_client_ciphers: bool,
    pub no_tickets: bool,
    pub generate_certificates: bool,
}

impl BindTls {
    /// How many certificates the line names.
    pub(super) fn certificate_count(&self) -> usize {
        self.certificates.len() + self.listed_certificates
    }
}

/// What the QUIC options say.
#[derive(Debug, Default, Clone)]
pub struct BindQuic {
    pub force_retry: bool,
    pub congestion: Option<Congestion>,
    pub socket: QuicSocket,
}

type Outcome = Result<(), Error>;

fn message(parts: &[&[u8]]) -> Outcome {
    Err(Error::Fatal(parts.concat()))
}

/// A value that is only kept.
fn kept(word: &[u8], value: &[u8], what: &str) -> Result<Option<Vec<u8>>, Error> {
    Ok(Some(required(word, value, what)?.to_vec()))
}

pub(super) fn ssl(_: &mut Options, bind: &mut BindLine, _: &[u8], _: &[u8]) -> Outcome {
    bind.tls.enabled = true;
    Ok(())
}

/// The options without value.
pub(super) fn switch(_: &mut Options, bind: &mut BindLine, word: &[u8], _: &[u8]) -> Outcome {
    let tls = &mut bind.tls;
    let negated = word.starts_with(b"no-");
    match word.split(|&c| c == b'(').next().unwrap_or_default() {
        b"allow-0rtt" => tls.early_data = true,
        b"no-alpn" => tls.alpn = Some(Vec::new()),
        b"no-ca-names" => tls.no_ca_names = true,
        b"prefer-client-ciphers" => tls.prefer_client_ciphers = true,
        b"generate-certificates" => tls.generate_certificates = true,
        b"strict-sni" | b"no-strict-sni" => tls.strict_sni = !negated,
        b"tls-tickets" | b"no-tls-tickets" => tls.no_tickets = negated,
        _ => bind.quic.force_retry = true,
    }
    Ok(())
}

/// `force-tlsv1x`, `no-tlsv1x` and their SSLv3 forms.
pub(super) fn version_option(
    _: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    _: &[u8],
) -> Outcome {
    if !tls::version_option(word, &mut bind.tls.versions) {
        return message(&[b"'", word, b"' : option not implemented"]);
    }
    Ok(())
}

/// `ssl-min-ver` and `ssl-max-ver`
pub(super) fn version_limit(
    _: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Outcome {
    if value.is_empty() {
        return message(&[b"'", word, b"' : missing the ssl/tls version"]);
    }
    let Some(version) = tls::version(value) else {
        return message(&[b"'", value, b"' : unknown ssl/tls version"]);
    };
    match word {
        b"ssl-min-ver" => bind.tls.versions.min = version,
        b"ssl-max-ver" => bind.tls.versions.max = version,
        _ => return message(&[b"'", word, b"' : option not implemented"]),
    }
    Ok(())
}

pub(super) fn verify(_: &mut Options, bind: &mut BindLine, word: &[u8], value: &[u8]) -> Outcome {
    bind.tls.verify = match required(word, value, "verify method")? {
        b"none" => ClientVerify::None,
        b"optional" => ClientVerify::Optional,
        b"required" => ClientVerify::Required,
        _ => {
            return message(&[
                b"'",
                word,
                b"' : unknown verify method '",
                value,
                b"', only 'none', 'optional', and 'required' are supported\n",
            ]);
        }
    };
    Ok(())
}

/// `ca-file`, `ca-verify-file` and `crl-file`: files that must be there.
pub(super) fn store(
    options: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Outcome {
    let (slot, what) = match word.split(|&c| c == b'(').next().unwrap_or_default() {
        b"ca-file" => (&mut bind.tls.ca_file, "CAfile path"),
        b"ca-verify-file" => (&mut bind.tls.ca_verify_file, "CAfile path"),
        _ => (&mut bind.tls.crl_file, "CRLfile path"),
    };
    let value = required(word, value, what)?;
    *slot = Some(value.to_vec());
    if let Err(reason) = tls::check_store(options.system, value) {
        let reason = format!("' ({reason}).");
        options.alert(&[b"Couldn't open the ca-file '", value, reason.as_bytes()]);
        return message(&[b"'", word, b"' : unable to load ", value]);
    }
    Ok(())
}

pub(super) fn ca_sign_file(
    _: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Outcome {
    bind.tls.ca_sign_file = kept(word, value, "CAfile path")?;
    Ok(())
}

/// The options whose value is only kept.
pub(super) fn text(_: &mut Options, bind: &mut BindLine, word: &[u8], value: &[u8]) -> Outcome {
    let tls = &mut bind.tls;
    let (slot, what) = match word.split(|&c| c == b'(').next().unwrap_or_default() {
        b"ca-sign-pass" => (&mut tls.ca_sign_pass, "CAkey password"),
        b"ciphers" => (&mut tls.ciphers, "cipher suite"),
        b"ciphersuites" => (&mut tls.ciphersuites, "cipher suite"),
        b"curves" => (&mut tls.curves, "curve suite"),
        b"ecdhe" => (&mut tls.ecdhe, "named curve"),
        b"sigalgs" => (&mut tls.sigalgs, "signature algorithm list"),
        _ => (&mut tls.client_sigalgs, "signature algorithm list"),
    };
    *slot = kept(word, value, what)?;
    Ok(())
}

/// `crt` and `default-crt`
pub(super) fn crt(
    options: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Outcome {
    let value = required(word, value, "certificate location")?;
    if let Some(reason) = tls::missing_certificate(options.system, value) {
        // C: the message ends in a newline.
        return message(&[reason.as_bytes(), b"\n"]);
    }
    bind.tls.certificates.push(value.to_vec());
    bind.tls.default_certificate |= word.starts_with(b"d");
    Ok(())
}

pub(super) fn crt_list(
    options: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Outcome {
    let value = required(word, value, "certificate location")?;
    let fail = |reason: &[u8]| message(&[b"'", word, b"' : ", reason]);
    let content = match tls::read(options.system, value) {
        Ok(content) => content,
        // A directory reads as an empty list.
        Err(e) if e.kind() == std::io::ErrorKind::IsADirectory => Vec::new(),
        Err(e) => {
            let reason = format!("' : {}", crate::text::os_error(&e));
            return fail(&[b"cannot open file '", value, reason.as_bytes()].concat());
        }
    };
    for line in content.split(|&c| c == b'\n') {
        // C strings end at a NUL byte.
        let line = line
            .split(|&c| c == b'#' || c == 0)
            .next()
            .unwrap_or_default();
        let Some(name) = line
            .split(u8::is_ascii_whitespace)
            .find(|w| !w.is_empty() && !w.starts_with(b"["))
        else {
            continue;
        };
        if let Some(reason) = tls::missing_certificate(options.system, name) {
            return fail(&[reason.as_bytes(), b"\n"].concat());
        }
        bind.tls.listed_certificates += 1;
    }
    bind.tls.crt_lists.push(value.to_vec());
    Ok(())
}

/// The names of `X509_V_*`, each at the place of its number.
const VERIFY_ERRORS: [&str; 95] = [
    "OK",
    "ERR_UNSPECIFIED",
    "ERR_UNABLE_TO_GET_ISSUER_CERT",
    "ERR_UNABLE_TO_GET_CRL",
    "ERR_UNABLE_TO_DECRYPT_CERT_SIGNATURE",
    "ERR_UNABLE_TO_DECRYPT_CRL_SIGNATURE",
    "ERR_UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY",
    "ERR_CERT_SIGNATURE_FAILURE",
    "ERR_CRL_SIGNATURE_FAILURE",
    "ERR_CERT_NOT_YET_VALID",
    "ERR_CERT_HAS_EXPIRED",
    "ERR_CRL_NOT_YET_VALID",
    "ERR_CRL_HAS_EXPIRED",
    "ERR_ERROR_IN_CERT_NOT_BEFORE_FIELD",
    "ERR_ERROR_IN_CERT_NOT_AFTER_FIELD",
    "ERR_ERROR_IN_CRL_LAST_UPDATE_FIELD",
    "ERR_ERROR_IN_CRL_NEXT_UPDATE_FIELD",
    "ERR_OUT_OF_MEM",
    "ERR_DEPTH_ZERO_SELF_SIGNED_CERT",
    "ERR_SELF_SIGNED_CERT_IN_CHAIN",
    "ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY",
    "ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE",
    "ERR_CERT_CHAIN_TOO_LONG",
    "ERR_CERT_REVOKED",
    "ERR_NO_ISSUER_PUBLIC_KEY",
    "ERR_PATH_LENGTH_EXCEEDED",
    "ERR_INVALID_PURPOSE",
    "ERR_CERT_UNTRUSTED",
    "ERR_CERT_REJECTED",
    "ERR_SUBJECT_ISSUER_MISMATCH",
    "ERR_AKID_SKID_MISMATCH",
    "ERR_AKID_ISSUER_SERIAL_MISMATCH",
    "ERR_KEYUSAGE_NO_CERTSIGN",
    "ERR_UNABLE_TO_GET_CRL_ISSUER",
    "ERR_UNHANDLED_CRITICAL_EXTENSION",
    "ERR_KEYUSAGE_NO_CRL_SIGN",
    "ERR_UNHANDLED_CRITICAL_CRL_EXTENSION",
    "ERR_INVALID_NON_CA",
    "ERR_PROXY_PATH_LENGTH_EXCEEDED",
    "ERR_KEYUSAGE_NO_DIGITAL_SIGNATURE",
    "ERR_PROXY_CERTIFICATES_NOT_ALLOWED",
    "ERR_INVALID_EXTENSION",
    "ERR_INVALID_POLICY_EXTENSION",
    "ERR_NO_EXPLICIT_POLICY",
    "ERR_DIFFERENT_CRL_SCOPE",
    "ERR_UNSUPPORTED_EXTENSION_FEATURE",
    "ERR_UNNESTED_RESOURCE",
    "ERR_PERMITTED_VIOLATION",
    "ERR_EXCLUDED_VIOLATION",
    "ERR_SUBTREE_MINMAX",
    "ERR_APPLICATION_VERIFICATION",
    "ERR_UNSUPPORTED_CONSTRAINT_TYPE",
    "ERR_UNSUPPORTED_CONSTRAINT_SYNTAX",
    "ERR_UNSUPPORTED_NAME_SYNTAX",
    "ERR_CRL_PATH_VALIDATION_ERROR",
    "ERR_PATH_LOOP",
    "ERR_SUITE_B_INVALID_VERSION",
    "ERR_SUITE_B_INVALID_ALGORITHM",
    "ERR_SUITE_B_INVALID_CURVE",
    "ERR_SUITE_B_INVALID_SIGNATURE_ALGORITHM",
    "ERR_SUITE_B_LOS_NOT_ALLOWED",
    "ERR_SUITE_B_CANNOT_SIGN_P_384_WITH_P_256",
    "ERR_HOSTNAME_MISMATCH",
    "ERR_EMAIL_MISMATCH",
    "ERR_IP_ADDRESS_MISMATCH",
    "ERR_DANE_NO_MATCH",
    "ERR_EE_KEY_TOO_SMALL",
    "ERR_CA_KEY_TOO_SMALL",
    "ERR_CA_MD_TOO_WEAK",
    "ERR_INVALID_CALL",
    "ERR_STORE_LOOKUP",
    "ERR_NO_VALID_SCTS",
    "ERR_PROXY_SUBJECT_NAME_VIOLATION",
    "ERR_OCSP_VERIFY_NEEDED",
    "ERR_OCSP_VERIFY_FAILED",
    "ERR_OCSP_CERT_UNKNOWN",
    "ERR_UNSUPPORTED_SIGNATURE_ALGORITHM",
    "ERR_SIGNATURE_ALGORITHM_MISMATCH",
    "ERR_SIGNATURE_ALGORITHM_INCONSISTENCY",
    "ERR_INVALID_CA",
    "ERR_PATHLEN_INVALID_FOR_NON_CA",
    "ERR_PATHLEN_WITHOUT_KU_KEY_CERT_SIGN",
    "ERR_KU_KEY_CERT_SIGN_INVALID_FOR_NON_CA",
    "ERR_ISSUER_NAME_EMPTY",
    "ERR_SUBJECT_NAME_EMPTY",
    "ERR_MISSING_AUTHORITY_KEY_IDENTIFIER",
    "ERR_MISSING_SUBJECT_KEY_IDENTIFIER",
    "ERR_EMPTY_SUBJECT_ALT_NAME",
    "ERR_EMPTY_SUBJECT_SAN_NOT_CRITICAL",
    "ERR_CA_BCONS_NOT_CRITICAL",
    "ERR_AUTHORITY_KEY_IDENTIFIER_CRITICAL",
    "ERR_SUBJECT_KEY_IDENTIFIER_CRITICAL",
    "ERR_CA_CERT_MISSING_KEY_USAGE",
    "ERR_EXTENSIONS_REQUIRE_VERSION_3",
    "ERR_EC_KEY_EXPLICIT_PARAMS",
];

/// `ca-ignore-err` and `crt-ignore-err`: numbers, names or `all`.
pub(super) fn ignore_errors(
    _: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Outcome {
    let value = required(word, value, "error IDs list")?;
    let slot = if word.starts_with(b"ca-") {
        &mut bind.tls.ca_ignore_errors
    } else {
        &mut bind.tls.crt_ignore_errors
    };
    if value == b"all" {
        *slot = u128::MAX;
        return Ok(());
    }
    let most = VERIFY_ERRORS.len() as i64 - 1;
    for token in value.split(|&c| c == b',').filter(|t| !t.is_empty()) {
        let code = if token.first().is_some_and(u8::is_ascii_digit) {
            let code = i64::from(hap_core::number::atol(token) as i32);
            if code <= 0 || code > most {
                let range = format!("' : ID '{code}' out of range (1..{most}) in error IDs list '");
                return message(&[b"'", word, range.as_bytes(), value, b"'"]);
            }
            code
        } else {
            let known = token.strip_prefix(b"X509_V_").and_then(|name| {
                VERIFY_ERRORS
                    .iter()
                    .position(|known| known.as_bytes() == name)
            });
            let Some(code) = known else {
                return message(&[
                    b"'",
                    word,
                    b"' : error constant '",
                    token,
                    b"' unknown in error IDs list '",
                    value,
                    b"'",
                ]);
            };
            code as i64
        };
        *slot |= 1 << code;
    }
    Ok(())
}

/// The keys a `tls-ticket-keys` file must have at least (`TLS_TICKETS_NO`).
const TICKET_KEYS: usize = 3;

/// The keys are 128 or 256 bit ones, all alike, in base64.
fn ticket_keys(content: &[u8]) -> Result<(), String> {
    let mut size = None;
    let mut count = 0;
    // `fgets()` with a buffer of `LINESIZE` cuts longer lines.
    let lines = content
        .split_inclusive(|&c| c == b'\n')
        .flat_map(|line| line.chunks(2047));
    for line in lines {
        let line = line.split(|&c| c == 0).next().unwrap_or_default();
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let decoded = hap_core::base64::decode(line).ok().map(|key| key.len());
        let Some(decoded) = decoded.filter(|&length| length <= 80) else {
            return Err(format!("unable to decode base64 key on line {}", count + 1));
        };
        let expected = *size.get_or_insert(decoded);
        if !matches!(decoded, 48 | 80) || decoded != expected {
            return Err(format!("wrong sized key on line {}", count + 1));
        }
        count += 1;
    }
    if count < TICKET_KEYS {
        return Err(format!(
            "please supply at least {TICKET_KEYS} keys in the tls-tickets-file"
        ));
    }
    Ok(())
}

pub(super) fn tls_ticket_keys(
    options: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Outcome {
    let value = required(word, value, "TLS ticket keys file path")?;
    let content = match tls::read(options.system, value) {
        Ok(content) => content,
        // It opens, and nothing can be read.
        Err(e) if e.kind() == std::io::ErrorKind::IsADirectory => Vec::new(),
        Err(_) => return message(&[b"'", value, b"' : unable to load ssl tickets keys file"]),
    };
    if let Err(reason) = ticket_keys(&content) {
        return message(&[b"'", value, b"' : ", reason.as_bytes()]);
    }
    bind.tls.ticket_keys = Some(value.to_vec());
    Ok(())
}

pub(super) fn ktls(
    options: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Outcome {
    if value.is_empty() {
        return message(&[b"'", word, b"' expects \"on\" or \"off\" as an argument."]);
    }
    if !options.experimental_allowed {
        return message(&[
            b"'",
            word,
            b"' directive is experimental, must be allowed via a global \
              'expose-experimental-directives'",
        ]);
    }
    bind.tls.ktls = if value.eq_ignore_ascii_case(b"on") {
        true
    } else if value.eq_ignore_ascii_case(b"off") {
        false
    } else {
        return message(&[
            b"'",
            word,
            b"' expects \"on\" or \"off\" as an argument, got '",
            value,
            b"'.",
        ]);
    };
    options.experimental_used = true;
    Ok(())
}

pub(super) fn alpn(
    options: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Outcome {
    if value.is_empty() {
        return message(&[
            b"'",
            word,
            b"' : missing the comma-delimited ALPN protocol suite",
        ]);
    }
    let mut list = match tls::protocols(value) {
        Ok(list) => list,
        Err(name) => {
            return message(&[
                b"'",
                word,
                b"' : ALPN protocol name too long : '",
                &name,
                b"'",
            ]);
        }
    };
    if !options.h2_frontend {
        tls::remove_protocol(&mut list, b"h2", false);
    }
    let forbidden = !options.quic_interop && tls::remove_protocol(&mut list, b"hq-interop", true);
    bind.tls.alpn = Some(list);
    if forbidden {
        return message(&[
            b"'hq-interop' found in ALPN, forbidden unless QUIC interop testing is active.\n",
        ]);
    }
    Ok(())
}

pub(super) fn npn(_: &mut Options, bind: &mut BindLine, word: &[u8], value: &[u8]) -> Outcome {
    if value.is_empty() {
        return message(&[
            b"'",
            word,
            b"' : missing the comma-delimited NPN protocol suite",
        ]);
    }
    match tls::protocols(value) {
        Ok(list) => bind.tls.npn = Some(list),
        Err(name) => {
            return message(&[
                b"'",
                word,
                b"' : NPN protocol name too long : '",
                &name,
                b"'",
            ]);
        }
    }
    Ok(())
}

pub(super) fn quic_cc_algo(
    options: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Outcome {
    let keyword = String::from_utf8_lossy(word);
    match tls::congestion(&keyword, value, options.experimental_allowed) {
        Ok((congestion, experimental)) => {
            options.experimental_used |= experimental;
            bind.quic.congestion = Some(congestion);
            Ok(())
        }
        Err(CcError::Message(message)) => Err(Error::Fatal(message)),
        Err(CcError::Experimental(alert)) => {
            options.alert(&[&alert]);
            Err(Error::Unexplained)
        }
    }
}

pub(super) fn quic_socket(
    _: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Outcome {
    bind.quic.socket = match value {
        b"connection" => QuicSocket::Connection,
        b"listener" => QuicSocket::Listener,
        _ => {
            let what: &[u8] = if value.is_empty() {
                b"missing"
            } else {
                b"unknown"
            };
            return message(&[
                b"'",
                word,
                b"' : ",
                what,
                b" argument, use either connection or listener.",
            ]);
        }
    };
    Ok(())
}
