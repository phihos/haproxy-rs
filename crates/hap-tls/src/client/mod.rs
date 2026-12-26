//! The client side of TLS for one `server` line: what it offers, what it
//! verifies and which sessions it takes up again, ready for rustls.
//! C: ssl_sock.c: ssl_sock_prepare_srv_ssl_ctx(), ssl_sock_init(),
//! backend.c: connect_server() (the server name)

mod data;
mod hostcheck;
mod sessions;
#[cfg(test)]
mod tests;
mod verify;

use std::sync::{Arc, Mutex, PoisonError};

use rustls::client::{ClientConfig, ResolvesClientCert, Resumption, Tls12Resumption};
use rustls::pki_types::{DnsName, ServerName};
use rustls::sign::CertifiedKey;
use rustls::{CertificateError, SignatureScheme};

use crate::algorithms::{self, support};
use crate::crypto::dhe;
use crate::server::{
    BuildError, ContextSpec, Keys, Signs, certified, chain, trust, with_more_schemes,
};
use crate::store::{CaFile, CertificateData};

pub use data::{Handshake, Reason};

/// The suites of OpenSSL without `ciphersuites`.
const DEFAULT_SUITES: &[u8] =
    b"TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256";
/// Its signature algorithms, in its order.
const DEFAULT_SIGNATURES: [u16; 13] = [
    0x0403, 0x0503, 0x0603, 0x0807, 0x0809, 0x080a, 0x080b, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501,
    0x0601,
];
/// The suites and groups of 128 bits, which levels 4 and 5 refuse.
const SMALL_SUITES: [u16; 5] = [0x1301, 0x009e, 0xc02b, 0xc02f, 0x00a8];
/// The longest server name OpenSSL takes (`TLSEXT_MAXLEN_host_name`).
const MAX_NAME: usize = 255;

/// What a `server` line says about TLS.
#[derive(Clone, Copy, Default)]
pub struct ServerSpec<'a> {
    pub tls12: bool,
    pub tls13: bool,
    pub ciphers: Option<&'a [u8]>,
    pub ciphersuites: Option<&'a [u8]>,
    pub groups: Option<&'a [u8]>,
    /// What the server may sign with.
    pub sigalgs: Option<&'a [u8]>,
    /// What the client certificate is signed with.
    pub client_sigalgs: Option<&'a [u8]>,
    /// The protocols offered, in order.
    pub alpn: &'a [Vec<u8>],
    /// `verify required`
    pub verify: bool,
    /// `verifyhost`
    pub verify_host: Option<&'a [u8]>,
    pub ca_file: Option<&'a CaFile>,
    pub crl_file: Option<&'a CaFile>,
    /// `crt`
    pub certificate: Option<&'a CertificateData>,
    /// `ssl-security-level`
    pub security_level: u8,
    /// `ssl-skip-self-issued-ca`
    pub skip_self_issued_ca: bool,
    /// `tune.ssl.maxrecord`; 0 is no limit.
    pub max_record: u32,
    /// Not with `no-ssl-reuse`.
    pub reuse: bool,
    /// Not with `no-tls-tickets`, which TLS 1.2 alone takes notice of.
    pub tickets: bool,
    /// For QUIC, which is TLS 1.3 with suites that protect packets.
    pub quic: bool,
}

#[derive(Debug)]
struct Credentials(Arc<CertifiedKey>);

impl ResolvesClientCert for Credentials {
    /// The certificate of `crt`, whichever authorities the server names, if
    /// it takes a signature of its key.
    fn resolve(&self, _: &[&[u8]], offered: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        self.0.key.choose_scheme(offered).map(|_| self.0.clone())
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// The configuration made for one server name, with its sessions.
struct Made {
    sni: Option<Vec<u8>>,
    config: Arc<ClientConfig>,
    sessions: Arc<sessions::Store>,
}

/// TLS to one server.
pub struct Client {
    base: ClientConfig,
    trust: Option<Arc<chain::Trust>>,
    verify_host: Option<Vec<u8>>,
    schemes: Vec<SignatureScheme>,
    /// The groups offered, by number.
    groups: Vec<u16>,
    reuse: bool,
    tickets: bool,
    /// See [`Connect::unwanted`].
    unwanted: Option<rustls::CipherSuite>,
    /// For the server name of the last connection.
    last: Mutex<Option<Arc<Made>>>,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client").finish_non_exhaustive()
    }
}

/// What one connection is made with.
#[derive(Clone)]
pub struct Connect {
    pub config: Arc<ClientConfig>,
    /// What rustls calls the server.
    pub name: ServerName<'static>,
    made: Arc<Made>,
    /// What is known of the session which is offered.
    offered: sessions::Known,
    /// A suite which is offered without having been selected, for QUIC: a
    /// connection which ends up with it is not to be used. rustls makes no
    /// QUIC client without `TLS_AES_128_GCM_SHA256` among what it offers.
    pub unwanted: Option<rustls::CipherSuite>,
}

impl Connect {
    /// The handshake begins now, with the session kept now: other connections
    /// may keep another before it ends.
    pub fn offer(&mut self) {
        self.offered = self.made.sessions.known();
    }

    /// The configuration of a connection whose secrets `keys` is to have.
    pub fn logging(&self, keys: Arc<Keys>) -> Arc<ClientConfig> {
        let mut config = ClientConfig::clone(&self.config);
        config.key_log = keys;
        Arc::new(config)
    }

    /// The handshake failed: its session is not to be used again.
    pub fn failed(&self) {
        self.made.sessions.forget();
    }
}

/// `@SECLEVEL=n` among the ciphers sets the level of the context, which the
/// certificates are held to as well. The last one counts.
pub(crate) fn security_level(ciphers: Option<&[u8]>, level: u8) -> u8 {
    const RULE: &[u8] = b"@SECLEVEL=";
    ciphers
        .unwrap_or_default()
        .windows(RULE.len() + 1)
        .filter(|w| w.starts_with(RULE))
        .filter_map(|w| w[RULE.len()].checked_sub(b'0').filter(|&n| n <= 5))
        .next_back()
        .unwrap_or(level)
}

/// Whether the certificate was refused for its name, and whether that name
/// had been sent: such a server is not tried again.
pub fn name_mismatch(error: &rustls::Error) -> Option<bool> {
    let rustls::Error::InvalidCertificate(CertificateError::Other(other)) = error else {
        return None;
    };
    other.0.downcast_ref::<verify::Mismatch>().map(|m| m.sni)
}

/// The name as `SSL_set_tlsext_host_name()` takes it: up to a NUL, and none
/// when that leaves nothing or too much.
fn server_name(sample: &[u8]) -> Option<&[u8]> {
    let end = sample.iter().position(|&c| c == 0).unwrap_or(sample.len());
    Some(&sample[..end]).filter(|n| (1..=MAX_NAME).contains(&n.len()))
}

impl Client {
    pub fn new(spec: ServerSpec) -> Result<Client, BuildError> {
        let mut provider = crate::crypto::provider();
        let level = security_level(spec.ciphers, spec.security_level);
        let mut tls13 = algorithms::ciphersuites(spec.ciphersuites.unwrap_or(DEFAULT_SUITES))
            .unwrap_or_default();
        let mut tls12: Vec<u16> = algorithms::ciphers(spec.ciphers.unwrap_or(b"DEFAULT"))
            .map_or_else(Vec::new, |c| c.iter().map(|c| c.id).collect());
        if level >= 4 {
            tls13.retain(|id| !SMALL_SUITES.contains(id));
            tls12.retain(|id| !SMALL_SUITES.contains(id));
        }
        if !spec.tls13 {
            tls13.clear();
        }
        if !spec.tls12 || spec.quic {
            tls12.clear();
        }
        let tls13 = support::of(tls13, &support::TLS13_SUITES);
        let tls12 = support::of(tls12, &support::TLS12_SUITES);
        let versions: Vec<_> = [
            (&tls13, &rustls::version::TLS13),
            (&tls12, &rustls::version::TLS12),
        ]
        .into_iter()
        .filter(|(list, _)| !list.is_empty())
        .map(|(_, version)| version)
        .collect();
        let ours: Vec<_> = provider
            .cipher_suites
            .iter()
            .map(|&s| with_more_schemes(s))
            .collect();
        provider.cipher_suites = tls13
            .iter()
            .chain(&tls12)
            .filter_map(|&id| ours.iter().find(|s| u16::from(s.suite()) == id).copied())
            .collect();
        let selected = algorithms::groups(spec.groups.unwrap_or(b"DEFAULT")).unwrap_or_default();
        let listed: Vec<u16> = selected
            .ids
            .iter()
            .copied()
            .filter(|&id| support::group_allowed(id, level))
            .collect();
        provider.kx_groups = listed
            .iter()
            .filter(|id| support::GROUPS.contains(id))
            .filter_map(|&id| {
                provider
                    .kx_groups
                    .iter()
                    .find(|g| u16::from(g.name()) == id)
                    .copied()
            })
            .collect();
        let mut unwanted = None;
        if spec.quic {
            provider.cipher_suites = crate::quic::suites(&provider.cipher_suites);
            let aes128 = rustls::CipherSuite::TLS13_AES_128_GCM_SHA256;
            if !provider.cipher_suites.is_empty()
                && !provider.cipher_suites.iter().any(|s| s.suite() == aes128)
            {
                // Last, so that a server which follows the client takes a
                // selected one.
                let all = crate::quic::suites(&ours);
                provider
                    .cipher_suites
                    .extend(all.into_iter().filter(|s| s.suite() == aes128));
                unwanted = Some(aes128);
            }
        }
        if versions.is_empty() || provider.kx_groups.is_empty() {
            return Err(BuildError::Selection);
        }
        let accepted: Vec<_> = dhe::accepted(level)
            .filter(|_| {
                provider
                    .cipher_suites
                    .iter()
                    .any(|s| support::DHE_SUITES.contains(&u16::from(s.suite())))
            })
            .collect();
        provider.kx_groups.extend(accepted);
        dhe::retain_usable(&mut provider);
        let selected = spec.sigalgs.map_or_else(
            || DEFAULT_SIGNATURES.to_vec(),
            |l| algorithms::sigalgs(l).unwrap_or_default(),
        );
        let schemes: Vec<SignatureScheme> = support::of(selected, &support::SIGNATURES)
            .into_iter()
            .map(SignatureScheme::from)
            .collect();
        if schemes.is_empty() {
            return Err(BuildError::Selection);
        }
        let context = ContextSpec {
            ca_file: spec.ca_file,
            crl_file: spec.crl_file,
            sigalgs: spec.client_sigalgs.or(spec.sigalgs),
            ..ContextSpec::default()
        };
        let trust = if spec.verify {
            let supported = provider.signature_verification_algorithms.all;
            let purpose = chain::Purpose::Server;
            Some(Arc::new(trust(&context, level, purpose, supported)?))
        } else {
            None
        };
        let credentials = spec
            .certificate
            .map(|data| {
                let signs = Signs::Client { tls12: spec.tls12 };
                certified(data, &context, spec.skip_self_issued_ca, signs)
            })
            .transpose()?
            .map(Arc::new);
        // The verifier is replaced for each server name.
        let builder = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&versions)
            .map_err(|_| BuildError::Selection)?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verify::Verifier {
                trust: trust.clone(),
                name: None,
                schemes: schemes.clone(),
                groups: listed.clone(),
                supported: crate::crypto::algorithms(),
            }));
        let mut base = match credentials {
            Some(key) => builder.with_client_cert_resolver(Arc::new(Credentials(key))),
            None => builder.with_no_client_auth(),
        };
        base.alpn_protocols = spec.alpn.to_vec();
        base.max_fragment_size =
            (spec.max_record > 0).then(|| (spec.max_record as usize).clamp(27, 16384) + 5);
        Ok(Client {
            base,
            trust,
            verify_host: spec.verify_host.map(<[u8]>::to_vec),
            schemes,
            groups: listed,
            reuse: spec.reuse,
            tickets: spec.tickets,
            unwanted,
            last: Mutex::new(None),
        })
    }

    fn make(&self, sni: Option<&[u8]>, wire: Option<&ServerName<'static>>) -> Made {
        let mut config = self.base.clone();
        // What was sent is what counts, and `verifyhost` only without it.
        let name = match (sni, &self.verify_host) {
            (Some(sni), _) => Some((sni.to_vec(), true)),
            (None, Some(host)) => Some((host.clone(), false)),
            (None, None) => None,
        };
        config
            .dangerous()
            .set_certificate_verifier(Arc::new(verify::Verifier {
                trust: self.trust.clone(),
                name,
                schemes: self.schemes.clone(),
                groups: self.groups.clone(),
                supported: crate::crypto::algorithms(),
            }));
        config.enable_sni = wire.is_some();
        let sessions = Arc::new(sessions::Store::default());
        config.resumption = if self.reuse {
            Resumption::store(sessions.clone()).tls12_resumption(if self.tickets {
                Tls12Resumption::SessionIdOrTickets
            } else {
                Tls12Resumption::SessionIdOnly
            })
        } else {
            Resumption::disabled()
        };
        Made {
            sni: sni.map(<[u8]>::to_vec),
            config: Arc::new(config),
            sessions,
        }
    }

    /// What a connection with the value of `sni`, if it has one, is made
    /// with. A name that is not a DNS name, such as an address, is verified
    /// against but not sent, as rustls sends no other.
    pub fn connect(&self, sni: Option<&[u8]>) -> Connect {
        let sni = sni.and_then(server_name);
        let wire = sni
            .and_then(|s| std::str::from_utf8(s).ok())
            .and_then(|s| DnsName::try_from(s).ok())
            .map(|n| ServerName::DnsName(n.to_owned()));
        let made = {
            let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
            match &*last {
                // A session belongs to the name it was made with.
                Some(made) if made.sni.as_deref() == sni => made.clone(),
                _ => {
                    let made = Arc::new(self.make(sni, wire.as_ref()));
                    *last = Some(made.clone());
                    made
                }
            }
        };
        Connect {
            config: made.config.clone(),
            name: wire
                .unwrap_or_else(|| ServerName::IpAddress(std::net::Ipv4Addr::UNSPECIFIED.into())),
            offered: made.sessions.known(),
            made,
            unwanted: self.unwanted,
        }
    }
}
