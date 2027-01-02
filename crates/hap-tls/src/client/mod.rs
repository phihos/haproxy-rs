//! The client side of TLS for one `server` line: what it offers, what it
//! verifies and which sessions it takes up again, ready for rustls.
//! C: ssl_sock.c: ssl_sock_prepare_srv_ssl_ctx(), ssl_sock_init(),
//! backend.c: connect_server() (the server name)

mod data;
mod hostcheck;
mod reasons;
mod sessions;
#[cfg(test)]
mod tests;
mod verify;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use rustls::client::{
    ClientConfig, KeyShareSelection, KeyShareSelector, ResolvesClientCert, Resumption,
    Tls12Resumption,
};
use rustls::crypto::SupportedKxGroup;
use rustls::pki_types::{DnsName, ServerName};
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{CertificateError, SignatureAlgorithm, SignatureScheme};

use crate::algorithms::{self, support};
use crate::crypto::{curve_scheme, dhe};
use crate::server::{
    BuildError, ContextSpec, Keys, Signs, certified, chain, sent_chain, too_small, trust,
    with_more_schemes,
};
use crate::store::{CaFile, CertificateData};
use crate::x509::Algorithm;

pub use data::{Handshake, Reason};

/// The suites of OpenSSL without `ciphersuites`.
const DEFAULT_SUITES: &[u8] =
    b"TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256";
/// Its signature algorithms, in its order.
const DEFAULT_SIGNATURES: [u16; 20] = [
    0x0905, 0x0906, 0x0904, 0x0403, 0x0503, 0x0603, 0x0807, 0x081a, 0x081b, 0x0809, 0x080a, 0x080b,
    0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201,
];
/// The `max_fragment_size` of a configuration with which no connection can be
/// made and for which OpenSSL sends the alert `internal_error`.
pub const STILLBORN: usize = 1;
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
    /// It is a health check's, which offers no session and takes away the one
    /// its thread has (`CO_FL_SSL_NO_CACHED_INFO`).
    pub check: bool,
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

/// The key shares of a group list: of the groups it marks, or of the first
/// where it marks none. OpenSSL sends these however the server chose before.
#[derive(Debug)]
struct Shares(Vec<u16>);

impl Shares {
    /// The one selector for `marked`, which a configuration wants for ever.
    /// There are only as many as there are lists of four groups.
    fn of(marked: Vec<u16>) -> &'static Shares {
        static MADE: Mutex<Vec<&'static Shares>> = Mutex::new(Vec::new());
        let mut made = MADE.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(&shares) = made.iter().find(|s| s.0 == marked) {
            return shares;
        }
        let shares = Box::leak(Box::new(Shares(marked)));
        made.push(shares);
        shares
    }
}

impl KeyShareSelector for Shares {
    fn select_key_shares(
        &self,
        _: Option<usize>,
        supported: &[&'static dyn SupportedKxGroup],
    ) -> KeyShareSelection {
        let mut selection = KeyShareSelection::new();
        let mut any = false;
        for (at, group) in supported.iter().enumerate() {
            if self.0.contains(&u16::from(group.name())) {
                selection.insert(at);
                any = true;
            }
        }
        if any { selection } else { selection.with(0) }
    }
}

/// The key of a certificate which the level of the context refuses to send:
/// the handshake of a server which asks for it fails.
#[derive(Debug)]
struct Unsendable {
    key: Arc<dyn SigningKey>,
    /// Nothing signs with it, so no certificate is sent.
    silent: bool,
}

impl SigningKey for Unsendable {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let signer = self.key.choose_scheme(offered);
        let signer = signer.filter(|_| !self.silent)?;
        Some(Box::new(Unsigned(signer.scheme())))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.key.algorithm()
    }
}

#[derive(Debug)]
struct Unsigned(SignatureScheme);

impl Signer for Unsigned {
    fn sign(&self, _: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        Err(rustls::Error::General("ee key too small".to_string()))
    }

    fn scheme(&self) -> SignatureScheme {
        self.0
    }
}

/// The configuration made for one server name on one thread.
struct Made {
    sni: Option<Vec<u8>>,
    verifier: Arc<verify::Verifier>,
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
    /// Those of the server, which its other clients may share.
    sessions: Arc<sessions::Sessions>,
    /// Whether it is a health check's.
    check: bool,
    /// See [`Connect::stillborn`].
    stillborn: Option<Reason>,
    /// `ssl-max-ver` leaves no TLS 1.3.
    no_tls13: bool,
    level: u8,
    /// For the server name of each thread's last connection.
    last: Mutex<BTreeMap<usize, Arc<Made>>>,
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
    /// The tickets the server had given before this connection.
    tickets: u64,
    /// Why no handshake can begin, as OpenSSL says when the security level
    /// leaves it nothing to write a ClientHello with.
    pub stillborn: Option<Reason>,
    no_tls13: bool,
    /// The security level of the line.
    pub level: u8,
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

    /// Whether the server has given a ticket since this connection was made
    /// ready.
    pub fn has_new_ticket(&self) -> bool {
        self.made.sessions.tickets() > self.tickets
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
    /// Has the keys of its connections let out, for the kernel to do the
    /// records (`ktls on`).
    pub fn hand_to_kernel(mut self) -> Client {
        self.base.enable_secret_extraction = true;
        self
    }

    pub fn new(spec: ServerSpec) -> Result<Client, BuildError> {
        let mut provider = crate::crypto::provider();
        let level = security_level(spec.ciphers, spec.security_level);
        let mut tls13 = algorithms::ciphersuites(spec.ciphersuites.unwrap_or(DEFAULT_SUITES))
            .unwrap_or_default();
        let mut tls12: Vec<u16> = algorithms::ciphers(spec.ciphers.unwrap_or(b"DEFAULT"))
            .map_or_else(Vec::new, |c| c.iter().map(|c| c.id).collect());
        if !spec.tls13 {
            tls13.clear();
        }
        if !spec.tls12 || spec.quic {
            tls12.clear();
        }
        let mut tls13 = support::of(tls13, &support::TLS13_SUITES);
        let mut tls12 = support::of(tls12, &support::TLS12_SUITES);
        let weak13 = tls13.clone();
        let weak12 = tls12.clone();
        tls13.retain(|&id| support::suite_allowed(id, level));
        tls12.retain(|&id| support::suite_allowed(id, level));
        // A level which refuses every suite of the line's highest version
        // fails the connections (`ssl_cipher_list_to_bytes()`).
        let (listed, left) = if spec.tls13 {
            (&weak13, &tls13)
        } else {
            (&weak12, &tls12)
        };
        let no_suite = !listed.is_empty() && left.is_empty();
        // rustls is given them all the same.
        if tls13.is_empty() && tls12.is_empty() {
            (tls13, tls12) = (weak13, weak12);
        }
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
        let selected_groups =
            algorithms::groups(spec.groups.unwrap_or(b"DEFAULT")).unwrap_or_default();
        let listed: Vec<u16> = selected_groups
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
        // As on a `bind` line, a level which refuses them all fails the
        // connections, not the start.
        let no_group = provider.kx_groups.is_empty()
            && selected_groups
                .ids
                .iter()
                .any(|g| support::GROUPS.contains(g));
        if no_group {
            provider.kx_groups = crate::crypto::provider().kx_groups;
        }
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
        let mut schemes = support::of(selected, &support::SIGNATURES);
        if schemes.is_empty() {
            return Err(BuildError::Selection);
        }
        // rustls ends the handshake of a server which signs with SHA-224.
        schemes.retain(|&s| support::signature_allowed(s, level) && s >> 8 != 3);
        // ML-DSA is of TLS 1.3 alone, and offered only where that is spoken.
        schemes.retain(|&s| spec.tls13 || s >> 8 != 9);
        // What OpenSSL cannot write a ClientHello with: the connections fail,
        // for the first of these it meets. In TLS 1.2 alone no signature
        // algorithm leaves no suite, and no group does not matter to OpenSSL,
        // which sends its hello without.
        let stillborn = if no_suite || tls13.is_empty() && schemes.is_empty() {
            Some(Reason::NoCiphers)
        } else if tls13.is_empty() {
            None
        } else if no_group {
            Some(Reason::NoGroups)
        } else if schemes.is_empty() {
            Some(Reason::NoSignatures)
        } else if !support::key_share_allowed(&selected_groups, level) {
            Some(Reason::NoKeyShare)
        } else {
            None
        };
        // Of those it does not matter, rustls still needs a group.
        let silent = stillborn.is_none() && no_group;
        let schemes: Vec<SignatureScheme> =
            schemes.into_iter().map(SignatureScheme::from).collect();
        let context = ContextSpec {
            ca_file: spec.ca_file,
            crl_file: spec.crl_file,
            sigalgs: spec.client_sigalgs.or(spec.sigalgs),
            tls13: spec.tls13,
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
                let skip = spec.skip_self_issued_ca;
                let mut made = certified(data, &context, skip, signs, level)?;
                let chain = sent_chain(data, skip);
                if too_small(&data.certificate, chain, level).is_some() {
                    // In TLS 1.3 a key on a curve whose scheme the level
                    // refuses signs nothing: no certificate is sent.
                    let silent = match data.key.algorithm {
                        Algorithm::Ec(curve) => {
                            spec.tls13
                                && curve_scheme(curve)
                                    .is_some_and(|s| !support::signature_allowed(s.into(), level))
                        }
                        _ => false,
                    };
                    made.key = Arc::new(Unsendable {
                        key: made.key,
                        silent,
                    });
                }
                Ok::<_, BuildError>(made)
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
        let marked = selected_groups
            .key_shares
            .iter()
            .copied()
            .filter(|&g| g != 0);
        base.kx_selector = Shares::of(marked.collect());
        base.alpn_protocols = spec.alpn.to_vec();
        // `make` says what a connection keeps; the builder's cache of 256
        // sessions was 14 kB for each server and never looked at.
        base.resumption = Resumption::disabled();
        base.max_fragment_size =
            (spec.max_record > 0).then(|| (spec.max_record as usize).clamp(27, 16384) + 5);
        // rustls refuses to make a connection of this, before it has written
        // anything. Where OpenSSL sends an alert, whoever connects does, at
        // [`STILLBORN`].
        if stillborn.is_some() {
            base.max_fragment_size = Some(STILLBORN);
        } else if silent {
            base.max_fragment_size = Some(STILLBORN + 1);
        }
        Ok(Client {
            base,
            trust,
            verify_host: spec.verify_host.map(<[u8]>::to_vec),
            schemes,
            groups: listed,
            reuse: spec.reuse,
            tickets: spec.tickets && level < 3,
            unwanted,
            sessions: Arc::default(),
            check: spec.check,
            stillborn,
            no_tls13: !spec.tls13,
            level,
            last: Mutex::default(),
        })
    }

    /// Has this client keep and offer the sessions of `of`, another one of the
    /// same server: C has them in the server, whatever a connection offers by
    /// ALPN.
    pub fn sharing(mut self, of: &Client) -> Client {
        self.sessions = of.sessions.clone();
        // rustls ties a session to the certificate it was made with.
        let creds = &of.base.client_auth_cert_resolver;
        self.base.client_auth_cert_resolver = creds.clone();
        self
    }

    /// `other` is the verifier another thread has for the same name.
    fn make(
        &self,
        thread: usize,
        sni: Option<&[u8]>,
        wire: Option<&ServerName<'static>>,
        other: Option<Arc<verify::Verifier>>,
    ) -> Made {
        let mut config = self.base.clone();
        // What was sent is what counts, and `verifyhost` only without it.
        let name = match (sni, &self.verify_host) {
            (Some(sni), _) => Some((sni.to_vec(), true)),
            (None, Some(host)) => Some((host.clone(), false)),
            (None, None) => None,
        };
        let verifier = self.sessions.verifier(sni).or(other).unwrap_or_else(|| {
            Arc::new(verify::Verifier {
                trust: self.trust.clone(),
                name,
                schemes: self.schemes.clone(),
                groups: self.groups.clone(),
                supported: crate::crypto::algorithms(),
            })
        });
        config
            .dangerous()
            .set_certificate_verifier(verifier.clone());
        config.enable_sni = wire.is_some();
        let sessions = Arc::new(sessions::Store {
            sessions: self.sessions.clone(),
            thread,
            sni: sni.map(<[u8]>::to_vec),
            check: self.check,
            verifier: verifier.clone(),
        });
        let tls12 = if self.tickets {
            Tls12Resumption::SessionIdOrTickets
        } else {
            Tls12Resumption::SessionIdOnly
        };
        config.resumption = if self.check {
            let eraser = Arc::new(sessions::Eraser {
                sessions: self.sessions.clone(),
                thread,
            });
            Resumption::store(eraser).tls12_resumption(tls12)
        } else if self.reuse {
            Resumption::store(sessions.clone()).tls12_resumption(tls12)
        } else {
            Resumption::disabled()
        };
        Made {
            sni: sni.map(<[u8]>::to_vec),
            verifier,
            config: Arc::new(config),
            sessions,
        }
    }

    /// What a connection of `thread` with the value of `sni`, if it has one, is
    /// made with. A name that is not a DNS name, such as an address, is verified
    /// against but not sent, as rustls sends no other.
    pub fn connect(&self, thread: usize, sni: Option<&[u8]>) -> Connect {
        let sni = sni.and_then(server_name);
        let wire = sni
            .and_then(|s| std::str::from_utf8(s).ok())
            .and_then(|s| DnsName::try_from(s).ok())
            .map(|n| ServerName::DnsName(n.to_owned()));
        let made = {
            let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
            match last.get(&thread) {
                Some(made) if made.sni.as_deref() == sni => made.clone(),
                _ => {
                    let mut others = last.values().filter(|m| m.sni.as_deref() == sni);
                    let other = others.next().map(|m| m.verifier.clone());
                    let made = Arc::new(self.make(thread, sni, wire.as_ref(), other));
                    last.insert(thread, made.clone());
                    made
                }
            }
        };
        Connect {
            config: made.config.clone(),
            name: wire
                .unwrap_or_else(|| ServerName::IpAddress(std::net::Ipv4Addr::UNSPECIFIED.into())),
            offered: made.sessions.known(),
            tickets: made.sessions.tickets(),
            stillborn: self.stillborn,
            no_tls13: self.no_tls13,
            level: self.level,
            made,
            unwanted: self.unwanted,
        }
    }
}
