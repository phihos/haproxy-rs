//! The server side of TLS for one `bind` line: a certificate with its options
//! chosen by the name a client asks for, and the rustls configuration of that
//! connection.
//! C: ssl_sock.c: ssl_sock_prepare_ctx(), ssl_initial_ctx()

pub mod chain;
mod constraints;
mod crl;
mod generate;
pub(crate) mod info;
mod keys;
pub mod keyshare;
pub(crate) mod name;
pub(crate) mod names;
mod resources;
mod resume;
mod select;
#[cfg(test)]
mod tests;
pub(crate) mod verify;

use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use rustls::crypto::CryptoProvider;
use rustls::server::{
    ClientHello, ProducesTickets, ResolvesServerCert, ServerConfig, VerifierBuilderError,
};
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{
    CipherSuite, CipherSuiteCommon, DistinguishedName, SignatureAlgorithm, SignatureScheme,
    SupportedCipherSuite, Tls12CipherSuite, Tls13CipherSuite,
};

use crate::algorithms::DhParameters;
use crate::algorithms::{self, support};
use crate::client::security_level;
use crate::crypto::dhe;
use crate::crypto::{curve_group, curve_scheme, provider, signing_key};
use crate::ocsp::ServeRef;
use crate::store::security::weak;
use crate::store::{CaFile, CertificateData, SniNames};
use crate::x509::{Algorithm, Certificate};

pub use generate::{Authority, Generated, Generator};
pub use keys::Keys;
pub use resume::{ContextId, Sessions, TicketKeys};
pub use select::Kind;
pub use verify::{Found, Outcome, Verification};

/// What `tune.ssl.cachesize` is when it is not set.
const EARLY_SESSIONS: usize = 20000;

/// The suites of OpenSSL without `ciphersuites`.
const DEFAULT_SUITES: &[u8] =
    b"TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256";
/// Its order of signature algorithms, which is also the server's preference.
const DEFAULT_SIGNATURES: [u16; 22] = [
    0x0905, 0x0906, 0x0904, 0x0403, 0x0503, 0x0603, 0x0807, 0x081a, 0x081b, 0x0809, 0x080a, 0x080b,
    0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0303, 0x0203, 0x0301, 0x0201,
];
const CHACHA: [u16; 3] = [0x1303, 0xcca8, 0xcca9];

/// The suites of TLS 1.2 which take an ECDSA signature. Parsing the list is
/// more work than the rest of a handshake's own, so it is done once.
fn ecdsa_suites() -> &'static [u16] {
    static SUITES: OnceLock<Vec<u16>> = OnceLock::new();
    SUITES.get_or_init(|| {
        let all = algorithms::ciphers(b"ALL");
        let all = all.iter().flatten();
        all.filter(|c| c.std.contains("_ECDSA_"))
            .map(|c| c.id)
            .collect()
    })
}

/// `verify`
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Verify {
    #[default]
    None,
    Optional,
    Required,
}

/// What a `bind` line, or one of its certificates, says about connections.
#[derive(Clone, Copy, Default)]
pub struct ContextSpec<'a> {
    pub tls12: bool,
    pub tls13: bool,
    pub ciphers: Option<&'a [u8]>,
    pub ciphersuites: Option<&'a [u8]>,
    /// `curves`, or else `ecdhe`.
    pub groups: Option<&'a [u8]>,
    pub sigalgs: Option<&'a [u8]>,
    pub client_sigalgs: Option<&'a [u8]>,
    /// The protocols in the order of preference.
    pub alpn: &'a [Vec<u8>],
    pub verify: Verify,
    pub ca_file: Option<&'a CaFile>,
    pub ca_verify_file: Option<&'a CaFile>,
    pub crl_file: Option<&'a CaFile>,
    pub no_ca_names: bool,
    pub prefer_client_ciphers: bool,
    pub tickets: bool,
}

/// A certificate with the options it is served with.
pub struct InstanceSpec<'a> {
    pub data: &'a CertificateData,
    /// The path it is known by.
    pub name: &'a [u8],
    /// The names of its `crt-list` line.
    pub filters: &'a [Vec<u8>],
    pub context: ContextSpec<'a>,
}

/// What a `bind` line serves.
pub struct LineSpec<'a> {
    pub instances: Vec<InstanceSpec<'a>>,
    /// Which of them answers to which name.
    pub names: &'a SniNames<usize>,
    /// The line's own options, which the choice of a certificate goes by.
    pub line: ContextSpec<'a>,
    pub strict_sni: bool,
    /// `ca-ignore-err` and `crt-ignore-err`
    pub ignore_ca: u128,
    pub ignore_crt: u128,
    /// `tune.ssl.hard-maxrecord` and `maxrecord`; 0 is no limit.
    pub max_record: u32,
    /// With `allow-0rtt`, the most early data a client may send.
    pub early_data: Option<u32>,
    /// With `generate-certificates`.
    pub generator: Option<Generator>,
    /// `ssl-security-level`
    pub security_level: u8,
    /// Of `ssl-dh-param-file`, and `tune.ssl.default-dh-param`.
    pub dh_parameters: Option<Arc<DhParameters>>,
    pub default_dh_param: u32,
    /// `ssl-skip-self-issued-ca`
    pub skip_self_issued_ca: bool,
    /// `ktls on`: the keys are let out, for the kernel to do the records.
    pub kernel: bool,
    pub sessions: Arc<Sessions>,
    /// Of `tls-ticket-keys`, or those of the process.
    pub ticket_keys: Arc<TicketKeys>,
}

/// Why a line cannot be served; C would have served it.
#[derive(Debug, PartialEq, Eq)]
pub enum BuildError {
    /// rustls cannot sign with the key of the certificate.
    Key,
    /// Nothing of the lists or versions is left.
    Selection,
    /// A CA or CRL file that rustls or we cannot read.
    Trust,
}

impl std::fmt::Display for BuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Key => "a key rustls cannot sign with",
            Self::Selection => "no version, cipher or group that rustls has",
            Self::Trust => "a CA or CRL file that cannot be used",
        })
    }
}

impl From<VerifierBuilderError> for BuildError {
    fn from(_: VerifierBuilderError) -> Self {
        Self::Trust
    }
}

/// The signing key with the order OpenSSL applies: the context's own on a
/// server (`SSL_OP_CIPHER_SERVER_PREFERENCE`), the peer's on a client, which
/// does not set that option. rustls does not say which version asks, and an
/// ECDSA key signs with its own scheme alone in TLS 1.3, so for one the peer's
/// order counts where it names PKCS#1 or SHA-1, which TLS 1.3 has not.
#[derive(Debug)]
pub(crate) struct Preferred {
    key: Arc<dyn SigningKey>,
    order: Vec<SignatureScheme>,
    of_the_peer: bool,
    /// The context speaks no TLS 1.3.
    before_tls13: bool,
}

impl SigningKey for Preferred {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let older = || {
            offered
                .iter()
                .any(|&s| matches!(u16::from(s), 0x0201 | 0x0203 | 0x0401 | 0x0501 | 0x0601))
        };
        let any_order = self.key.algorithm() != SignatureAlgorithm::ECDSA || self.before_tls13;
        if self.of_the_peer && (any_order || older()) {
            return offered
                .iter()
                .filter(|s| self.order.contains(s))
                .find_map(|&s| self.key.choose_scheme(&[s]));
        }
        self.order
            .iter()
            .filter(|s| offered.contains(s))
            .find_map(|&s| self.key.choose_scheme(&[s]))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.key.algorithm()
    }
}

/// A key whose scheme is chosen before rustls asks. In TLS 1.2 it drops from
/// the ClientHello the schemes it has no names for, `rsa_pss_pss_*` among
/// them, but signs with whatever scheme the key answers.
#[derive(Debug)]
struct Decided {
    key: Arc<dyn SigningKey>,
    scheme: SignatureScheme,
}

impl SigningKey for Decided {
    fn choose_scheme(&self, _: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        self.key.choose_scheme(&[self.scheme])
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.key.algorithm()
    }
}

#[derive(Debug)]
struct Fixed(Arc<CertifiedKey>);

impl ResolvesServerCert for Fixed {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

/// The options of a context, ready for rustls.
struct Context {
    versions: Vec<&'static rustls::SupportedProtocolVersion>,
    suites: Vec<rustls::SupportedCipherSuite>,
    /// The groups in tuples of equally good ones, the best tuple first.
    groups: Vec<Vec<&'static dyn rustls::crypto::SupportedKxGroup>>,
    /// All the groups the lists select, whether rustls has them or not: what
    /// OpenSSL holds the curve of a certificate to before TLS 1.3.
    curves: Vec<u16>,
    alpn: Vec<Vec<u8>>,
    verify: Verify,
    trust: Option<Arc<chain::Trust>>,
    names: Arc<[DistinguishedName]>,
    client_signatures: Vec<SignatureScheme>,
    prefer_client_ciphers: bool,
    tickets: bool,
    /// The parameters of the DHE suites, where there are any.
    dh: Option<&'static dhe::Dh>,
    level: u8,
    /// `sigalgs`, where the line has them.
    signatures: Option<Vec<u16>>,
    /// The level refuses every group of the lists.
    no_group: bool,
}

/// One certificate of a line, ready to serve.
pub struct Instance {
    context: Context,
    /// The certificate itself, which the fetches show.
    certificate: Arc<crate::x509::Certificate>,
    name: Arc<[u8]>,
    /// The key for TLS 1.3, and for what came before it.
    key: [Arc<CertifiedKey>; 2],
    /// The entry of the certificate in the table of OCSP responses, and the
    /// keys with the response that was last stapled, by its version.
    ocsp: Option<Stapling>,
    kind: Kind,
    /// What its sessions belong to.
    id: ContextId,
    /// The key, without the line's order of signatures.
    signer: [Arc<dyn SigningKey>; 2],
    /// Why the level of the context refuses to send the certificates.
    small: Option<Refusal>,
}

impl std::fmt::Debug for Instance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Instance").finish_non_exhaustive()
    }
}

/// What stapling a certificate's response is made of.
struct Stapling {
    entry: ServeRef,
    made: Mutex<Option<(u64, [Arc<CertifiedKey>; 2])>>,
}

impl Stapling {
    /// `ssl_sock_ocsp_stapling_cbk()`: `key[older]` with the response of the
    /// entry, `None` when there is none to staple.
    fn key(&self, keys: &[Arc<CertifiedKey>; 2], older: usize) -> Option<Arc<CertifiedKey>> {
        let (version, response) = self.entry.stapled(unix_time())?;
        let mut made = self.made.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((known, stapled)) = &*made
            && *known == version
        {
            return Some(stapled[older].clone());
        }
        let stapled = keys.each_ref().map(|key| {
            let mut key = CertifiedKey::clone(key);
            key.ocsp = Some(response.to_vec());
            Arc::new(key)
        });
        let key = stapled[older].clone();
        *made = Some((version, stapled));
        Some(key)
    }
}

/// What all certificates of a line are made with.
#[derive(Clone)]
struct Common {
    dh_parameters: Option<Arc<DhParameters>>,
    default_dh_param: u32,
    ignore_ca: u128,
    ignore_crt: u128,
    security_level: u8,
    skip_self_issued_ca: bool,
    kernel: bool,
}

/// The TLS of one `bind` line. What is replaced while it serves leaves its
/// place empty; the numbers of the others stay.
#[derive(Clone)]
pub struct Server {
    instances: Vec<Option<Arc<Instance>>>,
    names: SniNames<usize>,
    strict_sni: bool,
    /// The suites of the line, by number, as the choice of a certificate
    /// looks at them.
    line_suites: Vec<u16>,
    line_tls13: bool,
    common: Common,
    max_fragment: Option<usize>,
    early_data: Option<u32>,
    generator: Option<Generator>,
    sessions: Arc<Sessions>,
    /// Where those of early data are with `tune.ssl.cachesize 0`: OpenSSL
    /// takes it with tickets, rustls only with a session which is kept.
    early_sessions: OnceLock<Arc<Sessions>>,
    ticket_keys: Arc<TicketKeys>,
}

impl std::fmt::Debug for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Server").finish_non_exhaustive()
    }
}

/// Why a ClientHello cannot be served, as C refuses it in its callback or
/// OpenSSL right after.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// No certificate for the name.
    Name,
    /// The certificate's key has no signature the client takes.
    Signature,
    /// The line does not speak TLS 1.3, which QUIC needs.
    Version,
    /// A session is taken up under a generated certificate on a line which
    /// verifies clients: OpenSSL has no `sid_ctx` to hold it against.
    SessionContext,
    /// The key of the certificate, or with `ca` of one of its chain, is too
    /// small for the security level of the context.
    KeySize { ca: bool },
    /// The client's signature algorithms and the line's have none in common.
    SharedSignatures,
    /// The certificate is signed with nothing the client takes for one.
    CertificateSignature,
    /// The security level refuses all the groups.
    Group,
    /// It refuses all the suites.
    NoCipher,
    /// There is no signature algorithm to ask a client's certificate with.
    Request,
}

impl Refusal {
    /// The alert: `unrecognized_name` or `handshake_failure`.
    pub fn alert(self) -> u8 {
        match self {
            Self::Name => 112,
            Self::Signature
            | Self::SharedSignatures
            | Self::CertificateSignature
            | Self::Group
            | Self::NoCipher => 40,
            Self::Version => 70,
            Self::SessionContext | Self::KeySize { .. } | Self::Request => 80,
        }
    }
}

/// The search for a certificate (`ssl_sock_choose_sni_ctx()`).
#[derive(Clone, Copy, Debug)]
pub struct Lookup {
    /// The client sent a name which no certificate of the line has.
    pub unmatched: bool,
    /// The kind of the key of the certificate taken and what the client can
    /// verify.
    pub kind: Kind,
    pub client: select::Client,
}

/// What a ClientHello chose.
pub struct Chosen {
    pub config: Arc<ServerConfig>,
    /// The place of the certificate among those of the line.
    pub instance: usize,
    /// What verifying the client's certificate found.
    pub verification: Arc<Verification>,
    /// The secrets of the connection, as far as they are asked for.
    pub keys: Arc<Keys>,
    /// The certificate served and the path it is known by.
    pub certificate: Arc<crate::x509::Certificate>,
    pub name: Arc<[u8]>,
    /// The group which is agreed, if there is one in common.
    pub group: Option<u16>,
    /// What stapling came to, for a certificate with an entry and a client
    /// which asks: the handshake counts it unless it takes a session up.
    pub ocsp_staple: Option<bool>,
    /// Of one which could not be stapled: there is a response, out of date.
    pub ocsp_expired: bool,
    /// The handshake fails once the server's flight has been sent: the
    /// certificate was made for it with parameters OpenSSL refuses.
    pub fails: bool,
    /// How the certificate was found, which only C's trace lines say.
    pub lookup: Lookup,
    last_session: Option<Arc<resume::Last>>,
}

impl Chosen {
    /// The connection's last session goes now (`SSL_free()` of one which ends
    /// without `close_notify`), while the handshake's configuration still
    /// holds it.
    pub fn drop_session(&self) {
        if let Some(last) = &self.last_session {
            last.remove();
        }
    }
}

/// OpenSSL takes a certificate with an Ed25519 key under the suites with
/// ECDSA of TLS 1.2 too, and one with an `rsassaPss` key under those with RSA,
/// and signs with SHA-224 and SHA-1, none of which those of rustls-graviola
/// list.
pub(crate) fn with_more_schemes(suite: SupportedCipherSuite) -> SupportedCipherSuite {
    static MADE: Mutex<Vec<&'static Tls12CipherSuite>> = Mutex::new(Vec::new());
    let SupportedCipherSuite::Tls12(known) = suite else {
        return suite;
    };
    let added: &[SignatureScheme] = if known.sign.contains(&SignatureScheme::ECDSA_NISTP256_SHA256)
    {
        &[
            SignatureScheme::ED25519,
            SignatureScheme::Unknown(0x0303),
            SignatureScheme::ECDSA_SHA1_Legacy,
        ]
    } else {
        &[
            SignatureScheme::Unknown(0x0301),
            SignatureScheme::RSA_PKCS1_SHA1,
            SignatureScheme::Unknown(0x0809),
            SignatureScheme::Unknown(0x080a),
            SignatureScheme::Unknown(0x080b),
        ]
    };
    let mut made = MADE.lock().unwrap_or_else(PoisonError::into_inner);
    let found = made.iter().find(|s| s.common.suite == known.common.suite);
    if let Some(found) = found {
        return SupportedCipherSuite::Tls12(found);
    }
    // One of each suite for as long as the process runs.
    let mut sign = known.sign.to_vec();
    sign.extend_from_slice(added);
    let new: &'static Tls12CipherSuite = Box::leak(Box::new(Tls12CipherSuite {
        common: CipherSuiteCommon {
            suite: known.common.suite,
            hash_provider: known.common.hash_provider,
            confidentiality_limit: known.common.confidentiality_limit,
        },
        prf_provider: known.prf_provider,
        kx: known.kx,
        sign: sign.leak(),
        aead_alg: known.aead_alg,
    }));
    made.push(new);
    SupportedCipherSuite::Tls12(new)
}

fn ids(list: &[u16]) -> Vec<CipherSuite> {
    list.iter().map(|&id| CipherSuite::from(id)).collect()
}

/// The suites of TLS 1.3 and 1.2 the context selects, by number.
fn suite_numbers(spec: &ContextSpec) -> (Vec<u16>, Vec<u16>) {
    let tls13 = algorithms::ciphersuites(spec.ciphersuites.unwrap_or(DEFAULT_SUITES));
    let tls12 = algorithms::ciphers(spec.ciphers.unwrap_or(b"DEFAULT"));
    (
        tls13.unwrap_or_default(),
        tls12.map_or_else(Vec::new, |c| c.iter().map(|c| c.id).collect()),
    )
}

/// For tests of the client side.
#[cfg(test)]
pub(crate) fn info(certificate: crate::x509::Certificate) -> Option<info::Info> {
    info::Info::new(certificate).ok()
}

#[cfg(test)]
pub(crate) fn list(der: &[u8]) -> Option<crl::Crl> {
    crl::Crl::parse(der).ok()
}

/// What the peer's certificate is verified against. C puts all of the three
/// files into one store (`ssl_set_cert_crl_file()`), and has revocation
/// checked when there is a `crl-file`.
pub(crate) fn trust(
    spec: &ContextSpec,
    level: u8,
    purpose: chain::Purpose,
    algorithms: &'static [&'static dyn rustls::pki_types::SignatureVerificationAlgorithm],
) -> Result<chain::Trust, BuildError> {
    let files = [spec.ca_file, spec.ca_verify_file, spec.crl_file];
    let certificates = files
        .into_iter()
        .flatten()
        .flat_map(|file| &file.certificates)
        .map(|c| info::Info::new(c.clone()).map_err(|_| BuildError::Trust))
        .collect::<Result<Vec<_>, _>>()?;
    let revocation_lists = spec
        .crl_file
        .is_some()
        .then(|| {
            files
                .into_iter()
                .flatten()
                .flat_map(|file| &file.revocation_lists)
                .map(|der| crl::Crl::parse(der).map_err(|_| BuildError::Trust))
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()?;
    Ok(chain::Trust {
        certificates,
        revocation_lists,
        algorithms,
        level,
        purpose,
    })
}

fn context(spec: &ContextSpec, level: u8) -> Result<Context, BuildError> {
    let provider = provider();
    let (mut tls13, mut tls12) = suite_numbers(spec);
    let selected = algorithms::groups(spec.groups.unwrap_or(b"DEFAULT")).unwrap_or_default();
    // A version keeps its place when the level leaves it no suite: a client
    // of it is told that none is shared.
    let versions = [
        (
            spec.tls13,
            &tls13,
            &support::TLS13_SUITES[..],
            &rustls::version::TLS13,
        ),
        (
            spec.tls12,
            &tls12,
            &support::TLS12_SUITES[..],
            &rustls::version::TLS12,
        ),
    ]
    .into_iter()
    .filter(|&(on, list, known, _)| on && !support::of(list.clone(), known).is_empty())
    .map(|(.., version)| version)
    .collect::<Vec<_>>();
    tls13.retain(|&id| support::suite_allowed(id, level));
    tls12.retain(|&id| support::suite_allowed(id, level));
    let tls13 = if spec.tls13 {
        support::of(tls13, &support::TLS13_SUITES)
    } else {
        Vec::new()
    };
    let tls12 = if spec.tls12 {
        support::of(tls12, &support::TLS12_SUITES)
    } else {
        Vec::new()
    };
    let suites: Vec<_> = ids(&tls13)
        .into_iter()
        .chain(ids(&tls12))
        .filter_map(|id| {
            provider
                .cipher_suites
                .iter()
                .find(|s| s.suite() == id)
                .copied()
                .map(with_more_schemes)
        })
        .collect();
    let tuples = |level: u8| -> Vec<Vec<_>> {
        let mut rest = selected.ids.as_slice();
        selected
            .tuples
            .iter()
            .map(|&length| {
                let (tuple, left) = rest.split_at(length.min(rest.len()));
                rest = left;
                tuple
                    .iter()
                    .filter(|&&id| support::group_allowed(id, level))
                    .filter_map(|&id| {
                        provider
                            .kx_groups
                            .iter()
                            .find(|g| u16::from(g.name()) == id && support::GROUPS.contains(&id))
                            .copied()
                    })
                    .collect::<Vec<_>>()
            })
            .filter(|tuple| !tuple.is_empty())
            .collect()
    };
    let mut groups = tuples(level);
    // A level may leave none of them: OpenSSL takes such a line, and fails
    // its handshakes.
    let no_group = groups.is_empty();
    if no_group {
        groups = tuples(0);
    }
    if versions.is_empty() || groups.is_empty() {
        return Err(BuildError::Selection);
    }
    let schemes = |list: Option<&[u8]>| -> Vec<SignatureScheme> {
        let selected = list.map_or_else(
            || DEFAULT_SIGNATURES.to_vec(),
            |l| algorithms::sigalgs(l).unwrap_or_default(),
        );
        support::of(selected, &support::SIGNATURES)
            .into_iter()
            .filter(|&s| support::signature_allowed(s, level))
            .map(SignatureScheme::from)
            .collect()
    };
    let client_signatures = schemes(spec.client_sigalgs.or(spec.sigalgs));
    let trust = if spec.verify == Verify::None {
        None
    } else {
        Some(Arc::new(trust(
            spec,
            level,
            chain::Purpose::Client,
            provider.signature_verification_algorithms.all,
        )?))
    };
    // The names a client is told are those of `ca-file` only.
    let names = spec
        .ca_file
        .filter(|_| !spec.no_ca_names)
        .map(|file| {
            let mut names: Vec<&[u8]> = Vec::new();
            for certificate in &file.certificates {
                let name = certificate.subject.der.as_slice();
                if !names.contains(&name) {
                    names.push(name);
                }
            }
            // The list has a length of two bytes.
            let mut size = 0;
            names
                .into_iter()
                .take_while(|n| {
                    size += n.len() + 2;
                    size <= 0xfff0
                })
                .map(|n| DistinguishedName::from(n.to_vec()))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    Ok(Context {
        versions,
        suites,
        groups,
        curves: selected
            .ids
            .iter()
            .copied()
            .filter(|&id| support::group_allowed(id, level))
            .collect(),
        alpn: spec.alpn.to_vec(),
        verify: spec.verify,
        trust,
        names: names.into(),
        client_signatures,
        prefer_client_ciphers: spec.prefer_client_ciphers,
        // C: ssl_security(): SSL_SECOP_TICKET
        tickets: spec.tickets && level < 3,
        dh: None,
        level,
        signatures: spec.sigalgs.and_then(algorithms::sigalgs),
        no_group,
    })
}

/// Who signs, which says what of an elliptic curve key's schemes may be used.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Signs {
    /// A server in TLS 1.3, and in what came before it.
    Tls13,
    Tls12,
    /// A client, which does not learn the version when it is asked: the
    /// scheme of the curve goes first, which TLS 1.3 takes alone.
    Client {
        tls12: bool,
    },
}

/// The key of a certificate, without the line's order of signatures.
fn signer(data: &CertificateData, tls13: bool) -> Result<Arc<dyn SigningKey>, BuildError> {
    signing_key(&data.key, &data.certificate.public_key, tls13).map_err(|_| BuildError::Key)
}

/// The certificates sent after that of the key.
pub(crate) fn sent_chain(
    data: &CertificateData,
    skip_self_issued_ca: bool,
) -> impl Iterator<Item = &Certificate> {
    data.chain.iter().filter(move |c| {
        // `ssl_sock_load_cert_chain()`: the self-issued ones are left out.
        !skip_self_issued_ca || c.issuer.der != c.subject.der
    })
}

/// What `ssl_security_cert_chain()` says of the certificates as they are
/// about to be sent.
pub(crate) fn too_small<'a>(
    certificate: &Certificate,
    chain: impl IntoIterator<Item = &'a Certificate>,
    level: u8,
) -> Option<Refusal> {
    if weak(certificate, level) {
        return Some(Refusal::KeySize { ca: false });
    }
    let ca = chain.into_iter().any(|c| weak(c, level));
    ca.then_some(Refusal::KeySize { ca: true })
}

/// The certificate and its chain with the key to sign with.
pub(crate) fn certified(
    data: &CertificateData,
    spec: &ContextSpec,
    skip_self_issued_ca: bool,
    signs: Signs,
    level: u8,
) -> Result<CertifiedKey, BuildError> {
    if !data.key.can_sign() {
        return Err(BuildError::Key);
    }
    let tls13 = matches!(signs, Signs::Tls13 | Signs::Client { tls12: false });
    let key =
        signing_key(&data.key, &data.certificate.public_key, tls13).map_err(|_| BuildError::Key)?;
    let order = spec.sigalgs.map_or_else(
        || DEFAULT_SIGNATURES.to_vec(),
        |l| algorithms::sigalgs(l).unwrap_or_default(),
    );
    let own = match (signs, data.key.algorithm) {
        (Signs::Client { .. }, Algorithm::Ec(curve)) => curve_scheme(curve),
        _ => None,
    };
    // Only `CertCache.set` puts a key with a certificate it does not fit, and leaves it to each
    // handshake to find nothing to sign with.
    let fits = data.key.matches(&data.certificate.public_key);
    let order = own
        .into_iter()
        .chain(order.into_iter().map(SignatureScheme::from))
        .filter(|&s| support::signature_allowed(s.into(), level))
        .filter(|&s| !tls13 || support::signs_tls13(s.into()))
        .filter(|_| fits)
        .collect();
    let certificates = std::iter::once(&data.certificate)
        .chain(sent_chain(data, skip_self_issued_ca))
        .map(|c| c.der.to_vec().into())
        .collect();
    let certified = CertifiedKey::new(
        certificates,
        Arc::new(Preferred {
            key,
            order,
            of_the_peer: matches!(signs, Signs::Client { .. }),
            before_tls13: !spec.tls13,
        }),
    );
    Ok(certified)
}

/// What the sessions of an instance belong to: what
/// `ssl_set_session_id_context()` and `ssl_ctx_hash_store()` take.
fn context_id(common: &Common, instance: &InstanceSpec) -> ContextId {
    use graviola::hashing::{Hash, HashContext, Sha256};
    let mut hash = Sha256::new();
    let mut add = |part: &[u8]| {
        hash.update(&(part.len() as u64).to_be_bytes());
        hash.update(part);
    };
    add(&instance.data.certificate.der);
    for filter in instance.filters {
        add(filter);
    }
    add(&[instance.context.verify as u8]);
    // Without verification there is no store.
    let files = [
        instance.context.ca_file,
        instance.context.ca_verify_file,
        instance.context.crl_file,
    ];
    let files = files
        .into_iter()
        .flatten()
        .filter(|_| instance.context.verify != Verify::None);
    for file in files {
        for certificate in &file.certificates {
            add(&certificate.der);
        }
        for list in &file.revocation_lists {
            match crate::x509::crl_identity(list) {
                Some((issuer, number)) => {
                    add(&issuer);
                    add(number.as_deref().unwrap_or_default());
                }
                None => add(list),
            }
        }
    }
    add(&common.ignore_ca.to_be_bytes());
    add(&common.ignore_crt.to_be_bytes());
    let mut id = ContextId::default();
    id.copy_from_slice(&hash.finish().as_ref()[..8]);
    id
}

/// rustls keeps a scheme it has no name for, `rsa_pss_pss_*` and those of
/// SHA-224, only when a suite of TLS 1.3 is among those of the client and of
/// the provider, whatever the version. For a client of an older one, a suite
/// of its own offer is listed once more as one of TLS 1.3, which the choice of
/// a suite for TLS 1.2 passes over.
fn keep_unnamed_schemes(provider: &mut CryptoProvider, hello: &ClientHello) {
    let unnamed = |s: &SignatureScheme| matches!(u16::from(*s), 0x0301 | 0x0303 | 0x0809..=0x080b);
    if !hello.signature_schemes().iter().any(unnamed) {
        return;
    }
    let offered = provider
        .cipher_suites
        .iter()
        .find(|s| s.tls13().is_none() && hello.cipher_suites().contains(&s.suite()));
    if let Some(id) = offered.map(|s| u16::from(s.suite())) {
        provider.cipher_suites.extend(as_tls13(id));
    }
}

/// A suite of TLS 1.3 under the number of one of TLS 1.2; one of each, for as
/// long as the process runs.
fn as_tls13(id: u16) -> Option<SupportedCipherSuite> {
    static MADE: Mutex<Vec<&'static Tls13CipherSuite>> = Mutex::new(Vec::new());
    let id = CipherSuite::from(id);
    let mut made = MADE.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(found) = made.iter().find(|s| s.common.suite == id) {
        return Some(SupportedCipherSuite::Tls13(found));
    }
    let known = provider();
    let known = known.cipher_suites.iter().find_map(|s| s.tls13())?;
    let new: &'static Tls13CipherSuite = Box::leak(Box::new(Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: id,
            hash_provider: known.common.hash_provider,
            confidentiality_limit: known.common.confidentiality_limit,
        },
        hkdf_provider: known.hkdf_provider,
        aead_alg: known.aead_alg,
        quic: None,
    }));
    made.push(new);
    Some(SupportedCipherSuite::Tls13(new))
}

/// What a ClientHello says which rustls does not pass on.
#[derive(Default)]
struct Asked {
    /// A stapled response.
    status: bool,
    /// Whether TLS 1.3 is among the versions offered; true when unknown.
    tls13: bool,
    /// Whether an older one is; true when unknown.
    below13: bool,
    certificate_signatures: Option<Vec<u16>>,
    /// The server name as it was written.
    name: Option<Vec<u8>>,
    /// The groups a key share was sent for.
    shares: Vec<u16>,
}

impl Asked {
    fn of(received: &[u8]) -> Asked {
        let unknown = || Asked {
            tls13: true,
            below13: true,
            ..Asked::default()
        };
        crate::hello::client_hello(received).map_or_else(unknown, |hello| Asked {
            status: crate::hello::asks_status(&hello),
            tls13: crate::hello::offers_tls13(&hello),
            below13: crate::hello::offers_below_tls13(&hello),
            certificate_signatures: crate::hello::certificate_signatures(&hello),
            name: crate::hello::server_name(&hello),
            shares: crate::hello::key_shares(&hello),
        })
    }
}

fn unix_time() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn instance(common: &Common, spec: &InstanceSpec) -> Result<Arc<Instance>, BuildError> {
    let skip = common.skip_self_issued_ca;
    let level = security_level(spec.context.ciphers, common.security_level);
    let key = [
        certified(spec.data, &spec.context, skip, Signs::Tls13, level)?,
        certified(spec.data, &spec.context, skip, Signs::Tls12, level)?,
    ];
    let ocsp = spec.data.ocsp.serve().map(|entry| Stapling {
        entry,
        made: Mutex::default(),
    });
    let mut context = context(&spec.context, level)?;
    // Loaded at the level of the process, and held to that of the context. A
    // refusal was said when the configuration was read.
    context.dh = dhe::for_certificate(
        spec.data,
        spec.name,
        common.dh_parameters.as_deref(),
        common.default_dh_param,
        common.security_level,
    )
    .ok()
    .flatten()
    .filter(|dh| dh.allowed(level));
    Ok(Arc::new(Instance {
        context,
        certificate: Arc::new(spec.data.certificate.clone()),
        name: spec.name.into(),
        key: key.map(Arc::new),
        ocsp,
        kind: Kind::of(spec.data.certificate.public_key.algorithm),
        id: context_id(common, spec),
        signer: [signer(spec.data, true)?, signer(spec.data, false)?],
        small: too_small(&spec.data.certificate, sent_chain(spec.data, skip), level),
    }))
}

/// The context OpenSSL is left with once a generated certificate has its own:
/// no ALPN, no CA to verify a client with or to name to it, and the lists of
/// ciphers and signature algorithms of a new `SSL_CTX`. What was copied to
/// the connection before stays: versions, TLS 1.3 suites, groups and the
/// verify mode.
fn generated(base: &Context, certificate: &crate::x509::Certificate, common: &Common) -> Context {
    let level = common.security_level;
    let mut selected =
        algorithms::ciphers(b"DEFAULT").map_or_else(Vec::new, |c| c.iter().map(|c| c.id).collect());
    selected.retain(|&id| support::suite_allowed(id, level));
    let provider = provider();
    let tls12 = ids(&support::of(selected, &support::TLS12_SUITES));
    let tls13 = base.suites.iter().filter(|s| s.tls13().is_some()).copied();
    let tls12 = if base.versions.contains(&&rustls::version::TLS12) {
        tls12
    } else {
        Vec::new()
    };
    let tls12 = tls12.into_iter().filter_map(|id| {
        let found = provider.cipher_suites.iter().find(|s| s.suite() == id);
        found.copied().map(with_more_schemes)
    });
    let trust = base.trust.as_ref().map(|trust| {
        Arc::new(chain::Trust {
            certificates: Vec::new(),
            revocation_lists: None,
            algorithms: trust.algorithms,
            level: trust.level,
            purpose: trust.purpose,
        })
    });
    let mut signatures = support::of(DEFAULT_SIGNATURES.to_vec(), &support::SIGNATURES);
    signatures.retain(|&s| support::signature_allowed(s, level));
    Context {
        versions: base.versions.clone(),
        suites: tls13.chain(tls12).collect(),
        groups: base.groups.clone(),
        curves: base.curves.clone(),
        alpn: Vec::new(),
        verify: base.verify,
        trust,
        names: Arc::new([]),
        client_signatures: signatures.into_iter().map(SignatureScheme::from).collect(),
        prefer_client_ciphers: base.prefer_client_ciphers,
        tickets: base.tickets,
        // Those for the key alone, whatever files say.
        dh: Some(dhe::for_generated(
            &certificate.public_key,
            common.default_dh_param,
        ))
        .filter(|dh| dh.allowed(level)),
        level,
        signatures: None,
        no_group: base.no_group,
    }
}

impl Server {
    pub fn new(spec: LineSpec) -> Result<Server, BuildError> {
        let common = Common {
            ignore_ca: spec.ignore_ca,
            ignore_crt: spec.ignore_crt,
            security_level: spec.security_level,
            dh_parameters: spec.dh_parameters,
            default_dh_param: spec.default_dh_param,
            skip_self_issued_ca: spec.skip_self_issued_ca,
            kernel: spec.kernel,
        };
        let instances = spec
            .instances
            .iter()
            .map(|spec| instance(&common, spec).map(Some))
            .collect::<Result<Vec<_>, BuildError>>()?;
        let (tls13, tls12) = suite_numbers(&spec.line);
        let line_suites = if spec.line.tls13 {
            [tls13, tls12].concat()
        } else {
            tls12
        };
        Ok(Server {
            instances,
            names: spec.names.clone(),
            strict_sni: spec.strict_sni,
            line_suites,
            line_tls13: spec.line.tls13,
            common,
            // The limit of rustls counts the header of the record.
            max_fragment: (spec.max_record > 0)
                .then(|| (spec.max_record as usize).clamp(27, 16384) + 5),
            early_data: spec.early_data,
            generator: spec.generator,
            sessions: spec.sessions,
            early_sessions: OnceLock::new(),
            ticket_keys: spec.ticket_keys,
        })
    }

    /// Makes what serves one certificate on this line.
    pub fn prepare(&self, spec: &InstanceSpec) -> Result<Arc<Instance>, BuildError> {
        instance(&self.common, spec)
    }

    /// The line with certificates put into or taken out of places, and the
    /// names that lead to them.
    pub fn replaced(
        &self,
        names: SniNames<usize>,
        changes: impl IntoIterator<Item = (usize, Option<Arc<Instance>>)>,
    ) -> Server {
        let mut new = self.clone();
        new.names = names;
        for (at, instance) in changes {
            if new.instances.len() <= at {
                new.instances.resize(at + 1, None);
            }
            new.instances[at] = instance;
        }
        new
    }

    /// The signatures the client can use, `has_ecdsa_sig` and `has_rsa_sig`.
    fn client(&self, hello: &ClientHello) -> select::Client {
        let mut client = select::Client::default();
        for &scheme in hello.signature_schemes() {
            let [hash, signature] = u16::from(scheme).to_be_bytes();
            match signature {
                1 => client.rsa = true,
                3 => client.ecdsa = true,
                4..=6 | 9..=11 if hash == 8 => client.rsa = true,
                0x1a..=0x1c if hash == 8 => client.ecdsa = true,
                _ => {}
            }
        }
        // An ECDSA signature is of no use without a suite that takes it.
        client.ecdsa &= hello.cipher_suites().iter().any(|&suite| {
            let id = u16::from(suite);
            self.line_suites.contains(&id)
                && (self.line_tls13 && (0x1301..=0x1305).contains(&id)
                    || ecdsa_suites().contains(&id))
        });
        client
    }

    /// The certificate a connection has before one is chosen for it.
    pub fn default_certificate(&self) -> Option<&Arc<crate::x509::Certificate>> {
        self.instances
            .iter()
            .flatten()
            .next()
            .map(|i| &i.certificate)
    }

    /// The configuration for this ClientHello.
    pub fn choose(
        &self,
        hello: &ClientHello,
        server_name: Option<&[u8]>,
    ) -> Result<Chosen, Refusal> {
        let asked = Asked {
            tls13: true,
            below13: true,
            ..Asked::default()
        };
        self.choose_for(hello, server_name, false, None, asked)
            .map(|(chosen, _)| chosen)
    }

    /// [`Server::choose`] for a connection on which early data may be taken:
    /// `received` is what has arrived of it.
    pub fn choose_received(
        &self,
        hello: &ClientHello,
        server_name: Option<&[u8]>,
        received: &[u8],
    ) -> Result<Chosen, Refusal> {
        let asked = Asked::of(received);
        self.choose_for(hello, server_name, false, Some(received), asked)
            .map(|(chosen, _)| chosen)
    }

    /// The same for a QUIC connection: TLS 1.3 only, with the suites which
    /// give QUIC keys. True if the line does not have
    /// `TLS_AES_128_GCM_SHA256`, which rustls needs among them all the same:
    /// a handshake which agrees on it is to be refused.
    pub fn choose_quic(
        &self,
        hello: &ClientHello,
        server_name: Option<&[u8]>,
        received: &[u8],
    ) -> Result<(Chosen, bool), Refusal> {
        let asked = Asked::of(received);
        self.choose_for(hello, server_name, true, Some(received), asked)
    }

    /// The search of `choose()` alone, for one who tells of a ClientHello which
    /// is refused after it: what was looked for and the name of what was taken.
    pub fn searched(
        &self,
        hello: &ClientHello,
        server_name: Option<&[u8]>,
    ) -> Option<(Lookup, Arc<[u8]>)> {
        let found = |at: usize| self.instances.get(at).and_then(Option::as_ref);
        let kind = |at: usize| found(at).map_or(Kind::Other, |i| i.kind);
        let client = self.client(hello);
        let at = select::choose(&self.names, &kind, server_name, client, self.strict_sni)?;
        let instance = found(at)?;
        let lookup = Lookup {
            unmatched: server_name.is_some_and(|name| {
                !select::named(&self.names, &kind, &name.to_ascii_lowercase(), client)
            }),
            kind: instance.kind,
            client,
        };
        Some((lookup, instance.name.clone()))
    }

    fn choose_for(
        &self,
        hello: &ClientHello,
        server_name: Option<&[u8]>,
        quic: bool,
        received: Option<&[u8]>,
        asked: Asked,
    ) -> Result<(Chosen, bool), Refusal> {
        let found = |at: usize| self.instances.get(at).and_then(Option::as_ref);
        let kind = |at: usize| found(at).map_or(Kind::Other, |i| i.kind);
        let client = self.client(hello);
        // What rustls takes the name for, which its sessions are compared by.
        // C picks by the bytes sent: with a trailing dot, or an address.
        let compared = server_name;
        let server_name = asked.name.as_deref().or(compared);
        // `generate-certificates`, for a name that no certificate has. The
        // key is that of the default one, whichever the client can use.
        let generated_one = self
            .generator
            .as_ref()
            .zip(server_name)
            .map(|(generator, name)| (generator, name.to_ascii_lowercase()))
            .filter(|(_, name)| !select::named(&self.names, &kind, name, client))
            .and_then(|(generator, name)| {
                let both = select::Client {
                    ecdsa: true,
                    rsa: true,
                };
                let at = select::choose(&self.names, &kind, None, both, false)?;
                let base = found(at)?;
                let (made, new) = generator.certificate(&name, &base.certificate, unix_time())?;
                let fails = new && generator.fails_when_made(&base.certificate);
                Some((at, made, fails))
            });
        let at = match &generated_one {
            Some((at, ..)) => *at,
            None => select::choose(&self.names, &kind, server_name, client, self.strict_sni)
                .ok_or(Refusal::Name)?,
        };
        let instance = found(at).ok_or(Refusal::Name)?;
        let context = &instance.context;
        let tls13 = speaks_tls13(context)
            && hello
                .cipher_suites()
                .iter()
                .any(|&s| is_tls13_suite(u16::from(s)));
        let older = usize::from(!tls13);
        let made_context;
        let context = match &generated_one {
            Some(_) => {
                made_context = generated(&instance.context, &instance.certificate, &self.common);
                &made_context
            }
            None => &instance.context,
        };
        let generated_key = generated_one.as_ref().map(|(_, made, _)| {
            let chain = made.chain.iter().map(|der| der.clone().into()).collect();
            let order = DEFAULT_SIGNATURES
                .iter()
                .copied()
                .filter(|&s| support::signature_allowed(s, context.level))
                .filter(|&s| !tls13 || support::signs_tls13(s))
                .map(Into::into)
                .collect();
            let key = Preferred {
                key: instance.signer[older].clone(),
                order,
                of_the_peer: false,
                before_tls13: false,
            };
            Arc::new(CertifiedKey::new(chain, Arc::new(key)))
        });
        let fails = generated_one.as_ref().is_some_and(|(.., fails)| *fails);
        // A generated certificate is signed with whatever the level of the
        // process takes.
        let chosen_key = generated_key.as_ref().unwrap_or(&instance.key[older]);
        // The version is agreed before anything of it is chosen.
        let lowest_is_13 = context
            .versions
            .iter()
            .all(|v| v.version == rustls::ProtocolVersion::TLSv1_3);
        if !quic && !tls13 && (lowest_is_13 || !speaks_tls13(context) && !asked.below13) {
            return Err(Refusal::Version);
        }
        // TLS 1.3 chooses its suite, then its group, before it looks at
        // signatures.
        if !quic && tls13 {
            let has = |id| {
                let mut suites = context.suites.iter();
                suites.any(|s| s.tls13().is_some() && s.suite() == id)
            };
            if !hello.cipher_suites().iter().any(|&id| has(id)) {
                return Err(Refusal::NoCipher);
            }
            let named = hello.named_groups();
            let shared = |named: &[rustls::NamedGroup]| {
                let mut ours = context.groups.iter().flatten();
                ours.any(|g| {
                    g.usable_for_version(rustls::ProtocolVersion::TLSv1_3)
                        && named.contains(&g.name())
                })
            };
            if context.no_group || named.is_some_and(|n| !shared(n)) {
                return Err(Refusal::Group);
            }
        }
        // `tls1_set_server_sigalgs()`: with nothing in common it ends here,
        // whatever the version.
        let offered = hello.signature_schemes();
        let shared = offered.iter().map(|&s| u16::from(s)).any(|s| {
            support::signature_allowed(s, context.level)
                && context.signatures.as_ref().is_none_or(|l| l.contains(&s))
        });
        if !shared && !offered.is_empty() {
            return Err(Refusal::SharedSignatures);
        }
        let Some(signer) = chosen_key.key.choose_scheme(hello.signature_schemes()) else {
            return Err(Refusal::Signature);
        };
        // `signature_algorithms_cert` says what the certificate itself may be
        // signed with.
        let certificate = match &generated_one {
            Some((_, made, _)) => &made.certificate,
            None => &instance.certificate,
        };
        if let Some(taken) = &asked.certificate_signatures
            && !signed_among(certificate, taken)
        {
            return Err(Refusal::CertificateSignature);
        }
        // A client which offers nothing older gets its alert for the version.
        let spoken = hello.cipher_suites().iter().any(|&s| {
            let id = u16::from(s);
            !is_tls13_suite(id) && self.line_suites.contains(&id)
        });
        if !tls13 && spoken && curve_refused(&instance.certificate, hello, context.level) {
            return Err(Refusal::Signature);
        }

        let mut provider = provider();
        provider.cipher_suites.clone_from(&context.suites);
        // `SSL_OP_PRIORITIZE_CHACHA`: a client which puts it first gets it.
        let chacha_first = hello
            .cipher_suites()
            .iter()
            .map(|&s| u16::from(s))
            // GREASE values are no suites.
            .find(|s| s & 0x0f0f != 0x0a0a)
            .is_some_and(|s| CHACHA.contains(&s));
        if chacha_first && !context.prefer_client_ciphers {
            provider
                .cipher_suites
                .sort_by_key(|s| !CHACHA.contains(&u16::from(s.suite())));
        }
        let mut without_aes128 = false;
        if quic {
            if !speaks_tls13(context) {
                return Err(Refusal::Version);
            }
            let aes128 = rustls::CipherSuite::TLS13_AES_128_GCM_SHA256;
            let mut suites = crate::quic::suites(&provider.cipher_suites);
            without_aes128 = !suites.iter().any(|s| s.suite() == aes128);
            if without_aes128 {
                let all = crate::quic::suites(&self::provider().cipher_suites);
                suites.extend(all.into_iter().filter(|s| s.suite() == aes128));
            }
            provider.cipher_suites = suites;
        }
        provider.kx_groups = group(context, hello, tls13 || quic, &asked.shares);
        let agreed = match &provider.kx_groups[..] {
            [one] => Some(u16::from(one.name())),
            _ => None,
        };
        match context.dh {
            // First, as rustls takes the first for a client that names none.
            Some(dh) => {
                let offered = hello.named_groups().unwrap_or_default();
                provider.kx_groups.insert(0, dhe::served(dh, offered));
            }
            // Without this rustls would take a group of TLS 1.3 for TLS 1.2.
            None => provider
                .cipher_suites
                .retain(|s| !support::DHE_SUITES.contains(&u16::from(s.suite()))),
        }
        dhe::retain_usable(&mut provider);
        // Left without a suite of its version, such a client is told that
        // none is shared, not that the version is wrong.
        let left = hello.cipher_suites().iter().any(|&offered| {
            !is_tls13_suite(u16::from(offered))
                && provider.cipher_suites.iter().any(|s| s.suite() == offered)
        });
        // Suites of TLS 1.2 alone, which say that the client speaks it.
        let of_tls12 = hello
            .cipher_suites()
            .iter()
            .any(|&s| support::TLS12_SUITES.contains(&u16::from(s)));
        let speaks_tls12 = context
            .versions
            .iter()
            .any(|v| v.version == rustls::ProtocolVersion::TLSv1_2);
        if !tls13 && speaks_tls12 && (spoken || of_tls12) && !left {
            return Err(Refusal::Signature);
        }
        // The version is agreed first, whether or not it has a suite left.
        let has = |v| context.versions.iter().any(|x| x.version == v);
        let version = if tls13 && has(rustls::ProtocolVersion::TLSv1_3) {
            Some(true)
        } else {
            (asked.below13 && has(rustls::ProtocolVersion::TLSv1_2)).then_some(false)
        };
        if !quic
            && version.is_some_and(|v| !context.suites.iter().any(|s| s.tls13().is_some() == v))
        {
            return Err(Refusal::NoCipher);
        }
        if context.no_group {
            return Err(Refusal::Group);
        }
        // The CertificateRequest of TLS 1.3 needs a signature that may sign
        // a handshake of it, and comes before the certificates.
        let requested = context.trust.is_some()
            && !context
                .client_signatures
                .iter()
                .any(|&s| !tls13 || support::signs_tls13(s.into()));
        if requested && tls13 {
            return Err(Refusal::Request);
        }
        // Found when the certificates are written, after all of that.
        let small = match &generated_one {
            Some((_, made, _)) => {
                // The first of them is the certificate itself.
                let chain = made.chain.iter().skip(1);
                let chain: Vec<_> = chain
                    .filter_map(|der| Certificate::parse(der).ok())
                    .collect();
                too_small(&made.certificate, &chain, context.level)
            }
            None => instance.small,
        };
        if let Some(refusal) = small
            && !provider.cipher_suites.is_empty()
        {
            return Err(refusal);
        }
        if requested {
            return Err(Refusal::Request);
        }
        // rustls refuses a configuration with nothing in it. What reaches this
        // point without a suite offers TLS 1.3 alone, and is to be told so.
        if provider.cipher_suites.is_empty() {
            provider.cipher_suites = self::provider().cipher_suites;
            dhe::retain_usable(&mut provider);
        }
        if !asked.tls13 && !quic {
            keep_unnamed_schemes(&mut provider, hello);
        }
        let builder = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(if quic { &TLS13_ONLY } else { &context.versions })
            .map_err(|_| Refusal::Name)?;
        let verification = Arc::new(Verification::default());
        let builder = match &context.trust {
            None => builder.with_no_client_auth(),
            Some(trust) => builder.with_client_cert_verifier(Arc::new(verify::Verifier {
                trust: trust.clone(),
                mandatory: context.verify == Verify::Required,
                ignore_ca: self.common.ignore_ca,
                ignore_crt: self.common.ignore_crt,
                names: context.names.clone(),
                schemes: context.client_signatures.clone(),
                curves: shared_curves(context, hello),
                supported: crate::crypto::algorithms(),
                verification: verification.clone(),
            })),
        };
        // Only a certificate of the line has an entry, and only a client
        // which asks is stapled and counted.
        let ocsp = instance
            .ocsp
            .as_ref()
            .filter(|_| generated_key.is_none() && asked.status);
        let stapled = ocsp.map(|o| o.key(&instance.key, older));
        let ocsp_staple = stapled.as_ref().map(Option::is_some);
        let ocsp_expired =
            ocsp_staple == Some(false) && ocsp.is_some_and(|o| o.entry.has_response());
        let mut key = match &generated_key {
            Some(key) => key.clone(),
            None => stapled
                .flatten()
                .unwrap_or_else(|| instance.key[older].clone()),
        };
        if !tls13 && instance.certificate.public_key.algorithm == Algorithm::RsaPss {
            let mut decided = CertifiedKey::clone(&key);
            decided.key = Arc::new(Decided {
                key: decided.key,
                scheme: signer.scheme(),
            });
            key = Arc::new(decided);
        }
        let mut config = builder.with_cert_resolver(Arc::new(Fixed(key)));
        config.ignore_client_order = !context.prefer_client_ciphers;
        // QUIC has no records.
        config.max_fragment_size = self.max_fragment.filter(|_| !quic);
        config.enable_secret_extraction = self.common.kernel && !quic;
        // The server's order; without a common one there is none, where
        // rustls would refuse the handshake.
        // The context which C makes for a generated certificate does not
        // answer ALPN, without which a QUIC connection comes to nothing.
        config.alpn_protocols = hello
            .alpn()
            .filter(|_| !(quic && generated_key.is_some()))
            .and_then(|offered| {
                let offered: Vec<&[u8]> = offered.collect();
                context
                    .alpn
                    .iter()
                    .find(|p| offered.contains(&p.as_slice()))
            })
            .into_iter()
            .cloned()
            .collect();
        let allowed: resume::Allowed = {
            let verification = verification.clone();
            Arc::new(move || !verification.failed())
        };
        let keys = Arc::new(Keys::default());
        config.key_log = keys.clone();
        let mut kept = resume::Kept {
            // Of a generated certificate the context is empty.
            context: generated_key
                .as_ref()
                .map_or(instance.id, |_| ContextId::default()),
            group: agreed.unwrap_or(0),
            found: verification.clone(),
            name: resume::Name::new(compared, server_name),
        };
        // A client of TLS 1.3 on a line with `allow-0rtt`: rustls takes early
        // data only with sessions which it keeps in the cache.
        let early = self
            .early_data
            .filter(|_| speaks_tls13(context))
            .zip(received.and_then(crate::hello::client_hello))
            .filter(|(_, hello)| crate::hello::offers_tls13(hello));
        if let Some((most, _)) = &early {
            // QUIC has its own limit: the flow control of the streams.
            config.max_early_data_size = if quic { u32::MAX } else { *most };
        }
        if early.is_some() && context.tickets {
            kept.context = self.ticket_keys.bound(kept.context);
        }
        let verifies = context.verify != Verify::None;
        // OpenSSL caches no session of an empty context which was verified.
        let uncached = generated_key.is_some() && verifies;
        let sessions = if early.is_some() && self.sessions.size() == 0 {
            let lifetime = self.sessions.lifetime();
            let made = || Arc::new(Sessions::new(EARLY_SESSIONS, lifetime));
            self.early_sessions.get_or_init(made).clone()
        } else {
            self.sessions.clone()
        };
        let last = (quic && !context.tickets).then(|| resume::Last::new(sessions.clone()));
        config.session_storage = Arc::new(resume::View {
            sessions: sessions.clone(),
            kept: kept.clone(),
            allowed: match uncached {
                true => Arc::new(|| false),
                false => allowed.clone(),
            },
            early_age: early
                .as_ref()
                .and_then(|(_, hello)| crate::hello::ticket_age(hello)),
            last: last.clone(),
        });
        if context.tickets && early.is_none() {
            config.ticketer = Arc::new(resume::Tickets {
                keys: self.ticket_keys.clone(),
                kept: kept.clone(),
                lifetime: self.sessions.lifetime(),
                allowed,
            });
        }
        if let Some(hello) = received.and_then(crate::hello::client_hello)
            && generated_key.is_some()
            && verifies
        {
            let tickets = resume::Tickets {
                keys: self.ticket_keys.clone(),
                kept: kept.clone(),
                lifetime: self.sessions.lifetime(),
                allowed: Arc::new(|| true),
            };
            // One of another context is passed over before that shows.
            let known = crate::hello::offered_sessions(&hello).into_iter().any(|o| {
                let cached = sessions.get(o).and_then(|s| kept.open(&s));
                cached.is_some() || tickets.decrypt(o).is_some()
            });
            if known {
                return Err(Refusal::SessionContext);
            }
        }
        let chosen = Chosen {
            fails,
            lookup: Lookup {
                unmatched: server_name.is_some_and(|name| {
                    !select::named(&self.names, &kind, &name.to_ascii_lowercase(), client)
                }),
                kind: instance.kind,
                client,
            },
            ocsp_staple,
            ocsp_expired,
            config: Arc::new(config),
            instance: at,
            verification,
            keys,
            certificate: match &generated_one {
                Some((_, made, _)) => made.certificate.clone(),
                None => instance.certificate.clone(),
            },
            name: match generated_key {
                Some(_) => Arc::from(&[][..]),
                None => instance.name.clone(),
            },
            group: agreed,
            last_session: last,
        };
        Ok((chosen, without_aes128))
    }
}

/// The group to agree on, as OpenSSL takes it (`tls_parse_ctos_key_share()`):
/// of the first tuple the client has something of, the server's first or, with
/// `prefer-client-ciphers`, the client's. rustls on its own would not keep the
/// order, and does not say which `shares` came.
fn group(
    context: &Context,
    hello: &ClientHello,
    tls13: bool,
    shares: &[u16],
) -> Vec<&'static dyn rustls::crypto::SupportedKxGroup> {
    let offered: Vec<u16> = hello
        .named_groups()
        .unwrap_or_default()
        .iter()
        .map(|&g| u16::from(g))
        .collect();
    // A client of TLS 1.3 offers it with one of its groups; the hybrid and
    // some curves are of one version alone.
    let version = if tls13 {
        rustls::ProtocolVersion::TLSv1_3
    } else {
        rustls::ProtocolVersion::TLSv1_2
    };
    let usable = |g: &&'static dyn rustls::crypto::SupportedKxGroup| {
        let id = u16::from(g.name());
        offered.contains(&id) && (tls13 || id != 0x11ec) && g.usable_for_version(version)
    };
    // The first of the line's groups which the client names, or with
    // `prefer-client-ciphers` the first of the client's which the line has.
    let among = |groups: &[&'static dyn rustls::crypto::SupportedKxGroup], wanted: &[u16]| {
        let mut usable = groups.iter().copied().filter(usable);
        if context.prefer_client_ciphers {
            let usable: Vec<_> = usable.collect();
            wanted
                .iter()
                .find_map(|&w| usable.iter().copied().find(|g| u16::from(g.name()) == w))
        } else {
            usable.find(|g| wanted.contains(&u16::from(g.name())))
        }
    };
    // TLS 1.3 goes by tuples and takes, within one, a group whose share is
    // there before one the client would have to be asked for. TLS 1.2 knows
    // neither.
    let found = if tls13 {
        context
            .groups
            .iter()
            .find_map(|tuple| among(tuple, shares).or_else(|| among(tuple, &offered)))
    } else {
        among(&context.groups.concat(), &offered)
    };
    match found {
        Some(group) => vec![group],
        // Nothing in common, which rustls is to say.
        None => context.groups.concat(),
    }
}

/// The curves a client's certificate may be on before TLS 1.3: of the line,
/// and of the client's if it names any (`tls1_check_group_id()`).
fn shared_curves(context: &Context, hello: &ClientHello) -> Vec<u16> {
    let offered = hello.named_groups().unwrap_or_default();
    context
        .curves
        .iter()
        .copied()
        .filter(|&id| offered.is_empty() || offered.iter().any(|&g| u16::from(g) == id))
        .collect()
}

/// Whether a certificate on a curve the client does not name is out of the
/// question, as it is for OpenSSL before TLS 1.3.
fn curve_refused(certificate: &Certificate, hello: &ClientHello, level: u8) -> bool {
    let Algorithm::Ec(curve) = certificate.public_key.algorithm else {
        return false;
    };
    let group = curve_group(curve);
    group.is_some_and(|g| !support::group_allowed(g, level))
        || hello.named_groups().is_some_and(|offered| {
            group.is_none_or(|g| !offered.iter().any(|&o| u16::from(o) == g))
        })
}

fn is_tls13_suite(suite: u16) -> bool {
    (0x1301..=0x1305).contains(&suite)
}

/// `check_cert_usable()`: whether the certificate is signed with one of the
/// schemes, by hash and kind of signature.
fn signed_among(certificate: &Certificate, schemes: &[u16]) -> bool {
    info::signature_scheme(certificate).is_some_and(|(hash, signature)| {
        schemes.iter().any(|&s| {
            let [first, second] = s.to_be_bytes();
            match (first, second) {
                (8, 4..=6) => signature == 0x0a && hash == second,
                (8, 9..=0xb) => signature == 0x0a && hash == second - 5,
                (8, 7 | 8) => signature == second,
                (8, 0x1a..=0x1c) => signature == 3 && hash == second - 0x16,
                _ => hash == first && signature == second,
            }
        })
    })
}

static TLS13_ONLY: [&rustls::SupportedProtocolVersion; 1] = [&rustls::version::TLS13];

/// Whether TLS 1.3 will be spoken, as far as the server's side tells.
fn speaks_tls13(context: &Context) -> bool {
    context
        .versions
        .iter()
        .any(|v| v.version == rustls::ProtocolVersion::TLSv1_3)
}
