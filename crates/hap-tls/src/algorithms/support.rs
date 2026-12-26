//! What of a selection rustls can do, with the provider of rustls-graviola.
//! All by IANA number, as rustls names them too.

/// TLS 1.3 suites.
pub const TLS13_SUITES: [u16; 3] = [0x1301, 0x1302, 0x1303];
/// TLS 1.2 suites: ECDHE with AES-GCM or ChaCha20-Poly1305.
pub const TLS12_SUITES: [u16; 6] = [0xc02b, 0xc02c, 0xc02f, 0xc030, 0xcca8, 0xcca9];
/// X25519MLKEM768, x25519, secp256r1, secp384r1 and secp521r1.
pub const GROUPS: [u16; 5] = [0x11ec, 0x001d, 0x0017, 0x0018, 0x0019];
/// ECDSA on P-256, P-384 and P-521, Ed25519, and RSA, both paddings and both
/// kinds of key.
pub const SIGNATURES: [u16; 13] = [
    0x0403, 0x0503, 0x0603, 0x0807, 0x0809, 0x080a, 0x080b, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501,
    0x0601,
];

/// The numbers of `selected` rustls has, in the selection's order.
pub fn of(selected: impl IntoIterator<Item = u16>, rustls: &[u16]) -> Vec<u16> {
    selected
        .into_iter()
        .filter(|n| rustls.contains(n))
        .collect()
}

/// The lists a line with TLS ends up with, and which of TLS 1.2 and 1.3 its
/// version limits leave.
#[derive(Clone, Copy, Debug, Default)]
pub struct Selection<'a> {
    pub ciphers: Option<&'a [u8]>,
    pub ciphersuites: Option<&'a [u8]>,
    /// `curves`, or else `ecdhe`.
    pub curves: Option<&'a [u8]>,
    pub sigalgs: Option<&'a [u8]>,
    pub client_sigalgs: Option<&'a [u8]>,
    pub tls12: bool,
    pub tls13: bool,
}

impl Selection<'_> {
    /// What leaves rustls nothing to work with, as a refused start names it.
    /// A list that OpenSSL does not accept is not one: it is an error of its
    /// own.
    pub fn unusable(&self) -> impl Iterator<Item = &'static str> {
        let none = |selected: Option<Vec<u16>>, rustls: &[u16]| {
            selected.is_some_and(|s| of(s, rustls).is_empty())
        };
        let ids = |list| super::ciphers(list).map(|v| v.iter().map(|c| c.id).collect());
        let found = [
            (
                !self.tls12 && !self.tls13,
                "ssl-max-ver below TLSv1.2 (rustls has TLSv1.2 and TLSv1.3)",
            ),
            (
                self.tls12 && none(self.ciphers.and_then(ids), &TLS12_SUITES),
                "ciphers with no suite that rustls has",
            ),
            (
                self.tls13
                    && none(
                        self.ciphersuites.and_then(super::ciphersuites),
                        &TLS13_SUITES,
                    ),
                "ciphersuites with no suite that rustls has",
            ),
            (
                none(self.curves.and_then(super::groups).map(|g| g.ids), &GROUPS),
                "curves with no group that rustls has",
            ),
            (
                none(self.sigalgs.and_then(super::sigalgs), &SIGNATURES),
                "sigalgs with no algorithm that rustls has",
            ),
            (
                none(self.client_sigalgs.and_then(super::sigalgs), &SIGNATURES),
                "client-sigalgs with no algorithm that rustls has",
            ),
        ];
        found
            .into_iter()
            .filter_map(|(set, what)| set.then_some(what))
    }
}
