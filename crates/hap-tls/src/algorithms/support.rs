//! What of a selection rustls can do, with the provider of rustls-graviola.
//! All by IANA number, as rustls names them too.

/// TLS 1.3 suites.
pub const TLS13_SUITES: [u16; 5] = [0x1301, 0x1302, 0x1303, 0x1304, 0x1305];
/// TLS 1.2 suites: ECDHE and DHE with AES-GCM, ChaCha20-Poly1305 or AES-CCM.
pub const TLS12_SUITES: [u16; 17] = [
    0x009e, 0x009f, 0xc02b, 0xc02c, 0xc02f, 0xc030, 0xcca8, 0xcca9, 0xccaa, 0xc09e, 0xc09f, 0xc0a2,
    0xc0a3, 0xc0ac, 0xc0ad, 0xc0ae, 0xc0af,
];
/// Whether a security level takes a suite: CCM with its tag of 8 bytes counts
/// for 64 bits, the suites of 128 bits are too few for levels 4 and 5.
/// C (OpenSSL 3.5): s3_lib.c: strength_bits
pub fn suite_allowed(suite: u16, level: u8) -> bool {
    let bits = match suite {
        0x1305 | 0xc0a2 | 0xc0a3 | 0xc0ae | 0xc0af => 64,
        0x1301 | 0x1304 | 0x009e | 0xc02b | 0xc02f | 0x00a8 | 0xc09e | 0xc0ac => 128,
        _ => 256,
    };
    bits >= crate::store::security::LEVELS[usize::from(level.min(5))]
}
/// X25519MLKEM768, x25519, secp256r1, secp384r1, secp521r1, in TLS 1.2
/// secp256k1 and the brainpool curves of 256 and 384 bits, and in TLS 1.3 the
/// latter under their numbers for it, ffdhe2048 to ffdhe8192, ML-KEM alone and
/// with secp256r1 or secp384r1.
pub const GROUPS: [u16; 20] = [
    0x11ec, 0x001d, 0x0017, 0x0018, 0x0019, 0x0016, 0x001a, 0x001b, 0x001f, 0x0020, 0x0100, 0x0101,
    0x0102, 0x0103, 0x0104, 0x0200, 0x0201, 0x0202, 0x11eb, 0x11ed,
];
/// Whether a security level takes a group.
pub fn group_allowed(group: u16, level: u8) -> bool {
    // The bits `providers/common/capabilities.c` gives them.
    let bits: u32 = match group {
        0x0100 => 112,
        0x0018 | 0x001b | 0x0020 | 0x0104 | 0x0201 | 0x11eb | 0x11ec => 192,
        0x0019 | 0x0202 | 0x11ed => 256,
        _ => 128,
    };
    bits >= crate::store::security::LEVELS[usize::from(level.min(5))]
}
/// Whether a security level takes a signature scheme, by the bits its hash
/// is good for.
/// C (OpenSSL 3.5): t1_lib.c: sigalg_security_bits()
pub fn signature_allowed(scheme: u16, level: u8) -> bool {
    let [hash, signature] = scheme.to_be_bytes();
    let bits = match (hash, signature) {
        (9, 4) => 128,
        (9, 5) => 192,
        (9, 6) => 256,
        (8, 7) => 128,
        (8, 8) => 224,
        (8, 4 | 9) | (4, _) | (8, 0x1a) => 128,
        (8, 5 | 0xa) | (5, _) | (8, 0x1b) => 192,
        (8, 6 | 0xb) | (6, _) | (8, 0x1c) => 256,
        (3, _) => 112,
        (2, _) => 64,
        (1, _) => 39,
        _ => return true,
    };
    bits >= crate::store::security::LEVELS[usize::from(level.min(5))]
}

/// Whether a scheme may sign a handshake of TLS 1.3: not RSA with the old
/// padding, SHA-1 or SHA-224.
pub fn signs_tls13(scheme: u16) -> bool {
    !matches!(scheme.to_be_bytes(), [_, 1] | [2 | 3, _])
}

/// Whether a client of TLS 1.3 has a group to send a key share for, without
/// which it cannot say hello.
/// C (OpenSSL 3.5): extensions_clnt.c: tls_construct_ctos_key_share()
pub fn key_share_allowed(groups: &super::Groups, level: u8) -> bool {
    // 0 stands for the first group there is.
    let named = groups.key_shares != [0];
    let listed = if named {
        &groups.key_shares
    } else {
        &groups.ids
    };
    // secp256k1 and the brainpool curves by their old numbers are of TLS 1.2
    // alone: with nothing else the client gives up before it writes.
    listed
        .iter()
        .any(|&g| !matches!(g, 0x0016 | 0x001a..=0x001c) && group_allowed(g, level))
}

/// The suites with a finite-field Diffie-Hellman key exchange.
pub const DHE_SUITES: [u16; 7] = [0x009e, 0x009f, 0xccaa, 0xc09e, 0xc09f, 0xc0a2, 0xc0a3];
/// ML-DSA of the three sizes; ECDSA on P-256, P-384, P-521 and, for TLS 1.3 by
/// schemes of their own, the brainpool curves of 256 and 384 bits; Ed25519; and
/// RSA, both paddings and both kinds of key; in TLS 1.2 with SHA-224 and SHA-1
/// too.
pub const SIGNATURES: [u16; 22] = [
    0x0905, 0x0906, 0x0904, 0x0403, 0x0503, 0x0603, 0x0807, 0x081a, 0x081b, 0x0809, 0x080a, 0x080b,
    0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0303, 0x0203, 0x0301, 0x0201,
];
/// Whether rustls takes a signature scheme with SHA-224 from nobody: it has no
/// name for one, so it neither asks a client for it nor lets a server sign
/// with it.
fn of_sha224(scheme: u16) -> bool {
    scheme >> 8 == 3
}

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
    /// Of a `server` line, where `sigalgs` are those the server is offered.
    pub to_server: bool,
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
        let sha2 =
            |list| super::sigalgs(list).map(|v| v.into_iter().filter(|&s| !of_sha224(s)).collect());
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
                none(
                    self.sigalgs.and_then(|l| {
                        if self.to_server {
                            sha2(l)
                        } else {
                            super::sigalgs(l)
                        }
                    }),
                    &SIGNATURES,
                ),
                "sigalgs with no algorithm that rustls has",
            ),
            (
                none(self.client_sigalgs.and_then(sha2), &SIGNATURES),
                "client-sigalgs with no algorithm that rustls has",
            ),
        ];
        found
            .into_iter()
            .filter_map(|(set, what)| set.then_some(what))
    }
}
