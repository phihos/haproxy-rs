//! What of a selection rustls can do, with the provider of rustls-graviola.
//! All by IANA number, as rustls names them too.

/// TLS 1.3 suites.
pub const TLS13_SUITES: [u16; 3] = [0x1301, 0x1302, 0x1303];
/// TLS 1.2 suites: ECDHE with AES-GCM or ChaCha20-Poly1305.
pub const TLS12_SUITES: [u16; 6] = [0xc02b, 0xc02c, 0xc02f, 0xc030, 0xcca8, 0xcca9];
/// X25519MLKEM768, x25519, secp256r1 and secp384r1.
pub const GROUPS: [u16; 4] = [0x11ec, 0x001d, 0x0017, 0x0018];
/// ECDSA on P-256 and P-384, Ed25519, and RSA, both paddings.
pub const SIGNATURES: [u16; 9] = [
    0x0403, 0x0503, 0x0807, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601,
];

/// The numbers of `selected` rustls has, in the selection's order.
pub fn of(selected: impl IntoIterator<Item = u16>, rustls: &[u16]) -> Vec<u16> {
    selected
        .into_iter()
        .filter(|n| rustls.contains(n))
        .collect()
}
