//! The list of TLS 1.3 suites of `ciphersuites`:
//! `SSL_CTX_set_ciphersuites()`. C: ssl_ciph.c, set_ciphersuites()

use super::list;
use super::tables::CIPHERS;

/// The TLS 1.3 suites, then the two that are no suites at all.
const TLS13: &[(&str, u16)] = &[
    ("TLS_AES_128_GCM_SHA256", 0x1301),
    ("TLS_AES_256_GCM_SHA384", 0x1302),
    ("TLS_CHACHA20_POLY1305_SHA256", 0x1303),
    ("TLS_AES_128_CCM_SHA256", 0x1304),
    ("TLS_AES_128_CCM_8_SHA256", 0x1305),
    ("TLS_SHA256_SHA256", 0xc0b4),
    ("TLS_SHA384_SHA384", 0xc0b5),
    ("TLS_EMPTY_RENEGOTIATION_INFO_SCSV", 0x00ff),
    ("TLS_FALLBACK_SCSV", 0x5600),
];

/// The names of older suites are taken too, those the library cannot run
/// included.
const DISABLED: &[(&str, u16)] = &[
    ("TLS_RSA_WITH_IDEA_CBC_SHA", 0x0007),
    ("TLS_RSA_WITH_SEED_CBC_SHA", 0x0096),
    ("TLS_DHE_DSS_WITH_SEED_CBC_SHA", 0x0099),
    ("TLS_DHE_RSA_WITH_SEED_CBC_SHA", 0x009a),
    ("TLS_DH_anon_WITH_SEED_CBC_SHA", 0x009b),
    ("TLS_GOSTR341001_WITH_28147_CNT_IMIT", 0x0081),
    ("TLS_GOSTR341001_WITH_NULL_GOSTR3411", 0x0083),
];

/// What the list selects, in its order; an empty list is one. `None` when
/// none of its names is known.
pub fn parse(names: &[u8]) -> Option<Vec<u16>> {
    if names.is_empty() {
        return Some(Vec::new());
    }
    let known = |name: &[u8]| {
        let older = CIPHERS.iter().map(|c| (c.std, c.id));
        TLS13
            .iter()
            .chain(DISABLED)
            .copied()
            .chain(older)
            .find(|(n, _)| n.as_bytes() == name)
            .map(|(_, id)| id)
    };
    let found: Vec<u16> = list::elements(names, b':')
        .flatten()
        .filter_map(known)
        .collect();
    (!found.is_empty()).then_some(found)
}
