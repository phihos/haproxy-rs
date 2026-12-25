//! `global.cluster_secret`: what tokens, reset tokens and their readers in the
//! other processes of a cluster share.

use hap_tls::quic::hkdf_sha256;
use sha1::{Digest, Sha1};

/// The 16 bytes of the secret.
#[derive(Clone)]
pub struct ClusterSecret([u8; 16]);

impl ClusterSecret {
    /// From the argument of `cluster-secret`: the start of its SHA-1.
    pub fn from_configured(text: &[u8]) -> Self {
        let digest = Sha1::digest(text);
        let mut secret = [0; 16];
        for (s, d) in secret.iter_mut().zip(digest.iter()) {
            *s = *d;
        }
        Self(secret)
    }

    /// Without the keyword C takes random bytes at the start.
    pub fn from_random(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// `quic_hkdf_extract_and_expand()` with the secret as the input key.
    /// `N` is at most 32, so the derivation cannot fail.
    pub(crate) fn derive<const N: usize>(&self, salt: &[u8], label: &[u8]) -> [u8; N] {
        let mut out = [0; N];
        let done = hkdf_sha256(&self.0, salt, label, &mut out);
        debug_assert!(done);
        out
    }

    /// The stateless reset token of a connection ID
    /// (`quic_stateless_reset_token_cpy()`).
    pub fn stateless_reset_token(&self, cid: &[u8]) -> [u8; 16] {
        self.derive(cid, b"stateless token")
    }
}

impl std::fmt::Debug for ClusterSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ClusterSecret(..)")
    }
}
