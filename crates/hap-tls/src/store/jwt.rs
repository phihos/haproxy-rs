//! What the `jwt_*` converters know of certificates while a configuration is
//! read: C keeps a tree of keys beside the certificates.
//! C: jwt.c: jwt_tree_load_cert(), jwt_tree_get_pkey()

use std::sync::Arc;

use super::certificate::Bases;
use super::key::PrivateKey;
use super::options::CertificateOptions;
use super::{Environment, Report, Store};
use crate::jose::{DecryptKey, JwtTree, VerifyKey};
use crate::pem::Reader;
use crate::x509::Certificate;
use crate::x509::der::{self, Der};

/// Whether there is a private key to decrypt with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JwtKey {
    /// No certificate and no public key has the name.
    Unknown,
    /// Known, without the key or without `jwt on`.
    Unavailable,
    Private,
}

impl Store {
    /// What the certificate of `name` has for tokens, if it has `jwt on`.
    /// Either of the two may be missing from its files.
    fn jwt_parts(&self, name: &[u8]) -> (Option<&Certificate>, Option<&PrivateKey>) {
        if !self.stored.get(name).is_some_and(|s| s.jwt) {
            return (None, None);
        }
        if let Some(data) = self.certificate(name) {
            return (Some(&data.certificate), Some(&data.key));
        }
        let parts = self.incomplete(name);
        (
            parts.and_then(|p| p.certificate.as_ref()),
            parts.and_then(|p| p.key.as_ref()),
        )
    }

    /// The keys as the process starts with them.
    pub fn jwt_tree(&self) -> JwtTree {
        let mut tree = JwtTree::default();
        for name in self.certificates.keys() {
            let (certificate, key) = self.jwt_parts(name);
            let (public, private) = keys(certificate, key);
            tree.create(name, public, private);
        }
        for (name, key) in &self.public_keys {
            tree.create(name, VerifyKey::from_spki(key).map(Arc::new), None);
        }
        tree
    }

    /// The name of a key for tokens which signatures cannot be judged with
    /// here.
    pub fn jwt_unsupported(&self) -> Option<&[u8]> {
        let public = self
            .public_keys
            .iter()
            .find(|(_, key)| VerifyKey::from_spki(key).is_some_and(|k| !k.supported()));
        let certificate = || {
            self.certificates.keys().find(|name| {
                let (certificate, _) = self.jwt_parts(name);
                certificate
                    .and_then(|c| VerifyKey::from_certificate(&c.der))
                    .is_some_and(|k| !k.supported())
            })
        };
        public
            .map(|(name, _)| &name[..])
            .or_else(|| certificate().map(|name| &name[..]))
    }

    pub fn jwt_key(&self, name: &[u8]) -> JwtKey {
        if self.certificates.contains_key(name) {
            if self.jwt_parts(name).1.is_some() {
                JwtKey::Private
            } else {
                JwtKey::Unavailable
            }
        } else if self.public_keys.contains_key(name) {
            JwtKey::Unavailable
        } else {
            JwtKey::Unknown
        }
    }

    /// The literal key of a `jwt_verify` converter: a public key, or a
    /// certificate which is loaded as if it had `jwt on`. What cannot be
    /// read is taken for a secret, and nothing is said of it.
    pub fn jwt_load(&mut self, env: &dyn Environment, name: &[u8], reports: &mut Vec<Report>) {
        if self.certificates.contains_key(name) || self.public_keys.contains_key(name) {
            return;
        }
        if let Ok(content) = self.read(env, name)
            && let Some(key) = public_key(&content)
        {
            self.public_keys.insert(name.to_vec(), key);
            return;
        }
        let options = CertificateOptions {
            jwt: true,
            default_update: self.options.ocsp_update,
            ..CertificateOptions::default()
        };
        let mut notices = Vec::new();
        let bases = Bases::default();
        if let Ok((data, _)) = self.load_named(env, name, &options, bases, &mut notices, reports) {
            self.keep(name, data);
            self.stored.insert(name.to_vec(), options);
        }
    }
}

/// The keys a certificate with `jwt on` gives.
pub fn keys(
    certificate: Option<&Certificate>,
    key: Option<&PrivateKey>,
) -> (Option<Arc<VerifyKey>>, Option<Arc<DecryptKey>>) {
    (
        certificate
            .and_then(|c| VerifyKey::from_certificate(&c.der))
            .map(Arc::new),
        key.map(|k| Arc::new(DecryptKey::from_private(k))),
    )
}

/// A `SubjectPublicKeyInfo`: an algorithm and a bit string.
fn is_public_key(data: &[u8]) -> bool {
    Der::new(data)
        .enter(der::SEQUENCE)
        .and_then(|mut info| {
            info.enter(der::SEQUENCE)?.expect(der::OID)?;
            info.expect(der::BIT_STRING)
        })
        .is_ok()
}

/// The key `PEM_read_bio_PUBKEY()` finds.
fn public_key(content: &[u8]) -> Option<Vec<u8>> {
    let mut reader = Reader::new(content);
    while let Ok(block) = reader.next_block() {
        if block.name == b"PUBLIC KEY" {
            return is_public_key(&block.data).then_some(block.data);
        }
    }
    None
}
