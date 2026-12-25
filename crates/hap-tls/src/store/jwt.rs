//! What the `jwt_*` converters know of certificates while a configuration is
//! read: C keeps a tree of keys beside the certificates.
//! C: jwt.c: jwt_tree_load_cert(), jwt_tree_get_pkey()

use super::certificate::Bases;
use super::options::CertificateOptions;
use super::{Environment, Report, Store};
use crate::pem::Reader;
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
    pub fn jwt_key(&self, name: &[u8]) -> JwtKey {
        match self.certificates.get(name) {
            Some(data) => {
                let jwt = self.stored.get(name).is_some_and(|s| s.jwt);
                if jwt && data.is_some() {
                    JwtKey::Private
                } else {
                    JwtKey::Unavailable
                }
            }
            None if self.public_keys.contains(name) => JwtKey::Unavailable,
            None => JwtKey::Unknown,
        }
    }

    /// The literal key of a `jwt_verify` converter: a public key, or a
    /// certificate which is loaded as if it had `jwt on`. What cannot be
    /// read is taken for a secret, and nothing is said of it.
    pub fn jwt_load(&mut self, env: &dyn Environment, name: &[u8], reports: &mut Vec<Report>) {
        if self.certificates.contains_key(name) || self.public_keys.contains(name) {
            return;
        }
        if let Ok(content) = self.read(env, name)
            && has_public_key(&content)
        {
            self.public_keys.insert(name.to_vec());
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

/// Whether `PEM_read_bio_PUBKEY()` finds a key.
fn has_public_key(content: &[u8]) -> bool {
    let mut reader = Reader::new(content);
    while let Ok(block) = reader.next_block() {
        if block.name == b"PUBLIC KEY" {
            return is_public_key(&block.data);
        }
    }
    false
}
