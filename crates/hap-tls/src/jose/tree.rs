//! The keys by the name of their certificate (C: `jwt_cert_tree`), which the
//! command line changes while converters read them.

use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError, RwLock};

use super::{DecryptKey, VerifyKey};

/// Why a name gives no key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyError {
    /// No certificate and no public key has the name.
    Unknown,
    /// Known, without the key or without `jwt on`.
    Unavailable,
}

#[derive(Clone, Debug, Default)]
struct Entry {
    references: usize,
    public: Option<Arc<VerifyKey>>,
    private: Option<Arc<DecryptKey>>,
}

#[derive(Clone, Debug, Default)]
pub struct JwtTree(BTreeMap<Vec<u8>, Entry>);

impl JwtTree {
    /// `jwt_tree_create_entry()`: an entry which is there has its keys
    /// replaced.
    pub fn create(
        &mut self,
        name: &[u8],
        public: Option<Arc<VerifyKey>>,
        private: Option<Arc<DecryptKey>>,
    ) {
        let entry = self.0.entry(name.to_vec()).or_default();
        entry.references += 1;
        entry.public = public;
        entry.private = private;
    }

    /// `jwt_tree_update_entry_from_store()`
    pub fn update(
        &mut self,
        name: &[u8],
        public: Option<Arc<VerifyKey>>,
        private: Option<Arc<DecryptKey>>,
    ) {
        if let Some(entry) = self.0.get_mut(name) {
            entry.public = public;
            entry.private = private;
        }
    }

    /// `jwt_tree_delete_entry()`
    pub fn delete(&mut self, name: &[u8]) {
        if let Some(entry) = self.0.get_mut(name) {
            entry.references -= 1;
            if entry.references == 0 {
                self.0.remove(name);
            }
        }
    }
}

/// What the converters of tokens know of the process: the keys, and the global
/// settings which say what they take.
#[derive(Debug, Default)]
pub struct Jwt {
    /// `jwt.allow_none_alg`
    pub allow_none_alg: bool,
    /// `jwt.decrypt_alg_list`, by the order of the table of algorithms.
    pub algorithms: Vec<bool>,
    /// `jwt.decrypt_enc_list`
    pub encodings: Vec<bool>,
    pub keys: RwLock<JwtTree>,
}

impl Jwt {
    fn read<T>(&self, name: &[u8], of: impl FnOnce(&Entry) -> Option<T>) -> Result<T, KeyError> {
        let tree = self.keys.read().unwrap_or_else(PoisonError::into_inner);
        let entry = tree.0.get(name).ok_or(KeyError::Unknown)?;
        of(entry).ok_or(KeyError::Unavailable)
    }

    /// `jwt_tree_get_pkey()`, the public key.
    pub fn public_key(&self, name: &[u8]) -> Result<Arc<VerifyKey>, KeyError> {
        self.read(name, |e| e.public.clone())
    }

    /// `jwt_tree_get_pkey()`, the private key.
    pub fn private_key(&self, name: &[u8]) -> Result<Arc<DecryptKey>, KeyError> {
        self.read(name, |e| e.private.clone())
    }

    /// Changes the tree.
    pub fn change(&self, change: impl FnOnce(&mut JwtTree)) {
        change(&mut self.keys.write().unwrap_or_else(PoisonError::into_inner));
    }
}
