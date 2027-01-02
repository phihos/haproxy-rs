//! Which certificate answers to which server name: the names a certificate is
//! entered under and the wildcard rules of `crt-list` filters.
//! C: ssl_sock.c: ckch_inst_add_cert_sni(), ssl_sock_load_cert_sni(),
//! ckch_inst_new_load_store()

use std::collections::BTreeMap;
use std::sync::Arc;

use smallvec::SmallVec;

use crate::x509::{AltName, Certificate};

/// The names of a certificate: the DNS names of the subject alternative names,
/// then the common names.
pub fn certificate_names(certificate: &Certificate) -> Vec<Vec<u8>> {
    let alternative = certificate.alt_names.iter().filter_map(|name| match name {
        // An IA5String is read byte by byte.
        AltName::Dns(dns) => Some(dns.iter().map(|&b| b as char).collect::<String>().into()),
        AltName::Other(..) => None,
    });
    let common = certificate
        .subject
        .attributes
        .iter()
        .filter(|a| a.is_common_name())
        .filter_map(crate::x509::Attribute::utf8);
    alternative.chain(common).collect()
}

/// One name a certificate is entered under.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SniEntry<T> {
    /// What the name leads to: a certificate with its TLS options.
    pub target: T,
    /// `!name`: the certificate is not for this name.
    pub negated: bool,
    /// The place among the names of its certificate.
    pub order: usize,
}

/// A `commit` copies the names of its line, which for most takes no
/// allocation of their own: 10,000 certificates held the proxy for 2 ms.
type Tree<T> = BTreeMap<Arc<[u8]>, SmallVec<[SniEntry<T>; 1]>>;

/// The names of one `bind` line, both trees of C. Keys are in lower case; a
/// wildcard is kept without its `*`, so the default certificates are the
/// wildcard of the empty name.
#[derive(Clone, Debug)]
pub struct SniNames<T> {
    exact: Tree<T>,
    wildcard: Tree<T>,
}

impl<T> Default for SniNames<T> {
    fn default() -> Self {
        Self {
            exact: BTreeMap::new(),
            wildcard: BTreeMap::new(),
        }
    }
}

impl<T: Clone + PartialEq> SniNames<T> {
    /// Whether nothing has been entered: the next certificate is then the
    /// implicit default one.
    pub fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.wildcard.is_empty()
    }

    /// The entries of a whole name, in the order they were made.
    pub fn exact(&self, name: &[u8]) -> &[SniEntry<T>] {
        self.exact.get(name).map_or(&[], SmallVec::as_slice)
    }

    /// The entries of `*<suffix>`, the suffix beginning with its dot.
    pub fn wildcard(&self, suffix: &[u8]) -> &[SniEntry<T>] {
        self.wildcard.get(suffix).map_or(&[], SmallVec::as_slice)
    }

    /// Takes every name of the targets `gone` out again, as when their
    /// contexts are freed.
    pub fn remove(&mut self, gone: impl Fn(&T) -> bool) {
        for tree in [&mut self.exact, &mut self.wildcard] {
            tree.retain(|_, entries| {
                entries.retain(|e| !gone(&e.target));
                !entries.is_empty()
            });
        }
    }

    /// Every entry, those of whole names before those of wildcards, each tree
    /// by name and each name in the order its entries were made: what
    /// `show ssl sni` walks. The flag tells a wildcard.
    pub fn entries(&self) -> impl Iterator<Item = (bool, &[u8], &SniEntry<T>)> {
        let exact = self
            .exact
            .iter()
            .flat_map(|(name, list)| list.iter().map(move |e| (false, &name[..], e)));
        exact.chain(
            self.wildcard
                .iter()
                .flat_map(|(name, list)| list.iter().map(move |e| (true, &name[..], e))),
        )
    }

    /// The targets under their first name, those of whole names before those
    /// of wildcards, each in the order of the names: what C walks to prepare
    /// the contexts.
    pub fn contexts(&self) -> impl Iterator<Item = &T> {
        self.exact
            .values()
            .chain(self.wildcard.values())
            .flatten()
            .filter(|e| e.order == 0)
            .map(|e| &e.target)
    }

    /// Whether one of the names [`Self::add`] would enter does not fit the
    /// `limit` bytes of a buffer, where C lowers it: C then makes no context.
    pub fn too_long(certificate: &Certificate, filters: &[Vec<u8>], limit: usize) -> bool {
        let names = if filters.is_empty() {
            certificate_names(certificate)
        } else {
            filters.to_vec()
        };
        names.iter().any(|name| {
            let name = name.split(|&c| c == 0).next().unwrap_or_default();
            let (negated, name) = match name.strip_prefix(b"!") {
                Some(rest) => (true, rest),
                None => (false, name),
            };
            let (wildcard, name) = match name.strip_prefix(b"*") {
                Some(rest) => (true, rest),
                None => (false, name),
            };
            !(negated && wildcard) && name.len() >= limit
        })
    }

    /// Enters a certificate under its `crt-list` filters or, without any,
    /// under its own names; a default certificate is also entered as `*`.
    /// The warnings are C's, without the file and line of the `bind` line.
    /// `store` is the path of the certificate.
    pub fn add(
        &mut self,
        target: &T,
        certificate: &Certificate,
        filters: &[Vec<u8>],
        default: bool,
        store: &[u8],
    ) -> Vec<Vec<u8>> {
        let mut warnings = Vec::new();
        // C takes the filters from the last one.
        let mut names: Vec<Vec<u8>> = if filters.is_empty() {
            certificate_names(certificate)
        } else {
            filters.iter().rev().cloned().collect()
        };
        if default {
            names.push(b"*".to_vec());
        }
        let mut order = 0;
        let (mut negated_count, mut wildcard_count) = (0, 0);
        for name in &names {
            // The name is a C string.
            let name = name.split(|&c| c == 0).next().unwrap_or_default();
            let (negated, name) = match name.strip_prefix(b"!") {
                Some(rest) => (true, rest),
                None => (false, name),
            };
            let (wildcard, name) = match name.strip_prefix(b"*") {
                Some(rest) => (true, rest),
                None => (false, name),
            };
            // `!*` alone does nothing.
            if negated && wildcard {
                if !name.is_empty() {
                    warnings.push(
                        [
                            b"crt-list: Unsupported exclusion (!) on a wildcard filter \"!*",
                            name,
                            b"\"",
                        ]
                        .concat(),
                    );
                }
                continue;
            }
            if name.is_empty() && !wildcard {
                continue;
            }
            let key = name.to_ascii_lowercase();
            let tree = if wildcard {
                &mut self.wildcard
            } else {
                &mut self.exact
            };
            let entries = tree.entry(key.into()).or_default();
            order += 1;
            if entries
                .iter()
                .any(|e| e.target == *target && e.negated == negated)
            {
                continue;
            }
            entries.push(SniEntry {
                target: target.clone(),
                negated,
                order: order - 1,
            });
            wildcard_count += usize::from(wildcard && !name.is_empty());
            negated_count += usize::from(negated);
        }
        if negated_count > 0 && wildcard_count == 0 {
            warnings.push(
                [
                    b"crt-list: negative filters on crt-list line \"",
                    store,
                    b"\" without a positive wildcard filter won't do anything!",
                ]
                .concat(),
            );
        }
        warnings
    }
}
