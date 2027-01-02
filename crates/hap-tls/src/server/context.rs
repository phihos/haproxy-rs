//! What the sessions of an instance belong to, so that one is taken up only on
//! an instance which C gives the same context.
//! C: ssl_sock.c: ssl_set_session_id_context(), ssl_ctx_hash_X509(),
//! ssl_ctx_hash_store()

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use graviola::hashing::{Hash, HashContext, Sha256};

use super::{Common, ContextId, InstanceSpec, Verify, crl, name};
use crate::store::{CaFile, CaObject};
use crate::x509::{Certificate, Name};

/// One object of an `X509_STORE`.
#[derive(Clone, Copy)]
enum Object<'a> {
    Certificate(&'a Certificate),
    List(&'a [u8]),
}

/// What an object is compared by before anything else: whether it is a list,
/// and the canonical name.
type Named = (bool, Vec<u8>);

/// Which objects `X509_STORE_add_cert()` and `X509_STORE_add_crl()` take. One
/// which is there already is added again unless it is among those which follow
/// the first of its name: `X509_OBJECT_retrieve_match()` on an unsorted stack.
#[derive(Default)]
pub(crate) struct Held {
    /// For each kind and name, the objects which followed the first of them
    /// without one of another name between.
    runs: HashMap<Named, HashSet<Arc<[u8]>>>,
    /// The name whose run the next object can still add to.
    open: Option<Named>,
}

impl Held {
    /// Whether the store takes a certificate; it is counted as there if so.
    pub(crate) fn certificate(&mut self, certificate: &Certificate) -> bool {
        let named = (false, name::canonical(&certificate.subject));
        self.add(named, || certificate.der.clone())
    }

    /// The same for a revocation list, which is named after its issuer.
    pub(crate) fn list(&mut self, list: &[u8]) -> bool {
        let issuer = crl::identity(list).map(|(issuer, _)| issuer);
        let issuer = issuer.and_then(|der| crate::x509::parse_name(&der));
        let named = (true, issuer.as_ref().map_or_else(Vec::new, name::canonical));
        self.add(named, || list.into())
    }

    /// `named` is what the store compares by before anything else
    /// (`x509_object_cmp()`).
    fn add(&mut self, named: Named, der: impl FnOnce() -> Arc<[u8]>) -> bool {
        let open = self.open.as_ref() == Some(&named);
        match self.runs.get_mut(&named) {
            None => {
                self.runs.insert(named.clone(), HashSet::from([der()]));
                self.open = Some(named);
            }
            Some(run) => {
                let der = der();
                if run.contains(&der) {
                    return false;
                }
                if open {
                    run.insert(der);
                } else {
                    self.open = None;
                }
            }
        }
        true
    }
}

/// The store of one context, in the order in which its objects were added.
#[derive(Default)]
struct Store<'a> {
    objects: Vec<Object<'a>>,
    held: Held,
}

impl<'a> Store<'a> {
    /// The objects of one file, in the order of its own store
    /// (`ssl_set_cert_crl_file()`).
    fn load(&mut self, file: &'a CaFile) {
        for object in &file.objects {
            match *object {
                CaObject::Certificate(at) => {
                    if let Some(certificate) = file.certificates.get(at)
                        && self.held.certificate(certificate)
                    {
                        self.objects.push(Object::Certificate(certificate));
                    }
                }
                CaObject::RevocationList(at) => {
                    if let Some(list) = file.revocation_lists.get(at)
                        && self.held.list(list)
                    {
                        self.objects.push(Object::List(list));
                    }
                }
            }
        }
    }
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(bytes);
    let mut digest = [0; 32];
    digest.copy_from_slice(hash.finish().as_ref());
    digest
}

/// The bytes OpenSSL holds of an INTEGER with this content, without its sign.
fn integer(content: &[u8]) -> Vec<u8> {
    let mut out = content.to_vec();
    if content.first().is_some_and(|&b| b & 0x80 != 0) {
        for byte in &mut out {
            *byte = !*byte;
        }
        for byte in out.iter_mut().rev() {
            let (sum, carry) = byte.overflowing_add(1);
            *byte = sum;
            if !carry {
                break;
            }
        }
    }
    let zeros = out.iter().take_while(|&&b| b == 0).count();
    out.drain(..zeros.min(out.len().saturating_sub(1)));
    out
}

/// What goes into a context, each part with its length.
#[derive(Default)]
struct Parts(Vec<u8>);

impl Parts {
    fn add(&mut self, part: &[u8]) {
        self.0.extend_from_slice(&(part.len() as u64).to_be_bytes());
        self.0.extend_from_slice(part);
    }

    fn name(&mut self, name: &Name) {
        self.add(&sha256(&name.der));
    }

    /// What the store of `files` holds.
    fn add_store(&mut self, files: &[&CaFile]) {
        let mut store = Store::default();
        for file in files {
            store.load(file);
        }
        self.add(&(store.objects.len() as u64).to_be_bytes());
        for object in store.objects {
            match object {
                Object::Certificate(certificate) => {
                    self.add(&[1]);
                    self.certificate(certificate);
                }
                Object::List(list) => {
                    self.add(&[2]);
                    let (issuer, number) = crl::identity(list).unwrap_or_default();
                    self.add(&sha256(&issuer));
                    self.add(&number.map_or_else(Vec::new, |n| integer(&n)));
                }
            }
        }
    }

    /// `ssl_ctx_hash_X509()`
    fn certificate(&mut self, certificate: &Certificate) {
        self.name(&certificate.issuer);
        self.name(&certificate.subject);
        self.add(&integer(&certificate.serial));
    }
}

pub(super) fn id(common: &Common, instance: &InstanceSpec) -> ContextId {
    let mut parts = Parts::default();
    parts.certificate(&instance.data.certificate);
    parts.add(&(instance.filters.len() as u64).to_be_bytes());
    for filter in instance.filters {
        parts.add(filter);
    }
    parts.add(&[instance.context.verify as u8]);
    // Without verification there is no store.
    let files = [
        instance.context.ca_file,
        instance.context.ca_verify_file,
        instance.context.crl_file,
    ];
    match files {
        _ if instance.context.verify == Verify::None => parts.add_store(&[]),
        // Every certificate of a `crt-list` may name the same authorities,
        // and going through them took most of the start.
        [Some(file), None, None] | [None, Some(file), None] => {
            let made = file.made.context.get_or_init(|| {
                let mut of_file = Parts::default();
                of_file.add_store(&[file]);
                of_file.0.into()
            });
            parts.0.extend_from_slice(made);
        }
        _ => parts.add_store(&files.into_iter().flatten().collect::<Vec<_>>()),
    }
    parts.add(&common.ignore_ca.to_be_bytes());
    parts.add(&common.ignore_crt.to_be_bytes());
    let mut id = ContextId::default();
    id.copy_from_slice(&sha256(&parts.0)[..8]);
    id
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_duplicate_counts_again_behind_another_name() {
        let mut held = Held::default();
        let mut add = |name: u8, der: u8| held.add((false, vec![name]), || Arc::from(vec![der]));
        let taken = [
            (1, 1),
            (1, 1),
            (2, 2),
            (1, 3),
            (1, 3),
            (1, 1),
            (2, 2),
            (3, 4),
            (3, 4),
        ]
        .map(|(name, der)| add(name, der));
        assert_eq!(
            taken,
            [true, false, true, true, true, false, false, true, false]
        );
    }

    #[test]
    fn integers_lose_their_sign_and_padding() {
        let of = |content: &[u8]| integer(content);
        assert_eq!(of(&[5]), [5]);
        assert_eq!(of(&[0xfb]), [5]);
        assert_eq!(of(&[0, 0x80]), [0x80]);
        assert_eq!(of(&[0]), [0]);
        assert_eq!(of(&[0xff]), [1]);
        assert_eq!(of(&[0xff, 0]), [1, 0]);
    }
}
