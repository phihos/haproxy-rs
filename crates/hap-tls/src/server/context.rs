//! What the sessions of an instance belong to, so that one is taken up only on
//! an instance which C gives the same context.
//! C: ssl_sock.c: ssl_set_session_id_context(), ssl_ctx_hash_X509(),
//! ssl_ctx_hash_store()

use std::collections::HashSet;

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

impl<'a> Object<'a> {
    fn der(self) -> &'a [u8] {
        match self {
            Object::Certificate(certificate) => &certificate.der,
            Object::List(list) => list,
        }
    }

    /// What the store compares it by before anything else: the kind, and the
    /// subject of a certificate or the issuer of a list
    /// (`x509_object_cmp()`).
    fn named(self) -> (bool, Vec<u8>) {
        match self {
            Object::Certificate(c) => (false, name::canonical(&c.subject)),
            Object::List(list) => {
                let issuer = crl::identity(list).map(|(issuer, _)| issuer);
                let issuer = issuer.and_then(|der| crate::x509::parse_name(&der));
                (true, issuer.as_ref().map_or_else(Vec::new, name::canonical))
            }
        }
    }
}

/// The store of one context, in the order `X509_STORE_add_cert()` and
/// `X509_STORE_add_crl()` leave it in.
#[derive(Default)]
struct Store<'a> {
    objects: Vec<Object<'a>>,
    held: HashSet<(bool, &'a [u8])>,
}

impl<'a> Store<'a> {
    fn add(&mut self, object: Object<'a>) {
        let key = (matches!(object, Object::List(_)), object.der());
        // One which is there already is added again unless it is among those
        // which follow the first of its name (`X509_OBJECT_retrieve_match()`
        // on an unsorted stack).
        if !self.held.insert(key) && self.matches(object) {
            return;
        }
        self.objects.push(object);
    }

    fn matches(&self, object: Object) -> bool {
        let named = object.named();
        self.objects
            .iter()
            .skip_while(|o| o.named() != named)
            .take_while(|o| o.named() == named)
            .any(|o| o.der() == object.der())
    }

    /// The objects of one file, which have been added to a store of their own
    /// before they come to that of a context (`ssl_set_cert_crl_file()`).
    fn load(&mut self, file: &'a CaFile) {
        let mut own = Store::default();
        for object in &file.objects {
            let object = match *object {
                CaObject::Certificate(at) => file.certificates.get(at).map(Object::Certificate),
                CaObject::RevocationList(at) => {
                    file.revocation_lists.get(at).map(|l| Object::List(l))
                }
            };
            if let Some(object) = object {
                own.add(object);
            }
        }
        for object in own.objects {
            self.add(object);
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
struct Parts(<Sha256 as Hash>::Context);

impl Parts {
    fn add(&mut self, part: &[u8]) {
        self.0.update(&(part.len() as u64).to_be_bytes());
        self.0.update(part);
    }

    fn name(&mut self, name: &Name) {
        self.add(&sha256(&name.der));
    }

    /// `ssl_ctx_hash_X509()`
    fn certificate(&mut self, certificate: &Certificate) {
        self.name(&certificate.issuer);
        self.name(&certificate.subject);
        self.add(&integer(&certificate.serial));
    }
}

pub(super) fn id(common: &Common, instance: &InstanceSpec) -> ContextId {
    let mut parts = Parts(Sha256::new());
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
    let mut store = Store::default();
    let verifies = instance.context.verify != Verify::None;
    for file in files.into_iter().flatten().filter(|_| verifies) {
        store.load(file);
    }
    parts.add(&(store.objects.len() as u64).to_be_bytes());
    for object in store.objects {
        match object {
            Object::Certificate(certificate) => {
                parts.add(&[1]);
                parts.certificate(certificate);
            }
            Object::List(list) => {
                parts.add(&[2]);
                let (issuer, number) = crl::identity(list).unwrap_or_default();
                parts.add(&sha256(&issuer));
                parts.add(&number.map_or_else(Vec::new, |n| integer(&n)));
            }
        }
    }
    parts.add(&common.ignore_ca.to_be_bytes());
    parts.add(&common.ignore_crt.to_be_bytes());
    let mut id = ContextId::default();
    id.copy_from_slice(&parts.0.finish().as_ref()[..8]);
    id
}

#[cfg(test)]
mod tests {
    use super::*;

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
