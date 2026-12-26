//! Which certificate of a `bind` line answers a ClientHello.
//! C: ssl_clienthello.c: ssl_sock_choose_sni_ctx(), ssl_sock_switchctx_cbk()

use crate::store::{SniEntry, SniNames};
use crate::x509::Algorithm;

/// The signatures of a certificate's key, as far as the choice goes by them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Ecdsa,
    Rsa,
    Other,
}

impl Kind {
    pub fn of(algorithm: Algorithm) -> Kind {
        match algorithm {
            Algorithm::Ec(_) => Kind::Ecdsa,
            Algorithm::Rsa | Algorithm::RsaPss => Kind::Rsa,
            _ => Kind::Other,
        }
    }
}

/// What a client can verify.
#[derive(Clone, Copy, Debug, Default)]
pub struct Client {
    pub ecdsa: bool,
    pub rsa: bool,
}

/// The entry for `name`, which is in lower case and may be empty, the name of
/// the defaults: whole names first, then the wildcard of what follows the
/// first label. Of each kind of key the first one counts.
fn lookup(
    names: &SniNames<usize>,
    kind: &dyn Fn(usize) -> Kind,
    name: &[u8],
    client: Client,
) -> Option<usize> {
    let wildcard = if name.is_empty() {
        Some(name)
    } else {
        name.iter().position(|&c| c == b'.').map(|at| &name[at..])
    };
    let exact = names.exact(name);
    // `!name` of the same certificate keeps a wildcard from it.
    let excluded = |e: &SniEntry<usize>| exact.iter().any(|n| n.negated && n.target == e.target);
    let found = exact.iter().filter(|e| !e.negated).chain(
        wildcard
            .map_or(&[][..], |suffix| names.wildcard(suffix))
            .iter()
            .filter(|e| !e.negated && !excluded(e)),
    );
    let (mut ecdsa, mut rsa, mut other) = (None, None, None);
    for entry in found {
        let slot = match kind(entry.target) {
            Kind::Ecdsa => &mut ecdsa,
            Kind::Rsa => &mut rsa,
            Kind::Other => &mut other,
        };
        slot.get_or_insert(entry.target);
    }
    if client.ecdsa && ecdsa.is_some() {
        ecdsa
    } else if client.rsa && rsa.is_some() {
        rsa
    } else {
        other.or(ecdsa).or(rsa)
    }
}

/// Whether a certificate of the line has `name`, the defaults aside.
pub fn named(
    names: &SniNames<usize>,
    kind: &dyn Fn(usize) -> Kind,
    name: &[u8],
    client: Client,
) -> bool {
    lookup(names, kind, name, client).is_some()
}

/// The certificate for the server name of a ClientHello, `None` when it sent
/// none. `None` as the result refuses the connection.
pub fn choose(
    names: &SniNames<usize>,
    kind: &dyn Fn(usize) -> Kind,
    server_name: Option<&[u8]>,
    client: Client,
    strict: bool,
) -> Option<usize> {
    let Some(server_name) = server_name else {
        if strict {
            return None;
        }
        return lookup(names, kind, b"", client);
    };
    let name = server_name.to_ascii_lowercase();
    lookup(names, kind, &name, client).or_else(|| {
        if strict {
            None
        } else {
            lookup(names, kind, b"", client)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::x509::Certificate;

    /// The names of `crt-list` filters; certificate 0 is the default one.
    fn names(filters: &[&[&str]]) -> SniNames<usize> {
        let data = include_bytes!("../store/testdata/leaf.crt");
        let mut reader = crate::pem::Reader::new(data);
        let block = reader.next_block().expect("block");
        let certificate = Certificate::parse(&block.data).expect("certificate");
        let mut names = SniNames::default();
        for (at, filters) in filters.iter().enumerate() {
            let filters: Vec<Vec<u8>> = filters.iter().map(|f| f.as_bytes().to_vec()).collect();
            names.add(&at, &certificate, &filters, at == 0, b"test");
        }
        names
    }

    #[test]
    fn names_wildcards_exclusions_and_kinds() {
        let names = names(&[
            &["default.example"],
            &["*.example.com", "!no.example.com"],
            &["www.example.com"],
            &["www.example.com"],
        ]);
        let kind = |at: usize| if at == 3 { Kind::Ecdsa } else { Kind::Rsa };
        let both = Client {
            ecdsa: true,
            rsa: true,
        };
        let rsa = Client {
            ecdsa: false,
            rsa: true,
        };
        let pick = |name: &str, client| choose(&names, &kind, Some(name.as_bytes()), client, false);
        let strict = |name: &str| choose(&names, &kind, Some(name.as_bytes()), rsa, true);
        assert_eq!(pick("WWW.Example.com", both), Some(3));
        assert_eq!(pick("www.example.com", rsa), Some(2));
        assert_eq!(pick("a.example.com", both), Some(1));
        assert_eq!(pick("no.example.com", both), Some(0));
        assert_eq!(pick("a.b.example.com", both), Some(0));
        assert_eq!(strict("a.b.example.com"), None);
        assert_eq!(choose(&names, &kind, None, both, false), Some(0));
        assert_eq!(choose(&names, &kind, None, both, true), None);
    }
}
