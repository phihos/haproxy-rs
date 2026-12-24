//! The signature algorithm list syntax of `sigalgs` and `client-sigalgs`:
//! `SSL_CTX_set1_sigalgs_list()`. C: t1_lib.c, sig_cb()

use super::list;
use super::tables::SIGNATURES;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Hash {
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

/// The kind of key that signs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Signature {
    Rsa,
    RsaPss,
    Dsa,
    Ecdsa,
}

#[derive(Debug)]
pub(super) struct SignatureName {
    pub id: u16,
    pub name: &'static str,
    /// The `signature+hash` name of TLS 1.2.
    pub alias: Option<&'static str>,
    pub hash: Option<Hash>,
    pub signature: Option<Signature>,
    /// A known one the library cannot do is passed over.
    pub available: bool,
}

/// `TLS_MAX_SIGSTRING_LEN`, less the terminator.
const MAX_NAME: usize = 39;

/// One side of `a+b`: a signature, else a digest by `OBJ_sn2nid()` or
/// `OBJ_ln2nid()`, whose names are case-sensitive.
fn part(word: &[u8], signature: &mut Option<Signature>, hash: &mut Option<Hash>) {
    let is = |name: &str| word.eq_ignore_ascii_case(name.as_bytes());
    if is("RSA") {
        *signature = Some(Signature::Rsa);
    } else if is("RSA-PSS") || is("PSS") {
        *signature = Some(Signature::RsaPss);
    } else if is("DSA") {
        *signature = Some(Signature::Dsa);
    } else if is("ECDSA") {
        *signature = Some(Signature::Ecdsa);
    } else {
        *hash = match word {
            b"SHA1" | b"sha1" => Some(Hash::Sha1),
            b"SHA224" | b"sha224" => Some(Hash::Sha224),
            b"SHA256" | b"sha256" => Some(Hash::Sha256),
            b"SHA384" | b"sha384" => Some(Hash::Sha384),
            b"SHA512" | b"sha512" => Some(Hash::Sha512),
            _ => None,
        };
    }
}

/// Takes one element. False refuses the list.
fn element(found: &mut Vec<u16>, mut word: &[u8]) -> bool {
    let mut ignore = false;
    if let Some(rest) = word.strip_prefix(b"?") {
        (ignore, word) = (true, rest);
    }
    if word.len() > MAX_NAME {
        return false;
    }
    let entry = match word.iter().position(|&c| c == b'+') {
        None => SIGNATURES.iter().find(|s| {
            s.alias
                .is_some_and(|a| a.as_bytes().eq_ignore_ascii_case(word))
                || s.name.as_bytes().eq_ignore_ascii_case(word)
        }),
        Some(plus) => {
            let second = &word[plus + 1..];
            if second.is_empty() {
                return false;
            }
            let (mut signature, mut hash) = (None, None);
            part(&word[..plus], &mut signature, &mut hash);
            part(second, &mut signature, &mut hash);
            SIGNATURES.iter().find(|s| {
                signature.is_some() && hash.is_some() && s.signature == signature && s.hash == hash
            })
        }
    };
    match entry {
        Some(entry) => {
            if entry.available && !found.contains(&entry.id) {
                found.push(entry.id);
            }
            true
        }
        None => ignore,
    }
}

/// The numbers of the algorithms the list selects, in its order. `None` when
/// OpenSSL refuses it, as it does one that selects nothing.
pub fn parse(list: &[u8]) -> Option<Vec<u16>> {
    let mut found = Vec::new();
    for word in list::elements(list, b':') {
        if !element(&mut found, word?) {
            return None;
        }
    }
    (!found.is_empty()).then_some(found)
}
