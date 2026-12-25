//! The secondary key, which tells apart the variants of a resource by the
//! request headers its `Vary` names.
//! C: cache.c: vary_information and the functions over it

use hap_core::hash::xxh3;
use hap_http::message::Message;

use crate::policy::{Txn, first, values};

/// `HTTP_CACHE_SEC_KEY_LEN`: the accepted encodings, the referer and the
/// origin.
pub const SECONDARY_KEY_LEN: usize = 20;

pub type SecondaryKey = [u8; SECONDARY_KEY_LEN];

const ACCEPT_ENCODING: u32 = 1;
const REFERER: u32 = 2;
const ORIGIN: u32 = 4;

/// The headers, their bit in a signature and their part of the key.
const HEADERS: [(&[u8], u32, usize, usize); 3] = [
    (b"accept-encoding", ACCEPT_ENCODING, 0, 4),
    (b"referer", REFERER, 4, 8),
    (b"origin", ORIGIN, 12, 8),
];

/// The bits of the encodings.
mod encoding {
    pub const GZIP: u32 = 1 << 0;
    pub const DEFLATE: u32 = 1 << 1;
    pub const BR: u32 = 1 << 2;
    pub const COMPRESS: u32 = 1 << 3;
    pub const AES128GCM: u32 = 1 << 4;
    pub const EXI: u32 = 1 << 5;
    pub const PACK200_GZIP: u32 = 1 << 6;
    pub const ZSTD: u32 = 1 << 7;
    pub const IDENTITY: u32 = 1 << 8;
    pub const STAR: u32 = 1 << 9;
    pub const OTHER: u32 = 1 << 10;
}

/// The most `Accept-Encoding` values read; a request with that many is not
/// trusted.
const MAX_ENCODINGS: usize = 16;

/// The headers a response's `Vary` names, or `None` if it names one the cache
/// does not handle.
pub fn signature(response: &Message) -> Option<u32> {
    let mut signature = 0;
    for value in values(response, b"vary", false) {
        let (_, bit, ..) = HEADERS
            .iter()
            .find(|(name, ..)| value.eq_ignore_ascii_case(name))?;
        signature |= bit;
    }
    Some(signature)
}

/// The bit of an encoding and whether its weight is null, `None` for a coding
/// that is not known (`parse_encoding_value`). Only the first letter and the
/// beginning of the name are looked at, and a name which begins as a known one
/// and is another counts for nothing.
fn parse_encoding(value: &[u8]) -> Option<(u32, bool)> {
    let (&letter, mut rest) = value.split_first()?;
    let names: &[(&[u8], u32)] = match letter {
        b'a' => &[(b"es128gcm", encoding::AES128GCM)],
        b'b' => &[(b"r", encoding::BR)],
        b'c' => &[(b"ompress", encoding::COMPRESS)],
        b'd' => &[(b"eflate", encoding::DEFLATE)],
        b'e' => &[(b"xi", encoding::EXI)],
        b'g' => &[(b"zip", encoding::GZIP)],
        b'i' => &[(b"dentity", encoding::IDENTITY)],
        b'p' => &[(b"ack200-gzip", encoding::PACK200_GZIP)],
        b'x' => &[
            (b"-gzip", encoding::GZIP),
            (b"-compress", encoding::COMPRESS),
        ],
        b'z' => &[(b"std", encoding::ZSTD)],
        b'*' => &[(b"", encoding::STAR)],
        _ => return None,
    };
    let starts = |name: &[u8]| {
        rest.get(..name.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(name))
    };
    let Some(&(name, bit)) = names.iter().find(|(name, _)| starts(name)) else {
        return Some((0, false));
    };
    rest = trim(&rest[name.len()..]);
    let Some((&separator, weight)) = rest.split_first() else {
        return Some((bit, false));
    };
    if separator != b';' {
        return None;
    }
    // A null weight is `q=0` with nothing but zeroes after a point.
    let weight = trim(weight);
    let null = weight
        .get(..3)
        .is_some_and(|start| start.eq_ignore_ascii_case(b"q=0"))
        && match weight[3..].split_first() {
            Some((b'.', zeroes)) => zeroes.iter().all(|&c| c == b'0'),
            Some(_) => false,
            None => true,
        };
    Some((bit, null))
}

fn trim(mut value: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = value {
        value = rest;
    }
    value
}

/// The accepted encodings as bits. The values looked at are lowered in the
/// request, as C does in place. `None` if there are too many.
fn accept_encoding(request: &mut Message) -> Option<u32> {
    let mut accepted = encoding::IDENTITY;
    let mut refused = u32::MAX;
    let mut count = 0;
    let mut after = None;
    while let Some(at) = request.find_header(b"accept-encoding", after.as_ref(), false)
        && count < MAX_ENCODINGS
    {
        count += 1;
        request.lowercase_header_value(&at);
        let value = request.header_value(&at);
        if !value.is_empty() {
            match parse_encoding(value) {
                Some((bit, true)) => refused &= !bit,
                Some((bit, false)) => accepted |= bit,
                None => accepted |= encoding::OTHER,
            }
        }
        after = Some(at);
    }
    if accepted & encoding::STAR != 0 {
        accepted = u32::MAX;
    }
    accepted &= refused;
    if count == 0 {
        accepted = u32::MAX;
    }
    (count < MAX_ENCODINGS).then_some(accepted)
}

impl Txn {
    /// Builds the parts of the secondary key which `signature` names, all of
    /// them for `u32::MAX`. A header sent twice, or too many encodings, leave
    /// no key, which is false (`http_request_build_secondary_key`).
    pub fn build_secondary(&mut self, request: &mut Message, signature: u32, seed: u64) -> bool {
        let mut failed = false;
        for (name, bit, offset, length) in HEADERS {
            if failed {
                break;
            }
            let part = if signature & bit == 0 {
                None
            } else if bit == ACCEPT_ENCODING {
                match accept_encoding(request) {
                    Some(bits) => Some(u64::from(bits)),
                    None => {
                        failed = true;
                        None
                    }
                }
            } else {
                let mut found = values(request, name, true);
                match found.next() {
                    Some(value) => {
                        let hash = xxh3(value, seed);
                        if found.next().is_some() {
                            failed = true;
                        }
                        (!failed).then_some(hash)
                    }
                    None => None,
                }
            };
            let part = part.unwrap_or(0).to_le_bytes();
            self.secondary[offset..offset + length].copy_from_slice(&part[..length]);
        }
        if !failed {
            self.has_secondary = true;
        }
        !failed
    }
}

/// Blanks the parts of `key` which `signature` does not name.
pub fn reduce(key: &mut SecondaryKey, signature: u32) {
    for (_, bit, offset, length) in HEADERS {
        if signature & bit == 0 {
            key[offset..offset + length].fill(0);
        }
    }
}

fn encodings(key: &SecondaryKey) -> u32 {
    let mut bits = [0; 4];
    bits.copy_from_slice(&key[..4]);
    u32::from_le_bytes(bits)
}

/// Whether the variant stored under `stored` serves a request with `wanted`,
/// which has been reduced to the same headers.
pub(crate) fn serves(stored: &SecondaryKey, wanted: &SecondaryKey) -> bool {
    let response = encodings(stored);
    response & encoding::OTHER == 0
        && response & encodings(wanted) == response
        && stored[4..] == wanted[4..]
}

/// Puts the encodings of the response in the place of those the request
/// accepts. False if the response varies on them and has one the cache does not
/// know.
pub fn set_encoding(response: &Message, signature: u32, key: &mut SecondaryKey) -> bool {
    if signature & ACCEPT_ENCODING == 0 {
        return true;
    }
    let mut bits = 0;
    for value in values(response, b"content-encoding", false) {
        match parse_encoding(value) {
            Some((bit, _)) => bits |= bit,
            None => return false,
        }
    }
    if bits == 0 {
        bits = encoding::IDENTITY;
    }
    key[..4].copy_from_slice(&bits.to_le_bytes());
    true
}

/// Whether there is any `Vary` header.
pub fn has_vary(response: &Message) -> bool {
    first(response, b"vary", false).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodings_are_read_by_their_beginning() {
        assert_eq!(parse_encoding(b"gzip"), Some((encoding::GZIP, false)));
        assert_eq!(
            parse_encoding(b"x-compress"),
            Some((encoding::COMPRESS, false))
        );
        assert_eq!(parse_encoding(b"bogus"), Some((0, false)));
        assert_eq!(parse_encoding(b"gzipp"), None);
        assert_eq!(parse_encoding(b"snappy"), None);
        assert_eq!(parse_encoding(b""), None);
        assert_eq!(parse_encoding(b"br ;q=0.000"), Some((encoding::BR, true)));
        assert_eq!(parse_encoding(b"br;q=0.001"), Some((encoding::BR, false)));
        assert_eq!(parse_encoding(b"br;q=01"), Some((encoding::BR, false)));
        assert_eq!(parse_encoding(b"* "), Some((encoding::STAR, false)));
    }
}
