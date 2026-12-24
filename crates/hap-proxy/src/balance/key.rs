//! What a hashing algorithm takes from a request, and its hash.
//! C: backend.c: gen_hash, get_server_sh, get_server_uh, get_server_ph,
//! get_server_ph_post, get_server_hh

use std::net::IpAddr;

use hap_config::proxy::balance::{HashFunction, HashType};
use hap_core::hash::{crc32, djb2, full_hash, sdbm, wt6};
use hap_core::number::read_i64;
use hap_http::{chars, uri};

/// The function and modifier of `hash-type`.
#[derive(Debug, Clone, Copy)]
pub struct Hasher {
    pub function: HashFunction,
    pub avalanche: bool,
}

impl Hasher {
    /// Without a `hash-type` line it is `map-based sdbm`.
    pub fn new(kind: Option<HashType>) -> Hasher {
        kind.map_or(
            Hasher {
                function: HashFunction::Sdbm,
                avalanche: false,
            },
            |kind| Hasher {
                function: kind.function,
                avalanche: kind.avalanche,
            },
        )
    }

    fn avalanched(self, hash: u32) -> u32 {
        if self.avalanche {
            full_hash(hash)
        } else {
            hash
        }
    }

    /// `gen_hash`
    pub fn hash(self, key: &[u8]) -> u32 {
        let hash = match self.function {
            HashFunction::Sdbm => sdbm(key),
            HashFunction::Djb2 => djb2(key),
            HashFunction::Wt6 => wt6(key),
            HashFunction::Crc32 => crc32(key),
            // The key is a number already (`read_int64`).
            HashFunction::None => read_i64(key).0 as u32,
        };
        self.avalanched(hash)
    }

    /// The hash of the client's address, which `hash-type` only avalanches
    /// (`get_server_sh`).
    pub fn source(self, address: IpAddr) -> u32 {
        let fold = |bytes: &[u8]| {
            bytes.chunks_exact(4).fold(0, |h, word| {
                h ^ u32::from_be_bytes([word[0], word[1], word[2], word[3]])
            })
        };
        self.avalanched(match address {
            IpAddr::V4(v4) => fold(&v4.octets()),
            IpAddr::V6(v6) => fold(&v6.octets()),
        })
    }
}

/// The arguments of `balance uri`.
#[derive(Debug, Clone, Copy, Default)]
pub struct UriOptions {
    /// The query string counts too.
    pub whole: bool,
    pub path_only: bool,
    /// 0 for all of it.
    pub len: u32,
    /// The `depth` argument plus one, 0 without one.
    pub depth: u32,
}

/// The part of the request target that `balance uri` hashes.
pub fn uri_part<'a>(target: &'a [u8], options: &UriOptions) -> &'a [u8] {
    let mut target = if options.path_only {
        uri::path(target).unwrap_or_default()
    } else {
        target
    };
    if options.len != 0 {
        target = &target[..target.len().min(options.len as usize)];
    }
    let mut slashes = 0;
    let end = target.iter().position(|&c| match c {
        b'/' => {
            slashes += 1;
            slashes == options.depth
        }
        b'?' => !options.whole,
        _ => false,
    });
    &target[..end.unwrap_or(target.len())]
}

/// What follows `name=` among the parameters separated by `&` in `params`.
fn parameter<'a>(mut params: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    while params.len() > name.len() {
        if params[name.len()] == b'=' && params.starts_with(name) {
            return Some(&params[name.len() + 1..]);
        }
        let next = params.iter().position(|&c| c == b'&')?;
        params = &params[next + 1..];
    }
    None
}

/// The value of the parameter `name` of the query of `target`.
pub fn url_parameter<'a>(target: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    let query = target.iter().position(|&c| c == b'?')?;
    let value = parameter(&target[query + 1..], name)?;
    let end = value.iter().position(|&c| c == b'&');
    Some(&value[..end.unwrap_or(value.len())])
}

/// The same in a body, which counts only as long as it looks URL encoded.
pub fn body_parameter<'a>(body: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    let value = parameter(body, name)?;
    for (at, &c) in value.iter().enumerate() {
        if c == b'&' {
            return Some(&value[..at]);
        }
        if !chars::is_token(c) {
            // The end of a line may end the value.
            return matches!(c, b' ' | b'\t' | b'\r' | b'\n').then(|| &value[..at]);
        }
    }
    Some(value)
}

/// The domain of a host name, without what is before it and the top level
/// (`use_domain_only`): `example` of `www.example.com`.
pub fn domain(host: &[u8]) -> &[u8] {
    let (mut at, mut end) = (host.len(), host.len());
    let mut in_domain = false;
    while at != 0 {
        if in_domain {
            if host[at - 1] == b'.' {
                break;
            }
        } else if host.get(at) == Some(&b'.') {
            end = at;
            in_domain = true;
        }
        at -= 1;
    }
    &host[at..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn len_depth_and_whole_cut_what_is_hashed() {
        let of = |whole, path_only, len, depth| UriOptions {
            whole,
            path_only,
            len,
            depth,
        };
        let uri = b"http://h/a/b?c";
        assert_eq!(uri_part(uri, &of(false, false, 0, 0)), b"http://h/a/b");
        assert_eq!(uri_part(uri, &of(true, true, 0, 0)), b"/a/b?c");
        assert_eq!(uri_part(uri, &of(false, true, 3, 0)), b"/a/");
        assert_eq!(uri_part(uri, &of(false, true, 0, 2)), b"/a");
    }

    #[test]
    fn parameters_are_found_by_their_whole_name() {
        assert_eq!(url_parameter(b"/?xid=1&id=2&id=3", b"id"), Some(&b"2"[..]));
        assert_eq!(url_parameter(b"/?id=", b"id"), Some(&b""[..]));
        assert_eq!(url_parameter(b"/?id", b"id"), None);
        assert_eq!(url_parameter(b"/?id=&a", b"id"), Some(&b""[..]));
        assert_eq!(url_parameter(b"/id=1", b"id"), None);
        assert_eq!(url_parameter(b"/?ID=1", b"id"), None);
        assert_eq!(body_parameter(b"a=1&id=x y", b"id"), Some(&b"x"[..]));
        assert_eq!(body_parameter(b"id=x(y", b"id"), None);
    }

    #[test]
    fn the_domain_is_what_is_before_the_top_level() {
        for (host, expected) in [
            (&b"www.example.com"[..], &b"example"[..]),
            (b"example.com", b"example"),
            (b"a.b.c.d", b"c"),
            (b"localhost", b"localhost"),
            (b"host.", b"host"),
            (b".com", b".com"),
            (b"", b""),
        ] {
            assert_eq!(domain(host), expected, "{host:?}");
        }
    }

    #[test]
    fn a_source_address_is_folded() {
        let plain = Hasher::new(None);
        assert_eq!(plain.source([127, 0, 0, 1].into()), 0x7f00_0001);
        let v6: IpAddr = "1:2:3:4:5:6:7:8".parse().expect("address");
        assert_eq!(
            plain.source(v6),
            0x0001_0002 ^ 0x0003_0004 ^ 0x0005_0006 ^ 0x0007_0008
        );
    }
}
