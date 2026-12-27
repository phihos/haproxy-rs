//! The anonymized names that `-dC` and `set anon` print instead of the real
//! ones.

use std::net::IpAddr;

use crate::addr::{
    AddrEnv, AddrOpts, AddrRequest, Address, IpFamily, SocketInfo, parse_address, parse_ip,
};
use crate::hash::xxh32;
use crate::ip::format_ip;

/// `hash_anon()`: `prefix` + 24 bits of XXH32 + `suffix`, or the text itself
/// when there is no key or nothing to hide.
pub fn hash_word(key: u32, text: &[u8], prefix: &str, suffix: &str) -> Vec<u8> {
    if key == 0 || text.is_empty() || text == b" " {
        return text.to_vec();
    }
    let hash = xxh32(text, key) & 0x00ff_ffff;
    let mut out = format!("{prefix}{hash:06x}{suffix}").into_bytes();
    // C writes into 20 bytes.
    out.truncate(19);
    out
}

/// [`hash_address`] of an address written as numbers, which asks nothing.
pub fn hash_numeric_address(key: u32, text: &[u8]) -> Vec<u8> {
    struct Nothing;
    impl AddrEnv for Nothing {
        fn var(&self, _: &[u8]) -> Option<Vec<u8>> {
            None
        }

        fn resolve(&self, _: &[u8], _: Option<IpFamily>) -> Option<IpAddr> {
            None
        }

        fn socket(&self, _: i32) -> Result<SocketInfo, String> {
            Err(String::new())
        }
    }
    hash_address(key, text, false, &Nothing)
}

/// `hash_ipanon()`: hides an address, keeping the port and what is evidently
/// local.
pub fn hash_address(key: u32, text: &[u8], has_port: bool, env: &dyn AddrEnv) -> Vec<u8> {
    let kept = || text.to_vec();
    if key == 0
        || matches!(text, b"localhost" | b"stdout" | b"stderr")
        || text.starts_with(b"fd@")
        || text.starts_with(b"sockpair@")
    {
        return kept();
    }
    let hidden = || hash_word(key, text, "", "");
    let (address, port) = if has_port {
        let request = AddrRequest {
            opts: AddrOpts::PORT_OK
                | AddrOpts::STREAM
                | AddrOpts::DGRAM
                | AddrOpts::XPRT
                | AddrOpts::CONNECT
                | AddrOpts::PORT_RANGE
                | AddrOpts::PORT_OFS
                | AddrOpts::RESOLVE,
            ..AddrRequest::default()
        };
        match parse_address(text, &request, env) {
            Ok(parsed) => {
                let port = parsed.address.ip().map_or(0, |_| parsed.port as u16);
                (parsed.address, port)
            }
            Err(_) => return hidden(),
        }
    } else {
        let lookup = |name: &[u8], family| env.resolve(name, family);
        match parse_ip(text, None, Some(&lookup)) {
            Some(IpAddr::V4(a)) => (Address::V4(a), 0),
            Some(IpAddr::V6(a)) => (Address::V6(a), 0),
            None => return hidden(),
        }
    };
    let (family, addr) = match address {
        Address::V4(a) => {
            let addr = a.to_string();
            if addr.starts_with("127") || addr.starts_with("255") || addr.starts_with('0') {
                return kept();
            }
            ("IPV4", addr)
        }
        Address::V6(a) => {
            if a.is_loopback() {
                return kept();
            }
            ("IPV6", format_ip(IpAddr::V6(a)))
        }
        Address::Unix(_) | Address::Abns(_) | Address::Abnsz(_) => return hidden(),
        _ => return kept(),
    };
    let hash = xxh32(addr.as_bytes(), key) & 0x00ff_ffff;
    let mut out = format!("{family}({hash:06x})").into_bytes();
    if port != 0 {
        out.extend_from_slice(format!(":{port}").as_bytes());
    }
    out.truncate(19);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Env;

    impl AddrEnv for Env {
        fn var(&self, _: &[u8]) -> Option<Vec<u8>> {
            None
        }

        fn resolve(&self, _: &[u8], _: Option<IpFamily>) -> Option<IpAddr> {
            None
        }

        fn socket(&self, _: i32) -> Result<SocketInfo, String> {
            Err(String::new())
        }
    }

    #[test]
    fn keeps_what_is_local() {
        let h = |t: &[u8], p| hash_address(1, t, p, &Env);
        assert_eq!(h(b"127.0.0.1:80", true), b"127.0.0.1:80");
        assert_eq!(h(b"::1", false), b"::1");
        assert_eq!(h(b"stdout", true), b"stdout");
        assert!(h(b"10.0.0.1:80", true).starts_with(b"IPV4("));
        assert!(h(b"10.0.0.1:80", true).ends_with(b"):80"));
        assert!(h(b"2001:db8::1", false).starts_with(b"IPV6("));
        assert_eq!(h(b"/tmp/s", true).len(), 6);
        assert_eq!(hash_word(0, b"x", "ID(", ")"), b"x");
        assert_eq!(hash_word(1, b" ", "ID(", ")"), b" ");
        assert_eq!(hash_word(1, b"x", "ID(", ")").len(), 10);
    }
}
