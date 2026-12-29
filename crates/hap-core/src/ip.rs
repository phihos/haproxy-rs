//! IP addresses, networks and masks, with the text forms of the C library that
//! the configuration language and the logs are defined by.

use std::fmt::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::number::{read_uint, strtol};

/// `inet_pton(AF_INET)`: a dotted quad without leading zeros.
pub fn parse_ipv4(text: &[u8]) -> Option<Ipv4Addr> {
    std::str::from_utf8(text).ok()?.parse().ok()
}

/// `inet_pton(AF_INET6)`.
pub fn parse_ipv6(text: &[u8]) -> Option<Ipv6Addr> {
    std::str::from_utf8(text).ok()?.parse().ok()
}

/// `Ipv4Addr::to_string`, without the formatter.
fn dotted_quad(address: Ipv4Addr) -> String {
    let mut room = [0; 15];
    let text = dotted_quad_bytes(address, &mut room);
    String::from_utf8_lossy(text).into_owned()
}

/// [`format_ip`] of an IPv4 address in `room`, without allocating: for every
/// log line.
pub fn dotted_quad_bytes(address: Ipv4Addr, room: &mut [u8; 15]) -> &[u8] {
    let mut len = 0;
    let mut push = |byte| {
        room[len] = byte;
        len += 1;
    };
    for (at, octet) in address.octets().into_iter().enumerate() {
        if at > 0 {
            push(b'.');
        }
        if octet >= 100 {
            push(b'0' + octet / 100);
        }
        if octet >= 10 {
            push(b'0' + octet / 10 % 10);
        }
        push(b'0' + octet % 10);
    }
    &room[..len]
}

/// `inet_ntop()`. Unlike `Ipv6Addr`'s `Display`, glibc also writes the old
/// IPv4-compatible addresses in dotted form.
pub fn format_ip(addr: IpAddr) -> String {
    let v6 = match addr {
        IpAddr::V4(v4) => return dotted_quad(v4),
        IpAddr::V6(v6) => v6,
    };
    let words = v6.segments();
    // The longest run of at least two zero words becomes "::".
    let (mut best, mut best_len) = (0, 0);
    let (mut run, mut run_len) = (0, 0);
    for (i, &w) in words.iter().enumerate() {
        if w == 0 {
            if run_len == 0 {
                run = i;
            }
            run_len += 1;
            if run_len > best_len {
                (best, best_len) = (run, run_len);
            }
        } else {
            run_len = 0;
        }
    }
    if best_len < 2 {
        best_len = 0;
    }
    let mut out = String::new();
    let mut i = 0;
    while i < 8 {
        if best_len > 0 && i == best {
            out.push(':');
            i += best_len;
            if i == 8 {
                out.push(':');
            }
            continue;
        }
        if i > 0 {
            out.push(':');
        }
        let embedded = i == 6
            && best == 0
            && (best_len == 6
                || (best_len == 7 && words[7] != 1)
                || (best_len == 5 && words[5] == 0xffff));
        if embedded {
            let o = v6.octets();
            let _ = write!(out, "{}", Ipv4Addr::new(o[12], o[13], o[14], o[15]));
            break;
        }
        let _ = write!(out, "{:x}", words[i]);
        i += 1;
    }
    out
}

/// `len2mask4()`.
pub fn prefix_mask4(len: i32) -> Ipv4Addr {
    let bits = match len.clamp(0, 32) {
        0 => 0,
        n => u32::MAX << (32 - n),
    };
    Ipv4Addr::from(bits)
}

/// `len2mask6()`.
pub fn prefix_mask6(len: i32) -> Ipv6Addr {
    let bits = match len.clamp(0, 128) {
        0 => 0,
        n => u128::MAX << (128 - n),
    };
    Ipv6Addr::from(bits)
}

/// A prefix length written as a number, at most `max`. C truncates the value
/// to 32 bits before it checks it.
fn prefix_len(text: &[u8], max: u32) -> Option<i32> {
    let (len, used) = strtol(text, 10);
    let len = len as u32;
    (!text.is_empty() && used == text.len() && len <= max).then_some(len as i32)
}

/// `str2mask()`: `255.255.0.0` or `16`.
pub fn parse_mask4(text: &[u8]) -> Option<Ipv4Addr> {
    if text.contains(&b'.') {
        parse_ipv4(text)
    } else {
        prefix_len(text, 32).map(prefix_mask4)
    }
}

/// `str2mask6()`: `ffff:ffff::` or `32`.
pub fn parse_mask6(text: &[u8]) -> Option<Ipv6Addr> {
    if text.contains(&b':') {
        parse_ipv6(text)
    } else {
        prefix_len(text, 128).map(prefix_mask6)
    }
}

fn split_mask(text: &[u8]) -> (&[u8], Option<&[u8]>) {
    match text.iter().rposition(|&c| c == b'/') {
        Some(slash) => (&text[..slash], Some(&text[slash + 1..])),
        None => (text, None),
    }
}

/// `str2net()`: `addr[/mask]`. `resolve` is asked for what is not an address.
pub fn parse_net4(
    text: &[u8],
    resolve: impl FnOnce(&[u8]) -> Option<Ipv4Addr>,
) -> Option<(Ipv4Addr, Ipv4Addr)> {
    let (addr, mask) = split_mask(text);
    let mask = match mask {
        Some(mask) => parse_mask4(mask)?,
        None => prefix_mask4(32),
    };
    let addr = parse_ipv4(addr).or_else(|| resolve(addr))?;
    Some((addr, mask))
}

/// `str62net()`: `addr[/bits]`, the address and the prefix length.
pub fn parse_net6(text: &[u8]) -> Option<(Ipv6Addr, u8)> {
    let (addr, mask) = split_mask(text);
    let len = match mask {
        Some(mask) => {
            // `strtoul()` rejects through the range check what `strtol()`
            // would saturate to a small value.
            let digits = mask.iter().filter(|c| c.is_ascii_digit()).count();
            if digits > 19 && strtol(mask, 10).0 == i64::MIN {
                return None;
            }
            prefix_len(mask, 128)?
        }
        None => 128,
    };
    Some((parse_ipv6(addr)?, len as u8))
}

/// `in_net_ipv4()`.
pub fn in_net4(addr: Ipv4Addr, mask: Ipv4Addr, net: Ipv4Addr) -> bool {
    u32::from(addr) & u32::from(mask) == u32::from(net) & u32::from(mask)
}

/// `in_net_ipv6()`.
pub fn in_net6(addr: Ipv6Addr, mask: Ipv6Addr, net: Ipv6Addr) -> bool {
    u128::from(addr) & u128::from(mask) == u128::from(net) & u128::from(mask)
}

/// `v4tov6()`: the IPv4-mapped form.
pub fn to_mapped6(addr: Ipv4Addr) -> Ipv6Addr {
    addr.to_ipv6_mapped()
}

/// `v6tov4()`: mapped, compatible and 6to4 addresses have an IPv4 one.
pub fn embedded_ipv4(addr: Ipv6Addr) -> Option<Ipv4Addr> {
    let w = addr.segments();
    let from = |hi: u16, lo: u16| Ipv4Addr::from((u32::from(hi) << 16) | u32::from(lo));
    if w[..4] == [0; 4] && w[4] == 0 && (w[5] == 0xffff || w[5] == 0) {
        Some(from(w[6], w[7]))
    } else if w[0] == 0x2002 {
        Some(from(w[1], w[2]))
    } else {
        None
    }
}

/// `is_ip_untrusted()`: whether the address may be outside the local
/// authority.
pub fn is_untrusted(addr: IpAddr) -> bool {
    let v4 = match addr {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let (hi, lo) = ((bits >> 64) as u64, bits as u64);
            if hi != 0 {
                // Unique local, link local and site local are trusted.
                return !(hi & 0xfe00_0000_0000_0000 == 0xfc00_0000_0000_0000
                    || hi & 0xffc0_0000_0000_0000 == 0xfe80_0000_0000_0000
                    || hi & 0xffc0_0000_0000_0000 == 0xfec0_0000_0000_0000);
            }
            if lo >> 32 != 0xffff {
                return lo > 1;
            }
            Ipv4Addr::from(lo as u32)
        }
    };
    let [a, ..] = v4.octets();
    !(a == 0 || a == 10 || a == 127 || v4.is_link_local() || v4.is_private())
}

/// `url2ipv4()` and `buf2ip()`: an address at the start of `text`, four numbers
/// up to 255, and how many bytes it took. Leading zeros are accepted.
pub fn parse_ipv4_prefix(text: &[u8]) -> Option<(Ipv4Addr, usize)> {
    let mut octets = [0u8; 4];
    let mut count = 0;
    let mut in_number = false;
    let mut used = 0;
    for &c in text {
        if c.is_ascii_digit() {
            let index = if in_number { count - 1 } else { count };
            let slot: &mut u8 = octets.get_mut(index)?;
            *slot = slot.checked_mul(10)?.checked_add(c - b'0')?;
            if !in_number {
                count += 1;
                in_number = true;
            }
        } else if c == b'.' {
            if !in_number || count == 4 {
                return None;
            }
            in_number = false;
        } else {
            break;
        }
        used += 1;
    }
    (count == 4).then_some((Ipv4Addr::from(octets), used))
}

/// The scheme of a URL that `url2sa()` understands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UrlScheme {
    Http,
    Https,
}

/// The server a URL points to.
#[derive(Debug, PartialEq, Eq)]
pub struct UrlTarget<'a> {
    pub scheme: UrlScheme,
    pub host: &'a [u8],
    pub addr: IpAddr,
    pub port: u16,
    /// Bytes of the URL before the path.
    pub used: usize,
}

/// `url2sa()`: resolves the server of an `http://` or `https://` URL. Host
/// names are only looked up while starting, when the caller passes a resolver
/// that answers.
pub fn parse_url(
    url: &[u8],
    resolve: impl FnOnce(&[u8]) -> Option<IpAddr>,
) -> Option<UrlTarget<'_>> {
    let sep = url.windows(3).position(|w| w == b"://")?;
    // C: only the last eight bytes of the scheme count, with bit 5 set.
    let code = url[..sep].iter().fold(0u64, |v, &c| {
        (v << 8).wrapping_add(i64::from(c as i8) as u64)
    }) | 0x2020_2020_2020_2020;
    let (scheme, default_port) = match &code.to_be_bytes() {
        b"    http" => (UrlScheme::Http, 80),
        b"   https" => (UrlScheme::Https, 443),
        _ => return None,
    };
    let start = sep + 3;
    let rest = &url[start..];
    // The port after `end`, if any, and where the path then starts.
    let port_at = |end: usize| match url.get(end) {
        Some(b':') => {
            let (port, used) = read_uint(&url[end + 1..]);
            (port as u16, end + 1 + used)
        }
        _ => (default_port, end),
    };
    let target = |host, addr, (port, used)| {
        Some(UrlTarget {
            scheme,
            host,
            addr,
            port,
            used,
        })
    };
    if let Some(v6) = rest.strip_prefix(b"[") {
        let len = v6.iter().position(|&c| c == b']')?;
        let addr = parse_ipv6(&v6[..len])?;
        return target(&v6[..len], IpAddr::V6(addr), port_at(start + len + 2));
    }
    if let Some((addr, len)) = parse_ipv4_prefix(rest) {
        return target(&rest[..len], IpAddr::V4(addr), port_at(start + len));
    }
    let len = rest
        .iter()
        .position(|&c| c == b'/' || c == b':')
        .unwrap_or(rest.len());
    let addr = resolve(&rest[..len])?;
    target(&rest[..len], addr, port_at(start + len))
}

/// `inetaddr_host()`: a well formed dotted address as a number in host order,
/// without any check.
pub fn parse_ipv4_unchecked(text: &[u8]) -> u32 {
    let mut parts = [0u32; 4];
    let mut rest = text;
    for (i, part) in parts.iter_mut().enumerate() {
        let len = rest.iter().take_while(|c| c.is_ascii_digit()).count();
        // Only the last three digits of a number count.
        *part = read_uint(&rest[len.saturating_sub(3)..len]).0;
        if i == 3 || rest.get(len) != Some(&b'.') {
            break;
        }
        rest = &rest[len + 1..];
    }
    parts
        .iter()
        .enumerate()
        .fold(0, |v, (i, &p)| v.wrapping_add(p << (24 - 8 * i)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dotted_quads_are_those_of_display() {
        for octet in [0, 1, 9, 10, 99, 100, 199, 200, 255] {
            let address = Ipv4Addr::new(octet, 255 - octet, octet / 10, 255);
            let mut room = [0; 15];
            let text = super::dotted_quad_bytes(address, &mut room);
            assert_eq!(text, address.to_string().as_bytes());
        }
    }

    #[test]
    fn ntop_like_glibc() {
        let f = |s: &str| format_ip(s.parse().unwrap());
        assert_eq!(f("::"), "::");
        assert_eq!(f("::1"), "::1");
        assert_eq!(f("::2"), "::2");
        assert_eq!(f("::1.2.3.4"), "::1.2.3.4");
        assert_eq!(f("::ffff:1.2.3.4"), "::ffff:1.2.3.4");
        assert_eq!(f("1:0:0:2:0:0:0:3"), "1:0:0:2::3");
        assert_eq!(f("1:0:2:3:4:5:6:7"), "1:0:2:3:4:5:6:7");
        assert_eq!(f("fe80::"), "fe80::");
        assert_eq!(f("10.0.0.1"), "10.0.0.1");
    }

    #[test]
    fn masks_and_nets() {
        assert_eq!(parse_mask4(b"24"), Some(Ipv4Addr::new(255, 255, 255, 0)));
        assert_eq!(parse_mask4(b"33"), None);
        assert_eq!(parse_mask4(b""), None);
        assert_eq!(parse_mask4(b"4294967304"), Some(prefix_mask4(8)));
        assert_eq!(parse_mask6(b"0"), Some(Ipv6Addr::UNSPECIFIED));
        let none = |_: &[u8]| None;
        assert_eq!(
            parse_net4(b"10.1.2.3/8", none),
            Some((Ipv4Addr::new(10, 1, 2, 3), Ipv4Addr::new(255, 0, 0, 0)))
        );
        assert_eq!(parse_net4(b"/8", none), None);
        assert_eq!(parse_net6(b"::1/129"), None);
        assert_eq!(parse_net6(b"::1/"), None);
        assert_eq!(parse_net6(b"::1"), Some((Ipv6Addr::LOCALHOST, 128)));
    }

    #[test]
    fn urls() {
        let none = |_: &[u8]| None;
        let u = parse_url(b"http://1.2.3.4:81/x", none).unwrap();
        assert_eq!((u.port, u.used, u.host), (81, 17, &b"1.2.3.4"[..]));
        let u = parse_url(b"HTTPS://[::1]/", none).unwrap();
        assert_eq!((u.scheme, u.port, u.used), (UrlScheme::Https, 443, 13));
        assert_eq!(parse_url(b"ftp://1.2.3.4/", none), None);
        assert_eq!(parse_url(b"http://01.2.3.4/", none).unwrap().port, 80);
        assert_eq!(parse_url(b"http://host/", none), None);
    }

    #[test]
    fn trust() {
        let t = |s: &str| is_untrusted(s.parse().unwrap());
        assert!(!t("192.168.1.1"));
        assert!(!t("::1"));
        assert!(!t("::ffff:10.0.0.1"));
        assert!(t("8.8.8.8"));
        assert!(t("::2"));
        assert!(t("2001:db8::1"));
    }
}
