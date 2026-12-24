//! The address syntax of `bind`, `server`, `log` and the other statements that
//! take an address: `str2sa_range()`.
//!
//! This only parses. What needs the system (environment, name resolution,
//! inherited descriptors) is asked of an [`AddrEnv`].

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bitflags::bitflags;

use crate::env::env_expand;
use crate::ip::{format_ip, parse_ipv4, parse_ipv6};
use crate::number::strtol;

bitflags! {
    /// What the statement accepts (`PA_O_*`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct AddrOpts: u32 {
        /// Host names are resolved now.
        const RESOLVE = 0x001;
        const PORT_OK = 0x002;
        const PORT_MAND = 0x004;
        const PORT_RANGE = 0x008;
        const PORT_OFS = 0x010;
        /// `fd@` names an inherited socket that is inspected.
        const SOCKET_FD = 0x020;
        /// `fd@` names any inherited descriptor.
        const RAW_FD = 0x040;
        const DGRAM = 0x080;
        const STREAM = 0x100;
        const XPRT = 0x200;
        /// The protocol must be able to connect.
        const CONNECT = 0x400;
        const DEFAULT_DGRAM = 0x800;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpFamily {
    V4,
    V6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SockType {
    Stream,
    Dgram,
}

/// A socket address of any of the families HAProxy knows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Address {
    /// A host name that was not resolved, with the family asked for.
    Unresolved(Option<IpFamily>),
    V4(Ipv4Addr),
    V6(Ipv6Addr),
    /// A path, with the prefix applied.
    Unix(Vec<u8>),
    /// Abstract namespace, padded to the full length when bound.
    Abns(Vec<u8>),
    /// Abstract namespace, the name's length being part of the address.
    Abnsz(Vec<u8>),
    /// An inherited descriptor that was not looked at.
    Fd(i32),
    /// A socket pair end that receives connections.
    Sockpair(i32),
    /// Reverse HTTP.
    Rhttp,
}

impl Address {
    /// The number C's messages give the address family.
    fn family_number(&self) -> u32 {
        const AF_MAX: u32 = 46;
        match self {
            Self::Unresolved(None) => 0,
            Self::Unix(_) => 1,
            Self::V4(_) | Self::Unresolved(Some(IpFamily::V4)) => 2,
            Self::V6(_) | Self::Unresolved(Some(IpFamily::V6)) => 10,
            Self::Fd(_) => AF_MAX + 1,
            Self::Sockpair(_) => AF_MAX + 2,
            Self::Rhttp => AF_MAX + 3,
            Self::Abns(_) => AF_MAX + 4,
            Self::Abnsz(_) => AF_MAX + 5,
        }
    }

    pub fn ip(&self) -> Option<IpAddr> {
        match *self {
            Self::V4(a) => Some(IpAddr::V4(a)),
            Self::V6(a) => Some(IpAddr::V6(a)),
            _ => None,
        }
    }

    /// `sa2str()`: with a port, `addr:port`, or `addr:+port` when the port is
    /// relative to the incoming one.
    pub fn to_text(&self, port: Option<i32>, relative: bool) -> Option<Vec<u8>> {
        let ip = match self {
            Self::Unix(path) => return Some(path.clone()),
            Self::Abns(name) | Self::Abnsz(name) => {
                return Some([b"abns@", name.as_slice()].concat());
            }
            Self::Sockpair(fd) => return Some(format!("sockpair@{fd}").into_bytes()),
            _ => format_ip(self.ip()?),
        };
        Some(
            match port {
                None => ip,
                Some(port) if relative => format!("{ip}:{port:+}"),
                Some(port) => format!("{ip}:{port}"),
            }
            .into_bytes(),
        )
    }
}

/// The protocol an address is served or reached with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Tcp4,
    Tcp6,
    Mptcp4,
    Mptcp6,
    Udp4,
    Udp6,
    Quic4,
    Quic6,
    UnixStream,
    UnixDgram,
    AbnsStream,
    AbnsDgram,
    AbnszStream,
    AbnszDgram,
    Sockpair,
    Rhttp,
}

impl Protocol {
    /// `protocol_lookup()`. `alt` selects MPTCP for streams and plain UDP, as
    /// opposed to QUIC, for datagrams.
    fn lookup(addr: &Address, sock: SockType, alt: bool) -> Option<Self> {
        use SockType::{Dgram, Stream};
        Some(match (addr.family_number(), sock, alt) {
            (2, Stream, false) => Self::Tcp4,
            (10, Stream, false) => Self::Tcp6,
            (2, Stream, true) => Self::Mptcp4,
            (10, Stream, true) => Self::Mptcp6,
            (2, Dgram, true) => Self::Udp4,
            (10, Dgram, true) => Self::Udp6,
            (2, Dgram, false) => Self::Quic4,
            (10, Dgram, false) => Self::Quic6,
            _ => match (addr, sock, alt) {
                (Address::Unix(_), Stream, false) => Self::UnixStream,
                (Address::Unix(_), Dgram, true) => Self::UnixDgram,
                (Address::Abns(_), Stream, false) => Self::AbnsStream,
                (Address::Abns(_), Dgram, true) => Self::AbnsDgram,
                (Address::Abnsz(_), Stream, false) => Self::AbnszStream,
                (Address::Abnsz(_), Dgram, true) => Self::AbnszDgram,
                (Address::Sockpair(_), Stream, false) => Self::Sockpair,
                (Address::Rhttp, Stream, false) => Self::Rhttp,
                _ => return None,
            },
        })
    }

    fn can_connect(self) -> bool {
        !matches!(
            self,
            Self::Udp4
                | Self::Udp6
                | Self::UnixDgram
                | Self::AbnsDgram
                | Self::AbnszDgram
                | Self::Rhttp
        )
    }
}

/// What is known about an inherited socket.
#[derive(Debug, Clone)]
pub struct SocketInfo {
    /// Its local address.
    pub address: Address,
    pub port: u16,
    /// Whether it is a stream socket, `None` if it cannot be told.
    pub stream: Option<bool>,
}

/// The parts of address parsing that need the system.
pub trait AddrEnv {
    fn var(&self, name: &[u8]) -> Option<Vec<u8>>;

    /// Looks up a host name that has passed the syntax check. `family` is what
    /// the prefix asked for; an answer of another family is an error.
    fn resolve(&self, name: &[u8], family: Option<IpFamily>) -> Option<IpAddr>;

    /// Inspects descriptor `fd`. The error is the system's message.
    fn socket(&self, fd: i32) -> Result<SocketInfo, String>;
}

/// What the statement being parsed wants.
#[derive(Debug, Clone, Copy, Default)]
pub struct AddrRequest<'a> {
    pub opts: AddrOpts,
    /// The protocol is looked up, and there must be one.
    pub want_protocol: bool,
    /// The caller can resolve a host name later.
    pub want_fqdn: bool,
    /// Prefix of UNIX socket paths (`unix-bind prefix`).
    pub path_prefix: Option<&'a [u8]>,
    /// `expose-experimental-directives` is set.
    pub experimental: bool,
}

/// A parsed address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedAddr {
    pub address: Address,
    /// The single port, the first of a range, or the offset.
    pub port: i32,
    /// `low != high` tells ranges and offsets apart from a single port.
    pub port_low: i32,
    pub port_high: i32,
    pub fd: Option<i32>,
    /// The host name, when the address was not numeric.
    pub fqdn: Option<Vec<u8>>,
    pub sock_type: SockType,
    /// What the data goes through: a stream for QUIC on datagrams.
    pub transport: SockType,
    /// A prefix chose the socket type.
    pub explicit_type: bool,
    pub alt: bool,
    pub protocol: Option<Protocol>,
    /// An experimental syntax was used: the caller marks the process tainted.
    pub used_experimental: bool,
}

struct Prefix {
    text: &'static [u8],
    family: Family,
    /// Socket type and transport the prefix imposes.
    types: Option<Types>,
    mptcp: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum Family {
    Unspec,
    V4,
    V6,
    Unix,
    Abns,
    Abnsz,
    Fd,
    Sockpair,
    Rhttp,
}

impl Family {
    fn ip(self) -> Option<IpFamily> {
        match self {
            Self::V4 => Some(IpFamily::V4),
            Self::V6 => Some(IpFamily::V6),
            _ => None,
        }
    }
}

const STREAM: Types = (SockType::Stream, SockType::Stream);
const DGRAM: Types = (SockType::Dgram, SockType::Dgram);
const QUIC: Types = (SockType::Dgram, SockType::Stream);

const fn prefix(text: &'static [u8], family: Family, types: Option<Types>) -> Prefix {
    Prefix {
        text,
        family,
        types,
        mptcp: false,
    }
}

const fn mptcp(text: &'static [u8], family: Family) -> Prefix {
    Prefix {
        text,
        family,
        types: Some(STREAM),
        mptcp: true,
    }
}

/// Socket type and transport.
type Types = (SockType, SockType);

const TYPE_PREFIXES: [(&[u8], Types); 3] =
    [(b"stream+", STREAM), (b"dgram+", DGRAM), (b"quic+", QUIC)];

const PREFIXES: [Prefix; 21] = [
    prefix(b"unix@", Family::Unix, None),
    prefix(b"uxdg@", Family::Unix, Some(DGRAM)),
    prefix(b"uxst@", Family::Unix, Some(STREAM)),
    prefix(b"abns@", Family::Abns, None),
    // C compares only "abnsz", then skips the sixth byte whatever it is.
    prefix(b"abnsz", Family::Abnsz, None),
    prefix(b"ip@", Family::Unspec, None),
    prefix(b"ipv4@", Family::V4, None),
    prefix(b"ipv6@", Family::V6, None),
    prefix(b"tcp4@", Family::V4, Some(STREAM)),
    mptcp(b"mptcp4@", Family::V4),
    prefix(b"udp4@", Family::V4, Some(DGRAM)),
    prefix(b"tcp6@", Family::V6, Some(STREAM)),
    mptcp(b"mptcp6@", Family::V6),
    prefix(b"udp6@", Family::V6, Some(DGRAM)),
    prefix(b"tcp@", Family::Unspec, Some(STREAM)),
    mptcp(b"mptcp@", Family::Unspec),
    prefix(b"udp@", Family::Unspec, Some(DGRAM)),
    prefix(b"quic4@", Family::V4, Some(QUIC)),
    prefix(b"quic6@", Family::V6, Some(QUIC)),
    prefix(b"fd@", Family::Fd, None),
    prefix(b"sockpair@", Family::Sockpair, None),
];

/// Longest `sun_path` with its terminating zero left out.
const MAX_PATH: isize = 107;

fn msg(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

/// `resolv_hostname_validation()`: labels of letters, digits, `-` and `_`.
pub fn valid_hostname(name: &[u8]) -> bool {
    name.len() <= 255
        && name.split(|&c| c == b'.').all(|label| {
            label.len() <= 63
                && label
                    .iter()
                    .all(|&c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        })
}

/// Looks a host name up, preferably in the given family.
pub type Lookup<'a> = &'a dyn Fn(&[u8], Option<IpFamily>) -> Option<IpAddr>;

/// `str2ip2()`: a numeric address, or a resolved name if `resolve` is given.
/// An empty name or `*` is the unspecified address.
pub fn parse_ip(
    text: &[u8],
    family: Option<IpFamily>,
    resolve: Option<Lookup<'_>>,
) -> Option<IpAddr> {
    let mut text = text;
    if text.first() == Some(&b'[') {
        if text.len() < 4 || text.len() >= 48 || text.last() != Some(&b']') {
            return None;
        }
        text = &text[1..text.len() - 1];
    }
    let fits = |ip: IpAddr| match family {
        None => true,
        Some(IpFamily::V4) => ip.is_ipv4(),
        Some(IpFamily::V6) => ip.is_ipv6(),
    };
    if text == b"::" {
        let any = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
        return fits(any).then_some(any);
    }
    if text.is_empty() || text == b"*" {
        return Some(match family {
            Some(IpFamily::V6) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            _ => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        });
    }
    if family != Some(IpFamily::V4)
        && let Some(v6) = parse_ipv6(text)
    {
        return Some(IpAddr::V6(v6));
    }
    if family != Some(IpFamily::V6)
        && let Some(v4) = parse_ipv4(text)
    {
        return Some(IpAddr::V4(v4));
    }
    let resolve = resolve?;
    if !valid_hostname(text) {
        return None;
    }
    resolve(text, family).filter(|&ip| fits(ip))
}

/// `strtol()` of a whole port or descriptor number, truncated to `int` as C
/// does. The error is the first byte that is not part of it.
fn number(text: &[u8]) -> Result<i32, u8> {
    let (value, used) = strtol(text, 10);
    match text.get(used) {
        Some(&c) => Err(c),
        None => Ok(value as i32),
    }
}

fn descriptor(text: &[u8], input: &[u8]) -> Result<i32, Vec<u8>> {
    match number(text) {
        Ok(fd) if !text.is_empty() && fd >= 0 => Ok(fd),
        _ => Err(msg(&[
            b"file descriptor '",
            text,
            b"' is not a valid integer in '",
            input,
            b"'",
        ])),
    }
}

fn unusable(fd: i32, error: &str) -> Vec<u8> {
    format!("cannot use file descriptor '{fd}' : {error}.").into_bytes()
}

struct Ports {
    port: i32,
    low: i32,
    high: i32,
}

/// Parses what follows the last colon.
fn ports(text: &[u8], opts: AddrOpts, input: &[u8]) -> Result<Ports, Vec<u8>> {
    let not_permitted =
        |what: &str| msg(&[what.as_bytes(), b" not permitted here in '", input, b"'"]);
    let bad_char = |c: u8, port: &[u8]| {
        msg(&[
            b"invalid character '",
            &[c],
            b"' in port number '",
            port,
            b"' in '",
            input,
            b"'",
        ])
    };
    let missing = || msg(&[b"missing port specification in '", input, b"'"]);
    let value = |port: &[u8]| number(port).map_err(|c| bad_char(c, port));
    let mut out = Ports {
        port: 0,
        low: 0,
        high: 0,
    };
    match text.first() {
        Some(c) if c.is_ascii_digit() => {
            let (low, high) = match text.iter().position(|&c| c == b'-') {
                Some(dash) => {
                    if !opts.contains(AddrOpts::PORT_RANGE) {
                        return Err(not_permitted("port range"));
                    }
                    (&text[..dash], &text[dash + 1..])
                }
                None => (text, text),
            };
            out.low = value(low)?;
            out.high = value(high)?;
            let min = i32::from(opts.contains(AddrOpts::PORT_MAND));
            for (port, text) in [(out.low, low), (out.high, high)] {
                if port < min || port > 65535 {
                    return Err(msg(&[b"invalid port '", text, b"'"]));
                }
            }
            if out.low > out.high {
                return Err(format!("invalid port range '{}-{}'", out.low, out.high).into_bytes());
            }
            out.port = out.low;
        }
        Some(&sign @ (b'-' | b'+')) => {
            if !opts.contains(AddrOpts::PORT_OFS) {
                return Err(not_permitted("port offset"));
            }
            let offset = value(&text[1..])?;
            if sign == b'-' {
                out.low = offset;
                out.port = offset.wrapping_neg();
            } else {
                out.high = offset;
                out.port = offset;
            }
        }
        Some(&c) => return Err(bad_char(c, text)),
        None if opts.contains(AddrOpts::PORT_MAND) => return Err(missing()),
        None => {}
    }
    Ok(out)
}

/// `str2sa_range()`: parses `[type+][family@]address[:port[-port]]`. The error
/// is C's message.
pub fn parse_address(
    input: &[u8],
    request: &AddrRequest<'_>,
    env: &dyn AddrEnv,
) -> Result<ParsedAddr, Vec<u8>> {
    let opts = request.opts;
    let expanded = env_expand(input, |name| env.var(name));
    let mut text = expanded.as_slice();
    if text.is_empty() {
        return Err(msg(&[
            b"'",
            input,
            b"' resolves to an empty address (environment variable missing?)",
        ]));
    }

    let both = AddrOpts::STREAM | AddrOpts::DGRAM;
    let dgram = opts & both == AddrOpts::DGRAM
        || (opts & both == both && opts.contains(AddrOpts::DEFAULT_DGRAM));
    let (mut sock_type, mut transport) = match dgram {
        true => (SockType::Dgram, SockType::Dgram),
        false => (SockType::Stream, SockType::Stream),
    };
    let mut explicit_type = false;
    for (p, types) in TYPE_PREFIXES {
        if let Some(rest) = text.strip_prefix(p) {
            text = rest;
            (sock_type, transport) = types;
            explicit_type = true;
            break;
        }
    }

    let mut alt = false;
    let mut used_experimental = false;
    let family = if let Some(p) = PREFIXES.iter().find(|p| text.starts_with(p.text)) {
        let skip = if p.family == Family::Abnsz {
            6
        } else {
            p.text.len()
        };
        text = text.get(skip..).unwrap_or_default();
        if let Some(types) = p.types {
            (sock_type, transport) = types;
            explicit_type = true;
        }
        alt = p.mptcp;
        p.family
    } else if text.starts_with(b"rht") {
        // C: only the first three letters of "rhttp@" are compared.
        if !request.experimental {
            return Err(msg(&[
                b"Address '",
                text,
                b"' is experimental, must be allowed via a global 'expose-experimental-directives'",
            ]));
        }
        used_experimental = true;
        text = text.get(4..).unwrap_or_default();
        Family::Rhttp
    } else if text.first() == Some(&b'/') {
        Family::Unix
    } else {
        Family::Unspec
    };

    let mut fd = None;
    let mut fqdn = None;
    let mut port = Ports {
        port: 0,
        low: 0,
        high: 0,
    };
    let address = match family {
        Family::Sockpair => {
            let new_fd = descriptor(text, input)?;
            env.socket(new_fd).map_err(|e| unusable(new_fd, &e))?;
            fd = Some(new_fd);
            Address::Sockpair(new_fd)
        }
        Family::Fd => {
            let new_fd = descriptor(text, input)?;
            fd = Some(new_fd);
            if opts.contains(AddrOpts::SOCKET_FD) {
                let info = env.socket(new_fd).map_err(|e| unusable(new_fd, &e))?;
                if info.stream != Some(sock_type == SockType::Stream) {
                    return Err(format!(
                        "socket on file descriptor '{new_fd}' is of the wrong type."
                    )
                    .into_bytes());
                }
                let p = match info.address {
                    Address::V4(_) | Address::V6(_) => i32::from(info.port),
                    _ => 0,
                };
                port = Ports {
                    port: p,
                    low: p,
                    high: p,
                };
                info.address
            } else if opts.contains(AddrOpts::RAW_FD) {
                Address::Fd(new_fd)
            } else {
                return Err(msg(&[
                    b"a file descriptor is not acceptable here in '",
                    input,
                    b"'",
                ]));
            }
        }
        Family::Unix | Family::Abns | Family::Abnsz => {
            let prefix = match request.path_prefix {
                Some(prefix) if family == Family::Unix => prefix,
                _ => b"",
            };
            // Room for the suffixes used while binding: ".<pid>.<bak|tmp>".
            let max = match family {
                Family::Unix => MAX_PATH - (prefix.len() as isize + 1 + 5 + 1 + 3),
                _ => MAX_PATH,
            };
            if text.len() as isize > max {
                return Err(msg(&[
                    b"socket path '",
                    input,
                    format!("' too long (max {max})").as_bytes(),
                ]));
            }
            match family {
                Family::Unix => Address::Unix([prefix, text].concat()),
                Family::Abns => Address::Abns(text.to_vec()),
                _ => Address::Abnsz(text.to_vec()),
            }
        }
        Family::Rhttp => Address::Rhttp,
        Family::Unspec | Family::V4 | Family::V6 => {
            let colon = text
                .iter()
                .rposition(|&c| c == b']' || c == b':')
                .filter(|&i| text[i] == b':');
            let host = match colon {
                Some(colon) => {
                    if !opts.contains(AddrOpts::PORT_OK) {
                        return Err(msg(&[
                            b"port specification not permitted here in '",
                            input,
                            b"'",
                        ]));
                    }
                    port = ports(&text[colon + 1..], opts, input)?;
                    &text[..colon]
                }
                None => {
                    if opts.contains(AddrOpts::PORT_MAND) {
                        return Err(msg(&[b"missing port specification in '", input, b"'"]));
                    }
                    text
                }
            };
            let wanted = family.ip();
            let mut ip = parse_ip(host, wanted, None);
            if ip.is_none() {
                let resolve = opts.contains(AddrOpts::RESOLVE);
                let lookup = |name: &[u8], family| env.resolve(name, family);
                if resolve {
                    ip = parse_ip(host, wanted, Some(&lookup));
                }
                if (!resolve && !request.want_fqdn) || (resolve && ip.is_none()) {
                    return Err(msg(&[b"invalid address: '", host, b"' in '", input, b"'"]));
                }
                if request.want_fqdn {
                    fqdn = Some(host.to_vec());
                }
            }
            match ip {
                Some(IpAddr::V4(a)) => Address::V4(a),
                Some(IpAddr::V6(a)) => Address::V6(a),
                None => Address::Unresolved(wanted),
            }
        }
    };

    if transport == SockType::Stream && !opts.contains(AddrOpts::STREAM) {
        return Err(msg(&[
            b"stream-type address not acceptable in '",
            input,
            b"'",
        ]));
    }
    if transport == SockType::Dgram && !opts.contains(AddrOpts::DGRAM) {
        return Err(msg(&[
            b"dgram-type address not acceptable in '",
            input,
            b"'",
        ]));
    }

    let mut protocol = None;
    if request.want_protocol || opts.contains(AddrOpts::CONNECT) {
        // Datagrams default to the alternate protocol, plain UDP.
        alt = alt || transport == SockType::Dgram;
        protocol = Protocol::lookup(&address, sock_type, alt);
        if protocol.is_none() && fqdn.is_none() && !matches!(address, Address::Fd(_)) {
            let kind = |t| match t {
                SockType::Dgram => "datagram",
                SockType::Stream => "stream",
            };
            return Err(msg(&[
                format!(
                    "unsupported {} protocol for {} family {} address '",
                    kind(transport),
                    kind(sock_type),
                    address.family_number()
                )
                .as_bytes(),
                input,
                b"'",
            ]));
        }
        if opts.contains(AddrOpts::CONNECT) && protocol.is_some_and(|p| !p.can_connect()) {
            return Err(msg(&[
                format!(
                    "connect() not supported for this protocol family {} used by address '",
                    address.family_number()
                )
                .as_bytes(),
                input,
                b"'",
            ]));
        }
    }

    Ok(ParsedAddr {
        address,
        port: port.port,
        port_low: port.low,
        port_high: port.high,
        fd,
        fqdn,
        sock_type,
        transport,
        explicit_type,
        alt,
        protocol,
        used_experimental,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Env;

    impl AddrEnv for Env {
        fn var(&self, name: &[u8]) -> Option<Vec<u8>> {
            (name == b"PORT").then(|| b"81".to_vec())
        }

        fn resolve(&self, name: &[u8], _: Option<IpFamily>) -> Option<IpAddr> {
            (name == b"localhost").then_some(IpAddr::V4(Ipv4Addr::LOCALHOST))
        }

        fn socket(&self, _: i32) -> Result<SocketInfo, String> {
            Err("Bad file descriptor".into())
        }
    }

    const BIND: AddrOpts = AddrOpts::PORT_OK
        .union(AddrOpts::PORT_MAND)
        .union(AddrOpts::PORT_RANGE)
        .union(AddrOpts::SOCKET_FD)
        .union(AddrOpts::STREAM)
        .union(AddrOpts::DGRAM)
        .union(AddrOpts::XPRT)
        .union(AddrOpts::RESOLVE);

    fn parse(text: &str, opts: AddrOpts) -> Result<ParsedAddr, String> {
        let request = AddrRequest {
            opts,
            want_protocol: true,
            ..AddrRequest::default()
        };
        parse_address(text.as_bytes(), &request, &Env)
            .map_err(|m| String::from_utf8_lossy(&m).into_owned())
    }

    #[test]
    fn inet() {
        let a = parse(":$PORT", BIND).unwrap();
        assert_eq!(a.address, Address::V4(Ipv4Addr::UNSPECIFIED));
        assert_eq!((a.port, a.port_low, a.port_high), (81, 81, 81));
        assert_eq!(a.protocol, Some(Protocol::Tcp4));
        let a = parse(":::1000-1002", BIND).unwrap();
        assert_eq!(a.address, Address::V6(Ipv6Addr::UNSPECIFIED));
        assert_eq!((a.port_low, a.port_high), (1000, 1002));
        let a = parse("quic4@[::]:443", BIND);
        assert_eq!(
            a.unwrap_err(),
            "invalid address: '[::]' in 'quic4@[::]:443'"
        );
        let a = parse("quic6@[::1]:443", BIND).unwrap();
        assert_eq!((a.protocol, a.alt), (Some(Protocol::Quic6), false));
        let a = parse("udp@localhost:53", BIND).unwrap();
        assert_eq!(a.protocol, Some(Protocol::Udp4));
        let a = parse("mptcp@[::1]:80", BIND).unwrap();
        assert_eq!(a.protocol, Some(Protocol::Mptcp6));
    }

    #[test]
    fn offsets_and_names() {
        let server = AddrOpts::PORT_OK
            | AddrOpts::PORT_OFS
            | AddrOpts::STREAM
            | AddrOpts::CONNECT
            | AddrOpts::XPRT;
        let request = AddrRequest {
            opts: server,
            want_protocol: true,
            want_fqdn: true,
            ..AddrRequest::default()
        };
        let a = parse_address(b"ipv4@nowhere:-2", &request, &Env).unwrap();
        assert_eq!(a.address, Address::Unresolved(Some(IpFamily::V4)));
        assert_eq!(a.fqdn.as_deref(), Some(&b"nowhere"[..]));
        assert_eq!((a.port, a.port_low, a.port_high), (-2, 2, 0));
        assert_eq!(a.protocol, Some(Protocol::Tcp4));
    }

    #[test]
    fn errors() {
        let e = |t: &str, o| parse(t, o).unwrap_err();
        assert_eq!(
            e("$NONE", BIND),
            "'$NONE' resolves to an empty address (environment variable missing?)"
        );
        assert_eq!(
            e("1.2.3.4", BIND),
            "missing port specification in '1.2.3.4'"
        );
        assert_eq!(e(":0", BIND), "invalid port '0'");
        assert_eq!(e(":2-1", BIND), "invalid port range '2-1'");
        assert_eq!(
            e(":8x", BIND),
            "invalid character 'x' in port number '8x' in ':8x'"
        );
        assert_eq!(e(":+1", BIND), "port offset not permitted here in ':+1'");
        assert_eq!(
            e("fd@x", BIND),
            "file descriptor 'x' is not a valid integer in 'fd@x'"
        );
        assert_eq!(
            e("fd@9", BIND),
            "cannot use file descriptor '9' : Bad file descriptor."
        );
        assert_eq!(
            e("udp@:1", AddrOpts::STREAM | AddrOpts::PORT_OK),
            "dgram-type address not acceptable in 'udp@:1'"
        );
        assert_eq!(
            e("quic+abns@x", BIND),
            "unsupported stream protocol for datagram family 50 address 'quic+abns@x'"
        );
        assert_eq!(
            e("uxdg@/x", AddrOpts::DGRAM | AddrOpts::CONNECT),
            "connect() not supported for this protocol family 1 used by address 'uxdg@/x'"
        );
        let long = "/".repeat(98);
        assert_eq!(
            e(&long, BIND),
            format!("socket path '{long}' too long (max 97)")
        );
    }

    #[test]
    fn unix_and_text() {
        let a = parse("abnsz!x", BIND).unwrap();
        assert_eq!(a.address, Address::Abnsz(b"x".to_vec()));
        let a = parse("abns@name", BIND).unwrap();
        assert_eq!(a.address, Address::Abns(b"name".to_vec()));
        assert_eq!(a.address.to_text(None, false).unwrap(), b"abns@name");
        let v4 = Address::V4(Ipv4Addr::LOCALHOST);
        assert_eq!(v4.to_text(Some(3), true).unwrap(), b"127.0.0.1:+3");
    }

    #[test]
    fn hostnames() {
        assert!(valid_hostname(b"a-b_c.d."));
        assert!(!valid_hostname(b"a:b"));
        assert!(!valid_hostname(&[b'a'; 64]));
    }
}
