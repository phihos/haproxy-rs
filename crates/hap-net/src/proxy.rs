//! Receiving the PROXY protocol, versions 1 and 2 (`conn_recv_proxy()`).
//!
//! The header must be complete in the first look at the socket: a part of one
//! is an error, not a reason to wait.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use hap_core::hash::crc32c;
use hap_core::ip::parse_ipv6;
use hap_core::number::read_uint;
use tokio::io::AsyncReadExt;

use crate::code::ErrorCode;
use crate::transport::Transport;

pub(crate) const SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";
pub(crate) const HEADER_LEN: usize = 16;

pub(crate) mod tlv {
    pub const ALPN: u8 = 0x01;
    pub const AUTHORITY: u8 = 0x02;
    pub const CRC32C: u8 = 0x03;
    pub const UNIQUE_ID: u8 = 0x05;
    pub const SSL: u8 = 0x20;
    pub const SSL_VERSION: u8 = 0x21;
    pub const SSL_CN: u8 = 0x22;
    pub const SSL_CIPHER: u8 = 0x23;
    pub const SSL_SIG_ALG: u8 = 0x24;
    pub const SSL_KEY_ALG: u8 = 0x25;
    pub const NETNS: u8 = 0x30;
}

const AUTHORITY_MAX: usize = 255;
const UNIQUE_ID_MAX: usize = 128;
const VALUE_MAX: usize = 1024;

/// A type-length-value of a version 2 header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tlv {
    pub kind: u8,
    pub value: Vec<u8>,
}

/// What a header said.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProxyHeader {
    /// Its length: the bytes to take off the stream.
    pub len: usize,
    /// Source and destination, unless those of the connection stay.
    pub addresses: Option<(SocketAddr, SocketAddr)>,
    pub tlvs: Vec<Tlv>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ProxyError {
    #[error("closed before the header")]
    Empty,
    #[error("the connection failed")]
    Abort,
    #[error("truncated header")]
    Truncated,
    #[error("not a header")]
    NotHeader,
    #[error("invalid header")]
    BadHeader,
    #[error("unknown protocol")]
    BadProtocol,
    /// A TLV longer than 1024 bytes, for which C records no code.
    #[error("oversized value")]
    Oversized,
}

impl ProxyError {
    pub fn code(self) -> ErrorCode {
        match self {
            Self::Empty => ErrorCode::ProxyEmpty,
            Self::Abort => ErrorCode::ProxyAbort,
            Self::Truncated => ErrorCode::ProxyTruncated,
            Self::NotHeader => ErrorCode::ProxyNotHeader,
            Self::BadHeader => ErrorCode::ProxyBadHeader,
            Self::BadProtocol => ErrorCode::ProxyBadProtocol,
            Self::Oversized => ErrorCode::None,
        }
    }
}

/// Parses the header at the start of `data`, all that has arrived.
pub fn parse_proxy(data: &[u8]) -> Result<ProxyHeader, ProxyError> {
    if data.is_empty() {
        return Err(ProxyError::Empty);
    }
    if data.len() < 6 {
        return Err(ProxyError::Truncated);
    }
    match data.strip_prefix(b"PROXY ") {
        Some(line) => parse_v1(data.len(), line),
        None => parse_v2(data),
    }
}

/// `inetaddr_host_lim_ret()`: up to four numbers, of which the last three
/// digits count, added byte by byte with carries. Returns the value and the
/// bytes used.
fn loose_ipv4(text: &[u8]) -> (u32, usize) {
    let mut value = 0u32;
    let mut used = 0;
    for shift in [24, 16, 8, 0] {
        let rest = &text[used..];
        let digits = rest.iter().take_while(|c| c.is_ascii_digit()).count();
        let octet = rest[digits.saturating_sub(3)..digits]
            .iter()
            .fold(0u32, |v, c| v * 10 + u32::from(c - b'0'));
        value = value.wrapping_add(octet << shift);
        used += digits;
        if shift == 0 || text.get(used) != Some(&b'.') {
            break;
        }
        used += 1;
    }
    (value, used)
}

/// What follows `PROXY ` in a line of `total` bytes.
fn parse_v1(total: usize, line: &[u8]) -> Result<ProxyHeader, ProxyError> {
    use ProxyError::{BadHeader, BadProtocol, Truncated};
    if total < 9 {
        return Err(Truncated);
    }
    let header = |addresses, left: usize| {
        Ok(ProxyHeader {
            len: total - left,
            addresses,
            tlvs: Vec::new(),
        })
    };
    if let Some(mut rest) = line.strip_prefix(b"TCP4 ") {
        let mut fields = [0u32; 4];
        for (i, field) in fields.iter_mut().enumerate() {
            let (value, used) = if i < 2 {
                loose_ipv4(rest)
            } else {
                read_uint(rest)
            };
            *field = value;
            rest = &rest[used..];
            if i < 3 {
                match rest.split_first() {
                    None => return Err(Truncated),
                    Some((&b' ', after)) => rest = after,
                    Some(_) => return Err(BadHeader),
                }
            }
        }
        if rest.len() < 2 {
            return Err(Truncated);
        }
        let Some(left) = rest.strip_prefix(b"\r\n") else {
            return Err(BadHeader);
        };
        let [source, destination, source_port, destination_port] = fields;
        let socket = |ip: u32, port: u32| SocketAddr::new(Ipv4Addr::from(ip).into(), port as u16);
        header(
            Some((
                socket(source, source_port),
                socket(destination, destination_port),
            )),
            left.len(),
        )
    } else if let Some(rest) = line.strip_prefix(b"TCP6 ") {
        parse_v1_ipv6(total, rest)
    } else if let Some(left) = line.strip_prefix(b"UNKNOWN\r\n") {
        header(None, left.len())
    } else {
        Err(BadProtocol)
    }
}

/// What follows `PROXY TCP6 `: four space-separated fields up to the first CR.
fn parse_v1_ipv6(total: usize, rest: &[u8]) -> Result<ProxyHeader, ProxyError> {
    use ProxyError::{BadHeader, Truncated};
    let end = rest
        .iter()
        .position(|&c| c == b'\r')
        .filter(|&end| end + 1 < rest.len())
        .ok_or(Truncated)?;
    if rest[end + 1] != b'\n' {
        return Err(BadHeader);
    }
    let line = &rest[..end];
    // C turns every space and the CR into a terminating zero; the fields start
    // after the first three spaces.
    let mut starts = line
        .iter()
        .enumerate()
        .filter(|&(_, &c)| c == b' ')
        .map(|(i, _)| i + 1);
    let (Some(destination), Some(source_port), Some(destination_port)) =
        (starts.next(), starts.next(), starts.next())
    else {
        return Err(BadHeader);
    };
    let ends_at = |i: usize| matches!(line.get(i), None | Some(&b' ') | Some(&0));
    let port = |start: usize, limit: usize| {
        let (value, used) = read_uint(&line[start..limit.max(start)]);
        ends_at(start + used)
            .then_some(value as u16)
            .ok_or(BadHeader)
    };
    let source_port_value = port(source_port, destination_port - 1)?;
    let destination_port_value = port(destination_port, line.len())?;
    let address = |start: usize| {
        let field = line[start..]
            .split(|&c| c == b' ' || c == 0)
            .next()
            .unwrap_or_default();
        parse_ipv6(field).ok_or(BadHeader)
    };
    let source = address(0)?;
    let destination = address(destination)?;
    Ok(ProxyHeader {
        len: total - (rest.len() - end - 2),
        addresses: Some((
            SocketAddr::new(source.into(), source_port_value),
            SocketAddr::new(destination.into(), destination_port_value),
        )),
        tlvs: Vec::new(),
    })
}

fn be16(data: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([data[at], data[at + 1]])
}

fn parse_v2(data: &[u8]) -> Result<ProxyHeader, ProxyError> {
    use ProxyError::{BadHeader, NotHeader, Oversized, Truncated};
    if data.len() < HEADER_LEN {
        return Err(Truncated);
    }
    if &data[..12] != SIGNATURE || data[12] & 0xf0 != 0x20 {
        return Err(NotHeader);
    }
    let payload = usize::from(be16(data, 14));
    let total = HEADER_LEN + payload;
    if data.len() < total {
        return Err(Truncated);
    }
    let mut header = ProxyHeader {
        len: total,
        ..ProxyHeader::default()
    };
    // For a PROXY command of another family, C reads TLVs from the very start
    // of the header.
    let mut offset = 0;
    match data[12] & 0x0f {
        0x01 => match data[13] {
            0x11 => {
                if payload < 12 {
                    return Err(BadHeader);
                }
                let socket = |ip: usize, port: usize| {
                    let ip: [u8; 4] = [data[ip], data[ip + 1], data[ip + 2], data[ip + 3]];
                    SocketAddr::new(IpAddr::from(ip), be16(data, port))
                };
                header.addresses = Some((socket(16, 24), socket(20, 26)));
                offset = HEADER_LEN + 12;
            }
            0x21 => {
                if payload < 36 {
                    return Err(BadHeader);
                }
                let socket = |ip: usize, port: usize| {
                    let mut octets = [0; 16];
                    octets.copy_from_slice(&data[ip..ip + 16]);
                    SocketAddr::new(Ipv6Addr::from(octets).into(), be16(data, port))
                };
                header.addresses = Some((socket(16, 48), socket(32, 50)));
                offset = HEADER_LEN + 36;
            }
            _ => {}
        },
        0x00 => offset = HEADER_LEN,
        _ => return Err(BadHeader),
    }

    // A checksum TLV is zeroed before it is verified, and stays so.
    let mut bytes = data[..total].to_vec();
    while offset < total {
        if offset + 3 > total {
            return Err(BadHeader);
        }
        let kind = bytes[offset];
        let len = usize::from(be16(&bytes, offset + 1));
        let value = offset + 3..offset + 3 + len;
        offset = value.end;
        if offset > total {
            return Err(BadHeader);
        }
        match kind {
            tlv::CRC32C => {
                let Ok(expected) = <[u8; 4]>::try_from(&bytes[value.clone()]) else {
                    return Err(BadHeader);
                };
                bytes[value.clone()].fill(0);
                if crc32c(&bytes) != u32::from_be_bytes(expected) {
                    return Err(BadHeader);
                }
            }
            tlv::AUTHORITY if len > AUTHORITY_MAX => return Err(BadHeader),
            tlv::UNIQUE_ID if len > UNIQUE_ID_MAX => return Err(BadHeader),
            _ => {}
        }
        if len > VALUE_MAX {
            return Err(Oversized);
        }
        header.tlvs.push(Tlv {
            kind,
            value: bytes[value].to_vec(),
        });
    }
    Ok(header)
}

/// Receives the header from a new connection and takes it off the stream.
/// `bufsize` is how much is looked at (`tune.bufsize`).
pub async fn recv_proxy(
    transport: &mut Transport,
    bufsize: usize,
) -> Result<ProxyHeader, ProxyError> {
    let mut buf = vec![0; bufsize];
    let seen = transport
        .peek(&mut buf)
        .await
        .map_err(|_| ProxyError::Abort)?;
    let header = parse_proxy(&buf[..seen])?;
    consume(transport, &mut buf[..header.len])
        .await
        .map_err(|_| ProxyError::Abort)?;
    Ok(header)
}

/// Reads what was peeked at.
pub(crate) async fn consume(transport: &mut Transport, buf: &mut [u8]) -> io::Result<()> {
    transport.read_exact(buf).await.map(drop)
}

#[cfg(test)]
mod tests;
