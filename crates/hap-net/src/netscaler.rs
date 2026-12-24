//! The NetScaler Client IP insertion header
//! (`conn_recv_netscaler_cip()`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::code::ErrorCode;
use crate::proxy::consume;
use crate::transport::Transport;

const TCP: u8 = 6;
/// All that C wants of the TCP header: the two ports.
const TCP_PORTS: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CipHeader {
    /// The bytes to take off the stream.
    pub len: usize,
    pub source: SocketAddr,
    pub destination: SocketAddr,
}

/// Why there is no header. See [`ErrorCode`] for the meanings.
pub type CipError = ErrorCode;

/// Parses the header at the start of `data`, all that has arrived, which must
/// begin with `magic`.
pub fn parse_netscaler_cip(data: &[u8], magic: u32) -> Result<CipHeader, CipError> {
    use ErrorCode::{CipBadMagic, CipBadProtocol, CipEmpty, CipTruncated};
    if data.is_empty() {
        return Err(CipEmpty);
    }
    if data.len() < 12 {
        return Err(CipTruncated);
    }
    let be32 = |at: usize| u32::from_be_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]]);
    let be16 = |at: usize| u16::from_be_bytes([data[at], data[at + 1]]);
    if be32(0) != magic {
        return Err(CipBadMagic);
    }
    let (start, len) = if data[8] & 0xd0 == 0x40 {
        // The legacy form starts its IP header here.
        (8, be32(4) as usize)
    } else if data[8] == 0 {
        (12, usize::from(be16(10)))
    } else {
        return Err(CipBadProtocol);
    };
    if data.len() < 20 || len > data.len() - start {
        return Err(CipTruncated);
    }
    let (source, destination, tcp) = match data[start] >> 4 {
        4 => {
            if data.len() < 40 || data.len() < len {
                return Err(CipTruncated);
            }
            let ip_len = usize::from(data[start] & 0x0f) * 4;
            if data[start + 9] != TCP || ip_len < 20 || len < ip_len + TCP_PORTS {
                return Err(CipBadProtocol);
            }
            let ip = |at: usize| IpAddr::from(Ipv4Addr::from(be32(start + at)));
            (ip(12), ip(16), start + ip_len)
        }
        6 => {
            if data.len() < 60 || data.len() < len {
                return Err(CipTruncated);
            }
            if data[start + 6] != TCP || len < 40 + TCP_PORTS {
                return Err(CipBadProtocol);
            }
            let ip = |at: usize| {
                let mut octets = [0; 16];
                octets.copy_from_slice(&data[start + at..start + at + 16]);
                IpAddr::from(Ipv6Addr::from(octets))
            };
            (ip(8), ip(24), start + 40)
        }
        _ => return Err(CipBadProtocol),
    };
    Ok(CipHeader {
        len: start + len,
        source: SocketAddr::new(source, be16(tcp)),
        destination: SocketAddr::new(destination, be16(tcp + 2)),
    })
}

/// Receives the header from a new connection and takes it off the stream.
pub async fn recv_netscaler_cip(
    transport: &mut Transport,
    bufsize: usize,
    magic: u32,
) -> Result<CipHeader, CipError> {
    let mut buf = vec![0; bufsize];
    let seen = transport
        .peek(&mut buf)
        .await
        .map_err(|_| ErrorCode::CipAbort)?;
    let header = parse_netscaler_cip(&buf[..seen], magic)?;
    consume(transport, &mut buf[..header.len])
        .await
        .map_err(|_| ErrorCode::CipAbort)?;
    Ok(header)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn standard_v4() -> Vec<u8> {
        let mut data = 0x1234_5678u32.to_be_bytes().to_vec();
        data.extend([0; 6]);
        data.extend(40u16.to_be_bytes());
        data.extend([0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0]);
        data.extend([10, 0, 0, 1, 10, 0, 0, 2]);
        data.extend([0, 100, 0, 200]);
        data.extend([0; 16]);
        data
    }

    #[test]
    fn standard_header() {
        let mut data = standard_v4();
        let header = parse_netscaler_cip(&data, 0x1234_5678).expect("header");
        assert_eq!(header.len, 52);
        assert_eq!(header.source, "10.0.0.1:100".parse().expect("address"));
        assert_eq!(header.destination, "10.0.0.2:200".parse().expect("address"));
        assert_eq!(parse_netscaler_cip(&data, 1), Err(ErrorCode::CipBadMagic));
        data.pop();
        assert_eq!(
            parse_netscaler_cip(&data, 0x1234_5678),
            Err(ErrorCode::CipTruncated)
        );
    }
}
