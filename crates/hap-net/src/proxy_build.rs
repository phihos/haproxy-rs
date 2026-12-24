//! Building PROXY protocol headers (`make_proxy_line()`). `None` means the
//! header does not fit in `limit` bytes; C then fails the connection.

use std::net::{IpAddr, SocketAddr};

use hap_core::hash::crc32c;
use hap_core::ip::{format_ip, to_mapped6};

use crate::proxy::{HEADER_LEN, SIGNATURE, tlv};

/// The pair as one family: IPv6 if either is.
enum Pair {
    V4([u8; 4], [u8; 4]),
    V6([u8; 16], [u8; 16]),
}

fn pair(source: IpAddr, destination: IpAddr) -> Pair {
    let v6 = |ip| match ip {
        IpAddr::V4(v4) => to_mapped6(v4).octets(),
        IpAddr::V6(v6) => v6.octets(),
    };
    match (source, destination) {
        (IpAddr::V4(s), IpAddr::V4(d)) => Pair::V4(s.octets(), d.octets()),
        _ => Pair::V6(v6(source), v6(destination)),
    }
}

/// A version 1 line. `addresses` are those of the client's connection, `None`
/// if they are not both IP ones.
pub fn make_proxy_v1(addresses: Option<(SocketAddr, SocketAddr)>, limit: usize) -> Option<Vec<u8>> {
    let line = match addresses {
        None => "PROXY UNKNOWN\r\n".to_owned(),
        Some((source, destination)) => {
            let (protocol, from, to) = match pair(source.ip(), destination.ip()) {
                Pair::V4(s, d) => ("TCP4", IpAddr::from(s), IpAddr::from(d)),
                Pair::V6(s, d) => ("TCP6", IpAddr::from(s), IpAddr::from(d)),
            };
            format!(
                "PROXY {protocol} {} {} {} {}\r\n",
                format_ip(from),
                format_ip(to),
                source.port(),
                destination.port()
            )
        }
    };
    (line.len() < limit).then(|| line.into_bytes())
}

/// What the server side knows of the client's TLS session.
#[derive(Debug, Clone, Default)]
pub struct SslSession<'a> {
    /// The client presented a certificate in this session.
    pub cert_in_session: bool,
    /// And on this very connection.
    pub cert_in_connection: bool,
    /// The verification result, when there was a certificate.
    pub verify: u32,
    pub version: Option<&'a [u8]>,
    /// Each only when the server asks for it.
    pub cn: Option<&'a [u8]>,
    pub key_alg: Option<&'a [u8]>,
    pub sig_alg: Option<&'a [u8]>,
    pub cipher: Option<&'a [u8]>,
}

/// `send-proxy-v2-ssl`: sent also for a clear client.
#[derive(Debug, Clone, Default)]
pub struct SslTlv<'a> {
    pub session: Option<SslSession<'a>>,
}

/// What goes into a version 2 header, the TLVs in the order of the fields.
#[derive(Debug, Clone, Default)]
pub struct ProxyV2<'a> {
    /// `None` sends a `LOCAL` header: for connections of our own (unless
    /// `pp2-never-send-local`) and for addresses that are not IP ones.
    pub addresses: Option<(SocketAddr, SocketAddr)>,
    /// `set-proxy-v2-tlv-fmt`, evaluated; `None` for one without a format.
    /// Leave empty when there is no session.
    pub custom: &'a [(u8, Option<&'a [u8]>)],
    pub crc32c: bool,
    pub alpn: Option<&'a [u8]>,
    pub authority: Option<&'a [u8]>,
    pub unique_id: Option<&'a [u8]>,
    pub ssl: Option<SslTlv<'a>>,
    pub netns: Option<&'a [u8]>,
}

struct Builder {
    out: Vec<u8>,
    limit: usize,
}

impl Builder {
    fn room(&self) -> usize {
        self.limit - self.out.len()
    }

    /// `make_tlv()`: a value that does not fit is left out.
    fn tlv(&mut self, kind: u8, value: &[u8]) {
        // C passes the length as 16 bits.
        let value = &value[..usize::from(value.len() as u16)];
        if value.len() + 3 > self.room() {
            return;
        }
        self.out.push(kind);
        self.out.extend((value.len() as u16).to_be_bytes());
        self.out.extend_from_slice(value);
    }

    /// For the known TLVs there must be room for the head at least.
    fn known(&mut self, kind: u8, value: &[u8]) -> Option<()> {
        if self.room() < 3 {
            return None;
        }
        self.tlv(kind, value);
        Some(())
    }

    fn ssl(&mut self, ssl: &SslTlv<'_>) -> Option<()> {
        if self.room() < 8 {
            return None;
        }
        let start = self.out.len();
        self.out.extend([tlv::SSL, 0, 0, 0, 0, 0, 0, 0]);
        if let Some(session) = &ssl.session {
            let mut client = 0x01;
            if let Some(version) = session.version {
                self.tlv(tlv::SSL_VERSION, version);
            }
            if session.cert_in_session {
                client |= 0x04;
                self.out[start + 4..start + 8].copy_from_slice(&session.verify.to_be_bytes());
                if session.cert_in_connection {
                    client |= 0x02;
                }
            }
            self.out[start + 3] = client;
            for (kind, value) in [
                (tlv::SSL_CN, session.cn),
                (tlv::SSL_KEY_ALG, session.key_alg),
                (tlv::SSL_SIG_ALG, session.sig_alg),
                (tlv::SSL_CIPHER, session.cipher),
            ] {
                if let Some(value) = value {
                    self.tlv(kind, value);
                }
            }
        }
        let len = (self.out.len() - start - 3) as u16;
        self.out[start + 1..start + 3].copy_from_slice(&len.to_be_bytes());
        Some(())
    }
}

/// A version 2 header of at most `limit` bytes.
pub fn make_proxy_v2(header: &ProxyV2<'_>, limit: usize) -> Option<Vec<u8>> {
    let mut b = Builder {
        out: SIGNATURE.to_vec(),
        limit,
    };
    let fits = |len: usize| (len <= limit).then_some(());
    fits(HEADER_LEN)?;
    match header.addresses {
        None => b.out.extend([0x20, 0x00, 0, 0]),
        Some((source, destination)) => {
            match pair(source.ip(), destination.ip()) {
                Pair::V4(s, d) => {
                    fits(HEADER_LEN + 12)?;
                    b.out.extend([0x21, 0x11, 0, 0]);
                    b.out.extend(s);
                    b.out.extend(d);
                }
                Pair::V6(s, d) => {
                    fits(HEADER_LEN + 36)?;
                    b.out.extend([0x21, 0x21, 0, 0]);
                    b.out.extend(s);
                    b.out.extend(d);
                }
            }
            b.out.extend(source.port().to_be_bytes());
            b.out.extend(destination.port().to_be_bytes());
        }
    }
    for &(kind, value) in header.custom {
        match value {
            // An evaluated value needs room for its head at least.
            Some(value) => b.known(kind, value)?,
            None => b.tlv(kind, &[]),
        }
    }
    let mut checksum_at = None;
    if header.crc32c {
        // The whole TLV must fit.
        if b.room() < 7 {
            return None;
        }
        checksum_at = Some(b.out.len() + 3);
        b.tlv(tlv::CRC32C, &[0; 4]);
    }
    if let Some(alpn) = header.alpn {
        b.known(tlv::ALPN, alpn)?;
    }
    if let Some(authority) = header.authority {
        b.known(tlv::AUTHORITY, authority)?;
    }
    if let Some(id) = header.unique_id {
        b.known(tlv::UNIQUE_ID, id)?;
    }
    if let Some(ssl) = &header.ssl {
        b.ssl(ssl)?;
    }
    if let Some(netns) = header.netns {
        b.known(tlv::NETNS, netns)?;
    }
    let mut out = b.out;
    let len = (out.len() - HEADER_LEN) as u16;
    out[14..16].copy_from_slice(&len.to_be_bytes());
    if let Some(at) = checksum_at {
        let checksum = crc32c(&out).to_be_bytes();
        out[at..at + 4].copy_from_slice(&checksum);
    }
    Some(out)
}
