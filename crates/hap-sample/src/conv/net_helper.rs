//! Converters over Ethernet, IP and TCP headers.
//! C: net_helper.c

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::args::{Arg, ArgType as A, Args, NONE, Spec};
use crate::context::Context;
use crate::registry::{Conv, new_conv as conv, spec};
use crate::sample::{Data, Sample, SmpType as T, flag};

const SINT_0: Spec = spec(0, &[A::Sint]);

#[rustfmt::skip]
pub(super) const TABLE: &[Conv] = &[
    conv("eth.data", NONE, None, T::Bin, T::Bin, eth_data),
    conv("eth.dst", NONE, None, T::Bin, T::Bin, eth_dst),
    conv("eth.hdr", NONE, None, T::Bin, T::Bin, eth_hdr),
    conv("eth.proto", NONE, None, T::Bin, T::Sint, eth_proto),
    conv("eth.src", NONE, None, T::Bin, T::Bin, eth_src),
    conv("eth.vlan", NONE, None, T::Bin, T::Sint, eth_vlan),
    conv("ip.data", NONE, None, T::Bin, T::Bin, ip_data),
    conv("ip.df", NONE, None, T::Bin, T::Sint, ip_df),
    conv("ip.dst", NONE, None, T::Bin, T::Addr, ip_dst),
    conv("ip.fp", SINT_0, None, T::Bin, T::Bin, ip_fp),
    conv("ip.hdr", NONE, None, T::Bin, T::Bin, ip_hdr),
    conv("ip.proto", NONE, None, T::Bin, T::Sint, ip_proto),
    conv("ip.src", NONE, None, T::Bin, T::Addr, ip_src),
    conv("ip.tos", NONE, None, T::Bin, T::Sint, ip_tos),
    conv("ip.ttl", NONE, None, T::Bin, T::Sint, ip_ttl),
    conv("ip.ver", NONE, None, T::Bin, T::Sint, ip_ver),
    conv("tcp.dst", NONE, None, T::Bin, T::Sint, tcp_dst),
    conv("tcp.flags", NONE, None, T::Bin, T::Sint, tcp_flags),
    conv("tcp.options.mss", NONE, None, T::Bin, T::Sint, tcp_mss),
    conv("tcp.options.sack", NONE, None, T::Bin, T::Sint, tcp_sack),
    conv("tcp.options.tsopt", NONE, None, T::Bin, T::Sint, tcp_tsopt),
    conv("tcp.options.tsval", NONE, None, T::Bin, T::Sint, tcp_tsval),
    conv("tcp.options.wscale", NONE, None, T::Bin, T::Sint, tcp_wscale),
    conv("tcp.options.wsopt", NONE, None, T::Bin, T::Sint, tcp_wsopt),
    conv("tcp.options_list", NONE, None, T::Bin, T::Bin, tcp_options_list),
    conv("tcp.seq", NONE, None, T::Bin, T::Sint, tcp_seq),
    conv("tcp.src", NONE, None, T::Bin, T::Sint, tcp_src),
    conv("tcp.win", NONE, None, T::Bin, T::Sint, tcp_win),
];

/// The two bytes at `at` in network order.
fn be16(data: &[u8], at: usize) -> Option<u16> {
    data.get(at..)?
        .first_chunk()
        .map(|&b| u16::from_be_bytes(b))
}

fn be32(data: &[u8], at: usize) -> Option<u32> {
    data.get(at..)?
        .first_chunk()
        .map(|&b| u32::from_be_bytes(b))
}

/// Gives an integer, which is not a constant.
fn number(smp: &mut Sample, value: Option<u32>) -> bool {
    let Some(value) = value else {
        return false;
    };
    smp.set_sint(value.into());
    smp.flags &= !flag::CONST;
    true
}

/// Keeps bytes `start..end` of the value, which keeps its type.
fn keep(smp: &mut Sample, range: Option<(usize, usize)>) -> bool {
    let (Some((start, end)), Some(bytes)) = (range, smp.data.bytes_mut()) else {
        return false;
    };
    bytes.truncate(end);
    bytes.drain(..start);
    true
}

/// Where the type of the frame is, which follows any VLAN tags, and the last
/// VLAN seen (0 for none).
fn ethertype(frame: &[u8]) -> Option<(usize, u16)> {
    let mut at = 12;
    let mut vlan = 0;
    loop {
        if be16(frame, at)? != 0x8100 {
            return Some((at, vlan));
        }
        vlan = be16(frame, at + 2)? & 0xfff;
        at += 4;
    }
}

fn eth_data(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let data = smp.data.bytes();
    let range = ethertype(data).map(|(at, _)| (at + 2, data.len()));
    keep(smp, range)
}

fn eth_dst(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let range = (smp.data.bytes().len() >= 6).then_some((0, 6));
    keep(smp, range)
}

fn eth_hdr(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let range = ethertype(smp.data.bytes()).map(|(at, _)| (0, at + 2));
    keep(smp, range)
}

fn eth_proto(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let data = smp.data.bytes();
    let proto = ethertype(data).and_then(|(at, _)| be16(data, at));
    number(smp, proto.map(u32::from))
}

fn eth_src(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let range = (smp.data.bytes().len() >= 12).then_some((6, 12));
    keep(smp, range)
}

fn eth_vlan(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let vlan = ethertype(smp.data.bytes()).map(|(_, vlan)| u32::from(vlan));
    number(smp, vlan.filter(|&v| v != 0))
}

/// The version of an IP header.
fn version(data: &[u8]) -> Option<u8> {
    data.first().map(|b| b >> 4)
}

/// The next header of an IPv6 packet that is TCP or UDP, and where it starts.
fn ipv6_next(data: &[u8]) -> Option<(u8, usize)> {
    if data.len() < 40 {
        return None;
    }
    let mut next = data[6];
    let mut len = 40;
    while next != 6 && next != 17 {
        let extension = data.get(len..)?.first_chunk::<2>()?;
        next = extension[0];
        len += usize::from(extension[1]) * 8 + 8;
    }
    (data.len() >= len).then_some((next, len))
}

/// The length of an IP header with its extensions (`ip_header_length`).
fn ip_header(data: &[u8]) -> Option<usize> {
    let len = match version(data)? {
        4 => usize::from(data[0] & 0xf) * 4,
        6 => ipv6_next(data)?.1,
        _ => return None,
    };
    (len != 0 && data.len() >= len).then_some(len)
}

fn ip_data(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let data = smp.data.bytes();
    let range = ip_header(data).map(|len| (len, data.len()));
    keep(smp, range)
}

fn ip_hdr(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let range = ip_header(smp.data.bytes()).map(|len| (0, len));
    keep(smp, range)
}

fn ip_df(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let data = smp.data.bytes();
    let df = match version(data) {
        Some(4) if data.len() >= 6 => Some(data.get(6).is_some_and(|b| b & 0x40 != 0)),
        Some(6) => Some(true),
        _ => None,
    };
    number(smp, df.map(u32::from))
}

/// The address of 4 or 16 bytes at `at4` or `at6`.
fn address(smp: &mut Sample, at4: usize, at6: usize) -> bool {
    let data = smp.data.bytes();
    let found = match version(data) {
        Some(4) if data.len() >= 20 => data[at4..]
            .first_chunk::<4>()
            .map(|&a| Data::Ipv4(Ipv4Addr::from(a))),
        Some(6) if data.len() >= 40 => data[at6..]
            .first_chunk::<16>()
            .map(|&a| Data::Ipv6(Ipv6Addr::from(a))),
        _ => None,
    };
    let Some(found) = found else {
        return false;
    };
    smp.data = found;
    smp.flags &= !flag::CONST;
    true
}

fn ip_src(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    address(smp, 12, 8)
}

fn ip_dst(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    address(smp, 16, 24)
}

fn ip_proto(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let data = smp.data.bytes();
    let proto = match version(data) {
        Some(4) => data.get(9).copied(),
        Some(6) => ipv6_next(data).map(|(next, _)| next),
        _ => None,
    };
    number(smp, proto.map(u32::from))
}

fn ip_tos(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let data = smp.data.bytes();
    let tos = match version(data) {
        Some(4) => data.get(1).copied(),
        Some(6) => be16(data, 0).map(|v| (v >> 4) as u8),
        _ => None,
    };
    number(smp, tos.map(u32::from))
}

fn ip_ttl(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let data = smp.data.bytes();
    let ttl = match version(data) {
        Some(4) if data.len() >= 20 => Some(data[8]),
        Some(6) if data.len() >= 40 => Some(data[7]),
        _ => None,
    };
    number(smp, ttl.map(u32::from))
}

fn ip_ver(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let ver = version(smp.data.bytes());
    number(smp, ver.map(u32::from))
}

/// The length of a TCP header that is all there (`tcp_fullhdr_length`).
fn tcp_header(data: &[u8]) -> Option<usize> {
    if data.len() < 20 {
        return None;
    }
    let len = usize::from(data[12] >> 4) * 4;
    (len >= 20 && data.len() >= len).then_some(len)
}

/// Where the option at `at` of the TCP header ends. Nothing for the end of the
/// list and for a length that cannot be walked.
fn option_end(header: &[u8], at: usize) -> Option<usize> {
    match header[at] {
        0 => None,
        1 => Some(at + 1),
        _ => header
            .get(at + 1)
            .filter(|&&len| len >= 2)
            .map(|&len| at + usize::from(len)),
    }
}

/// The first option of kind `wanted` (`tcp_fullhdr_find_opt`).
fn option(header: &[u8], wanted: u8) -> Option<usize> {
    let mut at = 20;
    while at < header.len() {
        let next = option_end(header, at)?;
        if header[at] == wanted && next <= header.len() {
            return Some(at);
        }
        at = next;
    }
    None
}

/// The TCP header of the sample.
fn header(smp: &Sample) -> Option<&[u8]> {
    let data = smp.data.bytes();
    tcp_header(data).map(|len| &data[..len])
}

/// The value of option `kind`, which is `len` bytes long, or 0. Nothing for a
/// header that is not all there.
fn option_value(smp: &mut Sample, kind: u8, len: usize) -> bool {
    let value = header(smp).map(|header| {
        option(header, kind)
            .filter(|&at| usize::from(header[at + 1]) == len)
            .map_or(0, |at| {
                header[at + 2..at + len]
                    .iter()
                    .fold(0, |v, &b| v << 8 | u32::from(b))
            })
    });
    number(smp, value)
}

fn option_there(smp: &mut Sample, kind: u8) -> bool {
    let there = header(smp).map(|header| u32::from(option(header, kind).is_some()));
    number(smp, there)
}

fn tcp_mss(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    option_value(smp, 2, 4)
}

fn tcp_wscale(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    option_value(smp, 3, 3)
}

fn tcp_wsopt(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    option_there(smp, 3)
}

fn tcp_sack(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    option_there(smp, 4)
}

fn tcp_tsopt(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    option_there(smp, 8)
}

/// The first of the two times of the option, 0 without it.
fn tcp_tsval(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let value = header(smp).map(|header| {
        option(header, 8)
            .filter(|&at| header[at + 1] == 10)
            .and_then(|at| be32(header, at + 2))
            .unwrap_or(0)
    });
    number(smp, value)
}

/// One byte for the kind of each option.
fn tcp_options_list(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let Some(header) = header(smp) else {
        return false;
    };
    let mut kinds = Vec::new();
    let mut at = 20;
    while at < header.len() && header[at] != 0 {
        kinds.push(header[at]);
        let Some(next) = option_end(header, at) else {
            break;
        };
        at = next;
    }
    if let Some(bytes) = smp.data.bytes_mut() {
        *bytes = kinds;
    }
    smp.flags &= !flag::CONST;
    true
}

/// A field of a header of at least 20 bytes, whole or not.
fn tcp_field(smp: &mut Sample, value: impl Fn(&[u8]) -> Option<u32>) -> bool {
    let data = smp.data.bytes();
    let value = value(data).filter(|_| data.len() >= 20);
    number(smp, value)
}

fn tcp_src(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    tcp_field(smp, |d| be16(d, 0).map(u32::from))
}

fn tcp_dst(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    tcp_field(smp, |d| be16(d, 2).map(u32::from))
}

fn tcp_seq(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    tcp_field(smp, |d| be32(d, 4))
}

fn tcp_flags(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    tcp_field(smp, |d| d.get(13).copied().map(u32::from))
}

fn tcp_win(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    tcp_field(smp, |d| be16(d, 14).map(u32::from))
}

/// `ip.fp`: a fingerprint of what the client's stack chose in an IP and a TCP
/// header. Bit 0 of the mode appends the TTL, bit 1 the kinds of the TCP
/// options, bit 2 the source address.
fn fingerprint(data: &[u8], mode: i64) -> Option<Vec<u8>> {
    // IPv6 has "don't fragment" implied
    let (tos, ttl, df, extensions, source, length) = match version(data)? {
        4 => {
            let len = usize::from(data[0] & 0xf) * 4;
            if data.len() < len {
                return None;
            }
            // a header too short for these fails below
            let at = |i: usize| data.get(i).copied().unwrap_or(0);
            (
                at(1),
                at(8),
                at(6) & 0x40 != 0,
                data[0] & 0xf != 5,
                data.get(12..16),
                be16(data, 2).unwrap_or(0),
            )
        }
        6 => {
            if data.len() < 40 {
                return None;
            }
            (
                (be16(data, 0)? >> 4) as u8,
                data[7],
                true,
                !matches!(data[6], 6 | 17),
                data.get(8..24),
                be16(data, 4)?.wrapping_add(40),
            )
        }
        _ => return None,
    };
    let v6 = version(data) == Some(6);
    let mut out = vec![0; 8];
    out[0] = tos;
    if mode & 1 != 0 {
        out.push(ttl);
    }
    let ttl_class = match ttl {
        0..=32 => 0,
        33..=64 => 1,
        65..=128 => 2,
        _ => 3,
    };
    let skip = ip_header(data).filter(|&len| len <= usize::from(length))?;
    let segment = &data[skip..];
    let mut payload = length - skip as u16;
    let len = tcp_header(segment).filter(|&len| len <= usize::from(payload))?;
    payload -= len as u16;
    let flags = segment[13];
    out[1] = u8::from(v6) << 7
        | u8::from(df) << 6
        | ttl_class << 4
        | u8::from(extensions) << 3
        | u8::from(payload > 0) << 2
        | flags >> 6;

    let header = &segment[..len];
    let (mut mss, mut scale, mut present) = (0, 0, 0u8);
    let mut at = 20;
    while at < len {
        let Some(next) = option_end(header, at).filter(|&next| next <= len) else {
            break;
        };
        let kind = header[at];
        if mode & 2 != 0 {
            out.push(kind);
        }
        if kind == 2 && at + 3 < len {
            mss = be16(header, at + 2)?;
        } else if kind == 3 && at + 2 < len {
            // 0 says there is none
            scale = header[at + 2].min(14) + 1;
        }
        if kind >= 2 {
            present |= 1 << if kind < 9 { kind - 2 } else { 7 };
        }
        at = next;
    }
    out[2] = (len << 2) as u8 | scale;
    out[3..5].copy_from_slice(&segment[14..16]);
    out[5..7].copy_from_slice(&mss.to_be_bytes());
    out[7] = present;
    if mode & 4 != 0 {
        out.extend_from_slice(source?);
    }
    Some(out)
}

fn ip_fp(args: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let mode = args.sint_at(0).unwrap_or(0);
    let Some(out) = fingerprint(smp.data.bytes(), mode) else {
        return false;
    };
    if let Some(bytes) = smp.data.bytes_mut() {
        *bytes = out;
    }
    smp.flags &= !flag::CONST;
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_with_options() {
        let mut tcp = vec![0u8; 24];
        tcp[12] = 0x60;
        tcp[20..].copy_from_slice(&[2, 4, 5, 0x78]);
        assert_eq!(option(&tcp, 2), Some(20));
        tcp[21] = 0x80;
        assert_eq!(option(&tcp, 2), None);
        let mut vlan = vec![0u8; 12];
        vlan.extend_from_slice(&[0x81, 0, 0x50, 0x64, 8, 0]);
        assert_eq!(ethertype(&vlan), Some((16, 100)));
        assert_eq!(ip_header(&[0x40; 20]), None);
    }
}
