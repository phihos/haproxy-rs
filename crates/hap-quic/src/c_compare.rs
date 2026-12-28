//! The answers of C's own functions (`quic_rx.c`, `quic_tx.c`, `quic_frame.c`,
//! `quic_tp.c`, `quic_cid.c`, `quic_retry.c`, `quic_token.c`, `quic_ack.c`)
//! to the cases of `testdata/c_results.txt`, which `testdata/record.py` made
//! and describes. `HAP_QUIC_CASES=<file>` replays another file of that form.

use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};

use hap_tls::quic::{HeaderProtectionKey, initial_keys};

use crate::ack::AckRanges;
use crate::error::ConnectionError;
use crate::frame::{Frame, FrameError, Frames, qx_transport_parameters};
use crate::packet::Seal;
use crate::packet::{self, Discard, Head, Outgoing, PacketType, Packets, Receiver, datagram_dcid};
use crate::transport_params::{LocalSettings, TransportParameters};
use crate::{Cid, ClusterSecret, Side, Version, stateless, token};

fn unhex(text: &str) -> Vec<u8> {
    if text == "-" || text == "none" {
        return Vec::new();
    }
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "-".into();
    }
    bytes.iter().fold(String::new(), |mut s, b| {
        write!(s, "{b:02x}").unwrap();
        s
    })
}

fn number<T: std::str::FromStr>(text: &str) -> T
where
    T::Err: std::fmt::Debug,
{
    text.parse().unwrap()
}

fn cid(text: &str) -> Cid {
    Cid::new(&unhex(text)).unwrap()
}

fn array<const N: usize>(text: &str) -> [u8; N] {
    let mut out = [0; N];
    let bytes = unhex(text);
    let n = bytes.len().min(N);
    out[..n].copy_from_slice(&bytes[..n]);
    out
}

fn secret(text: &str) -> ClusterSecret {
    ClusterSecret::from_random(array(text))
}

fn address(ip: &str, port: &str) -> SocketAddr {
    SocketAddr::new(number::<IpAddr>(ip), number(port))
}

fn side(is_back: &str) -> Side {
    if is_back == "1" {
        Side::Client
    } else {
        Side::Server
    }
}

const TYPES: [PacketType; 5] = [
    PacketType::Initial,
    PacketType::ZeroRtt,
    PacketType::Handshake,
    PacketType::Retry,
    PacketType::OneRtt,
];

fn frame_line(frame: &Frame<'_>) -> String {
    // Whether a STREAM frame had an offset of 0 written out is not kept.
    let t = match frame {
        Frame::Stream(_) => frame.frame_type() & !crate::frame::STREAM_OFF,
        _ => frame.frame_type(),
    };
    let rest = match frame {
        Frame::Padding { length } => format!(" len={length}"),
        Frame::Ping | Frame::HandshakeDone => String::new(),
        Frame::Ack(ack) => {
            let mut s = format!(" {} {}", ack.largest, ack.delay);
            for r in ack.ranges() {
                write!(s, " {}-{}", r.start(), r.end()).unwrap();
            }
            s
        }
        Frame::ResetStream {
            id,
            code,
            final_size,
        } => format!(" {id} {code} {final_size}"),
        Frame::StopSending { id, code } => format!(" {id} {code}"),
        Frame::Crypto { offset, data } => format!(" {offset} {}", hex(data)),
        Frame::NewToken { token } => format!(" {}", hex(token)),
        Frame::Stream(s) => format!(" {} {} {}", s.id, s.offset, hex(s.data)),
        Frame::MaxData { max } | Frame::MaxStreams { max, .. } => format!(" {max}"),
        Frame::MaxStreamData { id, max } => format!(" {id} {max}"),
        Frame::DataBlocked { limit } | Frame::StreamsBlocked { limit, .. } => format!(" {limit}"),
        Frame::StreamDataBlocked { id, limit } => format!(" {id} {limit}"),
        Frame::NewConnectionId(n) => format!(
            " {} {} {} {}",
            n.sequence,
            n.retire_prior_to,
            hex(&n.cid),
            hex(&n.reset_token)
        ),
        Frame::RetireConnectionId { sequence } => format!(" {sequence}"),
        Frame::PathChallenge(data) | Frame::PathResponse(data) => format!(" {}", hex(data)),
        Frame::ConnectionClose {
            code,
            frame_type,
            reason,
        } => format!(
            " {code} {frame_type} {} {}",
            reason.len(),
            hex(&reason[..reason.len().min(64)])
        ),
        Frame::ConnectionCloseApp { code, reason } => format!(
            " {code} {} {}",
            reason.len(),
            hex(&reason[..reason.len().min(64)])
        ),
        Frame::QxTransportParameters(_) => String::new(),
    };
    format!("t={t}{rest}")
}

/// The frame built again, where the harness does it.
fn rebuilt(frame: &Frame<'_>) -> Option<String> {
    match frame {
        Frame::Ack(_) => return None,
        Frame::Crypto { offset, data } if offset + data.len() as u64 > 4096 => return None,
        Frame::NewToken { token } if token.len() > token::NEW_LENGTH => return None,
        Frame::ConnectionClose { reason, .. } | Frame::ConnectionCloseApp { reason, .. }
            if reason.len() > 64 =>
        {
            return None;
        }
        _ => {}
    }
    let mut out = Vec::new();
    frame.write(&mut out);
    assert_eq!(out.len(), frame.len(), "{frame:?}");
    let mut line = format!("b {}", hex(&out));
    if !matches!(
        frame,
        Frame::ConnectionCloseApp { .. } | Frame::Padding { .. } | Frame::Ping
    ) {
        write!(line, " {}", out.len()).unwrap();
    }
    Some(line)
}

fn frames(a: &[&str]) -> Vec<String> {
    let data = unhex(a[3]);
    let packet = TYPES[number::<usize>(a[0])];
    let mut lines = Vec::new();
    for frame in Frames::new(&data, packet, side(a[1]), number(a[2])) {
        match frame {
            Ok(frame) => {
                lines.push(frame_line(&frame));
                lines.extend(rebuilt(&frame));
            }
            Err(FrameError::Drop) => {
                lines.push("drop".into());
                return lines;
            }
            Err(FrameError::Close(error)) => {
                lines.push(format!("close {}", error.code));
                return lines;
            }
        }
    }
    lines.push("ok".into());
    lines
}

fn header(a: &[&str]) -> String {
    let data = unhex(a[5]);
    let datagram = vec![0; number(a[2])];
    let receiver = Receiver {
        side: side(a[0]),
        early_data: a[1] == "1",
    };
    let packets = Packets {
        datagram: &datagram,
        offset: usize::from(a[3] != "1"),
        dcid: cid(a[4]),
        receiver,
    };
    let (length, parsed) = packets.parse(&data);
    // A backend's counters are elsewhere, the harness does not show them.
    let result = |ret: i32, dropped: u8, short: u8| {
        if receiver.side == Side::Client {
            format!("ret={ret} len={length}")
        } else {
            format!("ret={ret} len={length} dropped={dropped} short={short}")
        }
    };
    match parsed {
        Err(Discard::Padding) => result(-1, 0, 0),
        Err(Discard::Invalid) => result(-1, 1, 0),
        Err(Discard::ShortInitial) => result(-1, 1, 1),
        Err(Discard::UnknownVersion { dcid, scid }) => {
            let answer = stateless::version_negotiation(0x2a, &dcid, &scid);
            format!("{} vn {}", result(-1, 0, 0), hex(&answer))
        }
        // The harness has a connection which already had its Retry.
        Ok(h) if h.packet_type == PacketType::Retry => result(-1, 0, 0),
        Ok(h) => {
            let kind = TYPES.iter().position(|&t| t == h.packet_type).unwrap();
            format!(
                "{} type={kind} ver={} dcid={} scid={} token={} pnoff={}",
                result(0, 0, 0),
                h.version.map_or(0, Version::wire),
                hex(&h.dcid),
                hex(&h.scid),
                hex(h.token),
                h.pn_offset
            )
        }
    }
}

fn dump_params(p: &TransportParameters, server_init: bool) -> String {
    let optional = |v: Option<&[u8]>| v.map_or("none".into(), hex);
    let token = p.stateless_reset_token.or(server_init.then_some([0; 16]));
    let preferred = p.preferred_address.map_or("none".into(), |a| {
        format!(
            "{}:{}:{}:{}:{}:{}",
            hex(&a.v4.ip().octets()),
            a.v4.port(),
            hex(&a.v6.ip().octets()),
            a.v6.port(),
            hex(&a.cid),
            hex(&a.reset_token)
        )
    });
    format!(
        "{} {} {} {} {} {} {} {} {} {} {} {} srt={} odcid={} iscid={} rscid={} pref={preferred} \
         chosen={} neg={}",
        p.max_idle_timeout,
        p.max_udp_payload_size,
        p.initial_max_data,
        p.initial_max_stream_data_bidi_local,
        p.initial_max_stream_data_bidi_remote,
        p.initial_max_stream_data_uni,
        p.initial_max_streams_bidi,
        p.initial_max_streams_uni,
        p.ack_delay_exponent,
        p.max_ack_delay,
        p.active_connection_id_limit,
        u8::from(p.disable_active_migration),
        optional(token.as_ref().map(|t| &t[..])),
        optional(p.original_destination_connection_id.as_deref()),
        optional(p.initial_source_connection_id.as_deref()),
        hex(&p.retry_source_connection_id),
        p.chosen_version,
        p.negotiated_version.map_or(0, Version::wire),
    )
}

/// The side of C's `server` argument: the one which sent the parameters.
fn sender(server: &str) -> Side {
    if server == "1" {
        Side::Server
    } else {
        Side::Client
    }
}

fn params_encode(a: &[&str]) -> String {
    let n = |i: usize| number::<u64>(a[i]);
    let params = TransportParameters {
        max_idle_timeout: n(2),
        max_udp_payload_size: n(3),
        initial_max_data: n(4),
        initial_max_stream_data_bidi_local: n(5),
        initial_max_stream_data_bidi_remote: n(6),
        initial_max_stream_data_uni: n(7),
        initial_max_streams_bidi: n(8),
        initial_max_streams_uni: n(9),
        ack_delay_exponent: n(10),
        max_ack_delay: n(11),
        active_connection_id_limit: n(12),
        disable_active_migration: a[13] == "1",
        stateless_reset_token: (a[14] != "none").then(|| array(a[14])),
        original_destination_connection_id: Some(cid(a[15])),
        initial_source_connection_id: Some(cid(a[16])),
        retry_source_connection_id: cid(a[17]),
        ..TransportParameters::default()
    };
    let chosen = usize::try_from(number::<i64>(a[1]))
        .ok()
        .map(|i| Version::ALL[i]);
    params
        .encode(sender(a[0]), chosen)
        .map_or("fail".into(), |data| hex(&data))
}

fn acks(a: &[&str]) -> String {
    let mut ranges = AckRanges::default();
    for op in &a[1..] {
        if let Some(range) = op.strip_prefix('i') {
            let (first, last) = range.split_once('-').unwrap();
            ranges.insert(number(first)..=number(last));
        } else {
            ranges.forget_up_to(number(&op[1..]));
        }
    }
    let mut line = String::new();
    for r in ranges.ranges() {
        write!(line, "{}-{} ", r.start(), r.end()).unwrap();
    }
    if !ranges.is_empty() {
        let mut frame = Vec::new();
        let delay = number(a[0]);
        ranges.write_frame(delay, &mut frame);
        write!(line, "{} {}", hex(&frame), ranges.frame_len(delay)).unwrap();
    }
    line
}

/// Leaves the payload as it is.
struct Zeros<'a>(&'a dyn HeaderProtectionKey);

impl Seal for Zeros<'_> {
    fn seal(&mut self, _: u64, _: &[u8], _: &mut [u8]) -> Option<[u8; 16]> {
        Some([0; 16])
    }

    fn header_key(&self) -> &dyn HeaderProtectionKey {
        self.0
    }
}

/// A packet built with a seal which leaves the payload as it is and a tag of
/// zeros, its header protection removed again.
fn build(a: &[&str]) -> String {
    let packet_type = TYPES[number::<usize>(a[0])];
    let version = Version::from_wire(number(a[1])).unwrap();
    let (dcid, scid) = (cid(a[3]), cid(a[4]));
    let token = unhex(a[5]);
    let head = if packet_type == PacketType::OneRtt {
        Head::Short {
            dcid: &dcid,
            spin: a[11] == "1",
            key_phase: a[10] == "1",
        }
    } else {
        Head::Long {
            packet_type,
            version,
            dcid: &dcid,
            scid: &scid,
            token: &token,
        }
    };
    let outgoing = Outgoing {
        head,
        packet_number: number(a[6]),
        largest_acked: u64::try_from(number::<i64>(a[7])).ok(),
    };
    let mut frames = Vec::new();
    let mut ranges = AckRanges::default();
    for f in &a[12..] {
        if let Some(range) = f.strip_prefix('a') {
            let (first, last) = range.split_once('-').unwrap();
            ranges.insert(number(first)..=number(last));
        }
    }
    // A probe carries no acknowledgement.
    if !a[12..].contains(&"P") {
        ranges.write_frame(0, &mut frames);
    }
    // The order of `qc_do_build_pkt()`: ACK, the frames, PING, the close.
    for f in &a[12..] {
        if let Some(max) = f.strip_prefix('m') {
            Frame::MaxData { max: number(max) }.write(&mut frames);
        } else if *f == "P" {
            Frame::Ping.write(&mut frames);
        } else if f.starts_with(['c', 'C']) {
            let error = ConnectionError {
                code: number(&f[1..]),
                application: f.starts_with('C'),
            };
            Frame::close(error, packet_type).write(&mut frames);
        }
    }
    let keys = initial_keys(Version::V1.tls(), &[0; 8], Side::Client);
    let before: usize = number(a[9]);
    let mut datagram = vec![0; before];
    let mut zeros = Zeros(&*keys.local.header);
    let length = outgoing
        .write(&mut datagram, &frames, a[8] == "1", &mut zeros)
        .unwrap();
    let packet = &mut datagram[before..];
    assert_eq!(packet.len(), length);
    // Where the number starts: after the header and the length field.
    let pn_offset = match head {
        Head::Short { .. } => 1 + dcid.len(),
        Head::Long { .. } => {
            let mut at = 7 + dcid.len() + scid.len();
            if packet_type == PacketType::Initial {
                at += crate::varint::size(token.len() as u64) + token.len();
            }
            at + (1 << (packet[at] >> 6))
        }
    };
    let sample: [u8; 16] = *packet[pn_offset + 4..].first_chunk().unwrap();
    let (first, rest) = packet.split_first_mut().unwrap();
    keys.local
        .header
        .decrypt_in_place(&sample, first, &mut rest[pn_offset - 1..][..4.min(length)])
        .unwrap();
    hex(&datagram[before..datagram.len() - 16])
}

fn qx(a: &[&str]) -> Vec<String> {
    let n = |i: usize| number::<u64>(a[i]);
    let params = TransportParameters {
        max_idle_timeout: n(0),
        initial_max_data: n(1),
        initial_max_stream_data_bidi_local: n(2),
        initial_max_stream_data_bidi_remote: n(3),
        initial_max_stream_data_uni: n(4),
        initial_max_streams_bidi: n(5),
        initial_max_streams_uni: n(6),
        ..TransportParameters::default()
    };
    let frame = Frame::QxTransportParameters(Box::new(params));
    let mut data = Vec::new();
    frame.write(&mut data);
    let mut rest = &data[..];
    assert_eq!(
        crate::varint::get(&mut rest),
        Some(crate::frame::QX_TRANSPORT_PARAMETERS)
    );
    let read = qx_transport_parameters(&mut rest).unwrap();
    assert!(rest.is_empty());
    vec![hex(&data), dump_params(&read, false)]
}

/// Our answer to `case`; `expected` gives the random bits which C's Retry
/// packets have.
fn answer(case: &str, expected: &[&str]) -> Vec<String> {
    let mut words = case.split_whitespace();
    let op = words.next().unwrap();
    let a: Vec<&str> = words.collect();
    let yes = |b: bool| if b { "yes" } else { "no" }.to_string();
    let line = match op {
        "F" => return frames(&a),
        "H" => header(&a),
        "D" => datagram_dcid(&unhex(a[0])).map_or("none".into(), |c| hex(&c)),
        "P" => packet::decode_packet_number(
            u64::try_from(number::<i64>(a[0])).ok(),
            number(a[1]),
            number(a[2]),
        )
        .to_string(),
        "L" => packet::packet_number_length(number(a[0]), u64::try_from(number::<i64>(a[1])).ok())
            .to_string(),
        "T" => match TransportParameters::decode(&unhex(a[1]), sender(a[0])) {
            None => "malformed".into(),
            Some(p) => format!(
                "check={} {}",
                u8::from(p.check(sender(a[0]))),
                dump_params(&p, false)
            ),
        },
        "E" => params_encode(&a),
        "I" => {
            let settings = LocalSettings {
                bufsize: number(a[1]),
                max_idle_timeout: number(a[2]),
                max_concurrent_streams: number(a[3]),
                max_total_streams: number(a[4]),
                stream_rxbuf: number(a[5]),
                data_ratio: number(a[6]),
            };
            let side = sender(a[0]);
            let params = TransportParameters::local(&settings, side);
            dump_params(&params, side == Side::Server)
        }
        "X" => return qx(&a),
        "C" => Cid::derive(&cid(a[0]), address(a[1], a[2]), &array(a[3]))
            .map_or("none".into(), |c| hex(&c)),
        "S" => hex(&secret(a[0]).stateless_reset_token(&unhex(a[1]))),
        "R" => hex(&token::retry_token(
            &secret(a[0]),
            Version::from_wire(number(a[1])).unwrap(),
            &cid(a[2]),
            &cid(a[3]),
            address(a[4], a[5]),
            number(a[6]),
            array(a[7]),
        )),
        "r" => token::check_retry_token(
            &secret(a[0]),
            &unhex(a[6]),
            Version::from_wire(number(a[1])).unwrap(),
            &cid(a[2]),
            address(a[3], a[4]),
            number(a[5]),
        )
        .map_or_else(|_| "no".into(), |c| format!("yes {}", hex(&c))),
        "N" => hex(&token::new_token(
            &secret(a[0]),
            number(a[1]),
            number(a[2]),
            array(a[3]),
        )),
        "n" => yes(token::check_new_token(
            &secret(a[0]),
            &unhex(a[3]),
            number(a[1]),
            number(a[2]),
        ).is_ok()),
        "Y" => {
            let random = unhex(a[7]);
            stateless::retry(
                &secret(a[0]),
                &stateless::Retry {
                    version: Version::from_wire(number(a[1])).unwrap(),
                    dcid: &cid(a[2]),
                    scid: &cid(a[3]),
                    client: address(a[4], a[5]),
                    now: number(a[6]),
                    new_scid: random[..8].try_into().unwrap(),
                    unused_bits: unhex(&expected[0][..2])[0],
                    salt: random[8..24].try_into().unwrap(),
                },
            )
            .map_or("-".into(), |p| hex(&p))
        }
        "Q" => {
            let packet = unhex(a[1]);
            let receiver = Receiver {
                side: Side::Client,
                early_data: false,
            };
            Packets::new(&packet, Cid::default(), receiver)
                .next()
                .and_then(|(_, h)| h.ok())
                .and_then(|h| stateless::retry_token(&h, &cid(a[0])).map(hex))
                .unwrap_or("no".into())
        }
        "V" => hex(&stateless::version_negotiation(
            unhex(a[0])[0],
            &cid(a[1]),
            &cid(a[2]),
        )),
        "Z" => stateless::stateless_reset(&secret(a[0]), number(a[1]), &cid(a[2]), &array(a[3]))
            .map_or("none".into(), |p| hex(&p)),
        "K" => acks(&a),
        "B" => build(&a),
        _ => panic!("case {case}"),
    };
    vec![line]
}

#[test]
fn the_answers_of_c() {
    let text = match std::env::var_os("HAP_QUIC_CASES") {
        Some(path) => std::fs::read_to_string(path).unwrap(),
        None => include_str!("testdata/c_results.txt").to_string(),
    };
    let mut wrong = std::collections::BTreeMap::new();
    let mut lines = text.lines();
    let mut cases = 0;
    while let Some(case) = lines.next() {
        let expected: Vec<&str> = lines.by_ref().take_while(|&l| l != ".").collect();
        let expected: Vec<&str> = expected.iter().map(|l| l.trim_end()).collect();
        let ours: Vec<String> = answer(case, &expected)
            .iter()
            .map(|l| l.trim_end().to_string())
            .collect();
        cases += 1;
        if ours != expected {
            let kind = case.split(' ').next().unwrap_or_default().to_string();
            let entry = wrong.entry(kind).or_insert((0, case.len(), String::new()));
            entry.0 += 1;
            if case.len() <= entry.1 || entry.2.is_empty() {
                entry.1 = case.len();
                entry.2 = format!("{case}\n  C    {expected:?}\n  ours {ours:?}");
            }
        }
    }
    let report: Vec<String> = wrong
        .values()
        .map(|(n, _, first)| format!("{n} like: {first}"))
        .collect();
    assert!(
        report.is_empty(),
        "of {cases} cases:\n{}",
        report.join("\n")
    );
    assert!(cases > 0);
}
