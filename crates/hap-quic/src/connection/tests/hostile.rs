//! A peer which has the keys and sends what it likes, and bytes from anyone.

use super::pair::{CLIENT, Pair, Setup, random};
use super::*;
use crate::frame::Frame;
use crate::packet::{Head, Outgoing, PacketType};
use crate::recovery::{Space, Time};

/// A packet of `from` with `payload` as its frames.
fn forge(
    from: &mut Connection<pair::TestStreams, pair::TestHost>,
    space: Space,
    packet_number: u64,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let (dcid, scid, version) = (from.dcid, from.scid, from.version());
    let head = match space {
        Space::Application => Head::Short {
            dcid: &dcid,
            spin: false,
            key_phase: false,
        },
        _ => Head::Long {
            packet_type: if space == Space::Initial {
                PacketType::Initial
            } else {
                PacketType::Handshake
            },
            version,
            dcid: &dcid,
            scid: &scid,
            token: &[],
        },
    };
    let outgoing = Outgoing {
        head,
        packet_number,
        largest_acked: None,
    };
    let mut datagram = Vec::new();
    let pad = space == Space::Initial;
    match space {
        Space::Application => outgoing.write(&mut datagram, payload, pad, from.one_rtt.as_mut()?),
        Space::Initial => outgoing.write(
            &mut datagram,
            payload,
            pad,
            &mut &from.initial.as_ref()?.local,
        ),
        Space::Handshake => outgoing.write(
            &mut datagram,
            payload,
            pad,
            &mut &from.handshake.as_ref()?.local,
        ),
    }
    .ok()?;
    Some(datagram)
}

/// Frames of every type with random fields, some cut off or out of range.
fn frames(seed: &mut u64, out: &mut Vec<u8>) {
    let mut bytes = [0; 64];
    random(seed, &mut bytes);
    for chunk in bytes.chunks(8).take(1 + usize::from(bytes[63] % 7)) {
        let kind = chunk[0] % 0x21;
        out.push(kind);
        for &b in &chunk[1..1 + usize::from(chunk[1] % 7)] {
            match b % 8 {
                0 => crate::varint::put(out, u64::from(b) << 40),
                1 => crate::varint::put(out, (1 << 62) - 1),
                2 => out.push(b),
                3 => crate::varint::put(out, 16_000),
                _ => out.push(b % 16),
            }
        }
    }
}

fn now(pair: &Pair) -> Time {
    Time {
        ms: pair.now,
        ns: u64::from(pair.now) * 1_000_000,
    }
}

#[test]
fn random_frames_under_the_right_keys() {
    let client_address = CLIENT.parse().expect("address");
    let server_address = "192.0.2.2:443".parse().expect("address");
    for seed in 1..400 {
        let mut pair = Pair::new(Setup::default());
        // Some stop in the middle of the handshake.
        pair.run(if seed % 3 == 0 { 7 } else { 300 });
        let mut state = seed * 7919 + 1;
        let time = now(&pair);
        for i in 0..50 {
            let mut payload = Vec::new();
            frames(&mut state, &mut payload);
            let space = Space::ALL[(seed as usize + i) % 3];
            let to_server = i % 2 == 0;
            let Some(mut server) = pair.server.take() else {
                break;
            };
            let number = 1000 + i as u64;
            if to_server {
                if let Some(d) = forge(&mut pair.client, space, number, &payload) {
                    server.receive(&d, client_address, time);
                }
            } else if let Some(d) = forge(&mut server, space, number, &payload) {
                pair.client.receive(&d, server_address, time);
            }
            for end in [&mut server, &mut pair.client] {
                for datagram in end.transmit(time, 8) {
                    assert!(datagram.len() <= 1252);
                }
                while end.poll_event().is_some() {}
                assert!(end.pending_bytes <= PENDING_LIMIT);
            }
            pair.server = Some(server);
        }
    }
}

#[test]
fn damaged_datagrams_at_every_stage() {
    let client_address = CLIENT.parse().expect("address");
    let server_address = "192.0.2.2:443".parse().expect("address");
    let mut recorded = Pair::new(Setup::default());
    recorded.client.streams().write(&[3; 4000]);
    recorded.run(500);
    let mut state = 99;
    for round in 0..300 {
        let mut pair = Pair::new(Setup::default());
        pair.run([0, 7, 12, 17, 500][round % 5]);
        let time = now(&pair);
        for i in 0..60 {
            let mut r = [0; 8];
            random(&mut state, &mut r);
            let (to_server, original) = &recorded.log[usize::from(r[0]) % recorded.log.len()];
            let mut datagram = original.clone();
            let at = usize::from(u16::from_be_bytes([r[1], r[2]])) % datagram.len();
            match r[3] % 5 {
                0 => datagram.truncate(at),
                1 => datagram[at] ^= r[4] | 1,
                2 => datagram.extend_from_slice(original),
                // The header, whose fields are not protected.
                3 => datagram[at % 40] = r[4],
                _ => datagram = datagram.split_off(at),
            }
            if *to_server {
                pair.deliver_to_server(&datagram, client_address);
            } else {
                pair.client.receive(&datagram, server_address, time);
            }
            if i % 7 == 0 {
                pair.client.transmit(time, 8);
                if let Some(server) = &mut pair.server {
                    server.transmit(time, 8);
                }
            }
        }
        // None of it has harmed the connection for good.
        pair.run(2_000);
    }
}

#[test]
fn crypto_in_crumbs_and_beyond_the_window() {
    let mut pair = Pair::new(Setup::default());
    pair.run(7);
    let client_address = CLIENT.parse().expect("address");
    let time = now(&pair);
    let mut server = pair.server.take().expect("accepted");
    // Every other byte from far off down to the start.
    let mut number = 100;
    for offset in (2000..14_000_u64).step_by(2) {
        let mut payload = Vec::new();
        Frame::Crypto { offset, data: &[0] }.write(&mut payload);
        let d = forge(&mut pair.client, Space::Handshake, number, &payload)
            .or_else(|| forge(&mut pair.client, Space::Initial, number, &payload))
            .expect("keys");
        number += 1;
        server.receive(&d, client_address, time);
    }
    assert_eq!(server.error(), ConnectionError::transport(0));
    let mut payload = Vec::new();
    Frame::Crypto {
        offset: 20_000,
        data: &[0],
    }
    .write(&mut payload);
    let d = forge(&mut pair.client, Space::Initial, number, &payload).expect("keys");
    server.receive(&d, client_address, time);
    assert_eq!(
        server.error(),
        ConnectionError::transport(crate::error::CRYPTO_BUFFER_EXCEEDED)
    );
}

#[test]
fn records_of_sent_packets_stay_bounded() {
    let client_address = CLIENT.parse().expect("address");
    // Where each space is in use.
    for (space, until) in [
        (Space::Initial, 7),
        (Space::Handshake, 12),
        (Space::Application, 500),
    ] {
        let mut pair = Pair::new(Setup::default());
        pair.run(until);
        let time = now(&pair);
        let mut server = pair.server.take().expect("accepted");
        let mut answers = 0;
        for i in 0..6000_u64 {
            // PING, and now and then an ACK of packet 0.
            let payload: &[u8] = if i % 500 == 499 {
                &[1, 2, 0, 0, 0, 0]
            } else {
                &[1]
            };
            let d = forge(&mut pair.client, space, 1000 + i, payload).expect("keys");
            server.receive(&d, client_address, time);
            answers += server.transmit(time, 8).len();
        }
        assert!(answers >= 2900, "{space:?} {answers}");
        let kept = server.recovery().sent_packets(space).count();
        assert!(kept < 1100, "{space:?} {kept}");
    }
}

#[test]
fn retiring_connection_ids() {
    let mut pair = Pair::new(Setup::default());
    pair.run(500);
    let client_address = CLIENT.parse().expect("address");
    let time = now(&pair);
    let mut server = pair.server.take().expect("accepted");
    let table = pair.table();
    // The ID the packet is sent to may not be retired; another one may, once.
    for (i, sequence) in [1, 1, 1].into_iter().enumerate() {
        let mut payload = Vec::new();
        Frame::RetireConnectionId { sequence }.write(&mut payload);
        let d = forge(
            &mut pair.client,
            Space::Application,
            100 + i as u64,
            &payload,
        )
        .expect("keys");
        server.receive(&d, client_address, time);
    }
    assert_eq!(table.borrow().retired.len(), 1);
    assert_eq!(table.borrow().issued.len(), 4);
    let mut payload = Vec::new();
    Frame::RetireConnectionId { sequence: 0 }.write(&mut payload);
    let d = forge(&mut pair.client, Space::Application, 200, &payload).expect("keys");
    server.receive(&d, client_address, time);
    assert_eq!(
        server.error(),
        ConnectionError::transport(crate::error::PROTOCOL_VIOLATION)
    );
}
