//! The first datagram of the reference as a client, recorded by
//! `testdata/record_initial.py`.

use std::collections::BTreeMap;

use hap_tls::quic::initial_keys;

use crate::frame::{Frame, Frames};
use crate::packet::{PacketType, Packets, Receiver, datagram_dcid, unprotect};
use crate::transport_params::{LocalSettings, TransportParameters};
use crate::{Cid, Side, Version};

/// The extension of the ClientHello with the transport parameters.
fn quic_extension(hello: &[u8]) -> &[u8] {
    let number = |b: &[u8]| b.iter().fold(0, |n, &x| (n << 8) | usize::from(x));
    // The handshake header, version and random; then session ID, suites and
    // compression methods.
    let mut at = 4 + 2 + 32;
    at += 1 + number(&hello[at..at + 1]);
    at += 2 + number(&hello[at..at + 2]);
    at += 1 + number(&hello[at..at + 1]);
    at += 2;
    while number(&hello[at..at + 2]) != 0x39 {
        at += 4 + number(&hello[at + 2..at + 4]);
    }
    &hello[at + 4..at + 4 + number(&hello[at + 2..at + 4])]
}

#[test]
fn an_initial_packet_of_the_reference() {
    let text = include_str!("testdata/initial.txt").trim();
    let datagram: Vec<u8> = (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    let dcid = datagram_dcid(&datagram).unwrap();
    let receiver = Receiver {
        side: Side::Server,
        early_data: false,
    };
    let mut crypto = BTreeMap::new();
    let mut source = Cid::default();
    for (_, header) in Packets::new(&datagram, dcid, receiver) {
        let header = header.unwrap();
        assert_eq!(header.packet_type, PacketType::Initial);
        assert_eq!(header.version, Some(Version::V1));
        source = header.scid;
        let keys = initial_keys(Version::V1.tls(), &header.dcid, Side::Server);
        let mut packet = header.bytes.to_vec();
        let open = unprotect(&mut packet, header.pn_offset, &*keys.remote.header, None).unwrap();
        let (head, body) = packet.split_at_mut(open.header_length);
        let text = keys
            .remote
            .packet
            .decrypt_in_place(open.packet_number, head, body)
            .unwrap();
        for frame in Frames::new(text, header.packet_type, Side::Server, 0) {
            match frame.unwrap() {
                Frame::Crypto { offset, data } => drop(crypto.insert(offset, data.to_vec())),
                Frame::Padding { .. } | Frame::Ping => {}
                other => panic!("{other:?}"),
            }
        }
    }
    let hello: Vec<u8> = crypto.into_values().flatten().collect();
    let sent = quic_extension(&hello);
    let params = TransportParameters::decode(sent, Side::Client).unwrap();
    assert!(params.check(Side::Client));
    assert_eq!(params.initial_source_connection_id, Some(source));
    // The defaults of `tune.quic.be.*` and `tune.bufsize`.
    let settings = LocalSettings {
        bufsize: 16384,
        max_idle_timeout: 30000,
        max_concurrent_streams: 100,
        max_total_streams: 0,
        stream_rxbuf: 0,
        data_ratio: 90,
    };
    let ours = TransportParameters::local(&settings, Side::Client).for_backend(source);
    assert_eq!(ours.encode(Side::Client, Some(Version::V1)).unwrap(), sent);
}
