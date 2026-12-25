use super::*;
use hap_tls::quic::{Keys, initial_keys};

fn keys(side: Side) -> Keys {
    initial_keys(Version::V1.tls(), &[1; 8], side)
}

fn client_initial(dcid: &Cid, scid: &Cid, pad: bool, frames: &[u8]) -> Vec<u8> {
    let keys = keys(Side::Client);
    let packet = Outgoing {
        head: Head::Long {
            packet_type: PacketType::Initial,
            version: Version::V1,
            dcid,
            scid,
            token: b"tok",
        },
        packet_number: 2,
        largest_acked: None,
    };
    let mut datagram = Vec::new();
    packet
        .write(&mut datagram, frames, pad, &mut &keys.local)
        .unwrap();
    datagram
}

const SERVER: Receiver = Receiver {
    side: Side::Server,
    early_data: false,
};

fn split(datagram: &[u8]) -> Vec<(usize, Result<Header<'_>, Discard>)> {
    let dcid = datagram_dcid(datagram).unwrap();
    Packets::new(datagram, dcid, SERVER).collect()
}

#[test]
fn a_packet_is_opened_as_built() {
    let dcid = Cid::new(&[1; 8]).unwrap();
    let scid = Cid::new(&[2; 5]).unwrap();
    for frames in [&[1u8][..], &[0; 1100], &[1; 70]] {
        let datagram = client_initial(&dcid, &scid, true, frames);
        assert_eq!(datagram.len(), 1200.max(frames.len() + 47));
        let packets = split(&datagram);
        let [(0, Ok(header))] = packets.as_slice() else {
            panic!("{packets:?}");
        };
        assert_eq!(
            (header.packet_type, header.dcid, header.scid, header.token),
            (PacketType::Initial, dcid, scid, &b"tok"[..])
        );
        let server = keys(Side::Server);
        let mut packet = header.bytes.to_vec();
        let open = unprotect(&mut packet, header.pn_offset, &*server.remote.header, None).unwrap();
        assert_eq!(open.packet_number, 2);
        let (head, body) = packet.split_at_mut(open.header_length);
        let text = server
            .remote
            .packet
            .decrypt_in_place(open.packet_number, head, body)
            .unwrap();
        assert_eq!(&text[..frames.len()], frames);
        assert!(text[frames.len()..].iter().all(|&b| b == 0));
    }
}

#[test]
fn what_is_dropped() {
    let dcid = Cid::new(&[1; 8]).unwrap();
    let small = client_initial(&dcid, &dcid, false, &[1]);
    assert_eq!(split(&small), [(0, Err(Discard::ShortInitial))]);
    // Zeros after the packet, another packet with another ID, a cut one.
    let mut datagram = client_initial(&dcid, &dcid, true, &[1]);
    let first = datagram.len();
    datagram.extend_from_slice(&[0; 10]);
    assert_eq!(split(&datagram)[1], (first, Err(Discard::Padding)));
    let mut two = client_initial(&dcid, &dcid, true, &[1]);
    let other = Cid::new(&[2; 8]).unwrap();
    two.extend(client_initial(&dcid, &dcid, false, &[1]));
    two.extend(client_initial(&other, &dcid, false, &[1]));
    two.extend(client_initial(&dcid, &dcid, false, &[1]));
    let packets = split(&two);
    // What follows a packet with another ID goes with it.
    assert_eq!(packets.len(), 3);
    assert!(packets[1].1.is_ok());
    assert_eq!(packets[2].1, Err(Discard::Invalid));
    for length in 0..datagram.len() {
        for (_, packet) in Packets::new(&datagram[..length], dcid, SERVER) {
            assert!(length >= first || packet == Err(Discard::Invalid));
        }
    }
    // An unknown version is answered, whatever follows the IDs.
    let mut unknown = two[..30].to_vec();
    unknown[1] = 0x1a;
    assert_eq!(
        split(&unknown),
        [(0, Err(Discard::UnknownVersion { dcid, scid: dcid }))]
    );
}

#[test]
fn packet_numbers() {
    // RFC 9000 A.2 and A.3.
    assert_eq!(packet_number_length(0xac_5c02, Some(0xab_e8b3)), 2);
    assert_eq!(packet_number_length(0xac_e8fe, Some(0xab_e8b3)), 3);
    assert_eq!(packet_number_length(0, None), 1);
    assert_eq!(packet_number_length(127, None), 2);
    assert_eq!(
        decode_packet_number(Some(0xa82f_30ea), 0x9b32, 16),
        0xa82f_9b32
    );
    assert_eq!(decode_packet_number(None, 0xff, 8), 0xff);
    assert_eq!(decode_packet_number(Some(255), 0, 8), 256);
}
