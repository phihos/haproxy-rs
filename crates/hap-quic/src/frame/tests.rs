use super::*;
use crate::Side;
use crate::error::{FRAME_ENCODING_ERROR, PROTOCOL_VIOLATION};
use crate::packet::PacketType;

fn read(data: &[u8], packet: PacketType) -> Vec<Result<Frame<'_>, FrameError>> {
    Frames::new(data, packet, Side::Server, 10).collect()
}

fn close(code: u64) -> FrameError {
    FrameError::Close(ConnectionError::transport(code))
}

fn samples() -> Vec<Frame<'static>> {
    vec![
        Frame::Ping,
        Frame::ResetStream {
            id: 4,
            code: 0x1000,
            final_size: 1 << 40,
        },
        Frame::StopSending { id: 1, code: 2 },
        Frame::Crypto {
            offset: 70,
            data: b"hello",
        },
        Frame::Stream(Stream {
            id: 3,
            offset: 0,
            fin: true,
            with_length: true,
            data: b"abc",
        }),
        Frame::Stream(Stream {
            id: 3,
            offset: 5,
            fin: false,
            with_length: true,
            data: b"",
        }),
        Frame::MaxData { max: 1 },
        Frame::MaxStreamData { id: 1, max: 100 },
        Frame::MaxStreams {
            bidirectional: false,
            max: 7,
        },
        Frame::DataBlocked { limit: 9 },
        Frame::StreamDataBlocked { id: 9, limit: 9 },
        Frame::StreamsBlocked {
            bidirectional: true,
            limit: 3,
        },
        Frame::NewConnectionId(NewConnectionId {
            sequence: 1,
            retire_prior_to: 0,
            cid: Cid::random([5; 8]),
            reset_token: [6; 16],
        }),
        Frame::RetireConnectionId { sequence: 3 },
        Frame::PathChallenge([1; 8]),
        Frame::PathResponse([2; 8]),
        Frame::ConnectionClose {
            code: 0x0a,
            frame_type: 0,
            reason: b"why",
        },
        Frame::ConnectionCloseApp {
            code: 0x100,
            reason: b"",
        },
    ]
}

#[test]
fn frames_are_read_as_written() {
    for frame in samples() {
        let mut data = Vec::new();
        frame.write(&mut data);
        assert_eq!(data.len(), frame.len(), "{frame:?}");
        assert_eq!(read(&data, PacketType::OneRtt), [Ok(frame.clone())]);
        // Every cut is noticed.
        for length in 1..data.len() {
            let cut = read(&data[..length], PacketType::OneRtt);
            assert_eq!(cut, [Err(FrameError::Drop)], "{frame:?} {length}");
        }
    }
}

#[test]
fn what_closes_the_connection() {
    for packet in [PacketType::Initial, PacketType::OneRtt] {
        assert_eq!(read(&[], packet), [Err(close(PROTOCOL_VIOLATION))]);
        assert_eq!(read(&[0x1f], packet), [Err(close(FRAME_ENCODING_ERROR))]);
        assert_eq!(read(&[0x40], packet), [Err(close(FRAME_ENCODING_ERROR))]);
    }
    // HANDSHAKE_DONE and NEW_TOKEN from a client, STREAM in Initial.
    assert_eq!(
        read(&[0x1e], PacketType::OneRtt),
        [Err(close(PROTOCOL_VIOLATION))]
    );
    assert_eq!(
        read(&[7, 0], PacketType::OneRtt),
        [Err(close(PROTOCOL_VIOLATION))]
    );
    assert_eq!(
        read(&[8, 0], PacketType::Initial),
        [Err(close(PROTOCOL_VIOLATION))]
    );
    let done: Vec<_> = Frames::new(&[0x1e], PacketType::OneRtt, Side::Client, 0).collect();
    assert_eq!(done, [Ok(Frame::HandshakeDone)]);
    // Frames before the bad one are given.
    assert_eq!(
        read(&[0, 0, 1, 0x1f, 1], PacketType::Handshake),
        [
            Ok(Frame::Padding { length: 2 }),
            Ok(Frame::Ping),
            Err(close(FRAME_ENCODING_ERROR))
        ]
    );
    // The type of qmux is known and allowed nowhere.
    let mut qx = Vec::new();
    crate::varint::put(&mut qx, QX_TRANSPORT_PARAMETERS);
    assert_eq!(
        read(&qx, PacketType::OneRtt),
        [Err(close(PROTOCOL_VIOLATION))]
    );
}

#[test]
fn ack_ranges() {
    let data = [2, 10, 5, 2, 1, 0, 0, 1, 2];
    let frames = read(&data, PacketType::Initial);
    let [Ok(Frame::Ack(ack))] = frames.as_slice() else {
        panic!("{frames:?}");
    };
    assert_eq!(ack.ranges().collect::<Vec<_>>(), [9..=10, 7..=7, 2..=4]);
    assert_eq!(ack.delay_ms(3), 0);
    // Beyond the next packet number, below zero, a huge count.
    for data in [
        &[2, 11, 0, 0, 0][..],
        &[2, 3, 0, 0, 4],
        &[2, 3, 0, 1, 0, 2, 0],
        &[2, 3, 0, 1, 0, 0, 2],
        &[2, 3, 0, 0xc0, 1, 0, 0, 0, 0, 0, 0, 0, 0],
        &[3, 3, 0, 0, 0, 1, 1],
    ] {
        assert_eq!(read(data, PacketType::OneRtt), [Err(FrameError::Drop)]);
    }
    let mut again = Vec::new();
    Frame::Ack(*ack).write(&mut again);
    assert_eq!(again, data);
}

#[test]
fn cut_to_fit() {
    let data = [7; 100];
    let frame = Frame::Stream(Stream {
        id: 4,
        offset: 0,
        fin: true,
        with_length: true,
        data: &data,
    });
    assert_eq!(frame.fit(200), Some((104, 100)));
    assert_eq!(frame.fit(50), Some((50, 47)));
    assert_eq!(frame.fit(2), None);
    let (head, tail) = frame.split(47).unwrap();
    assert_eq!(head.len(), 50);
    assert_eq!(head.frame_type(), 0x0a);
    assert_eq!(tail.frame_type(), 0x0f);
    assert!(frame.split(100).is_none());
    assert!(Frame::Ping.fit(100).is_none());
}

#[test]
fn a_crypto_frame_keeps_both_parts_of_a_cut_at_eight_bytes() {
    let bytes = [7; 40];
    for length in 0..bytes.len() {
        let data = &bytes[..length];
        let frame = Frame::Crypto { offset: 100, data };
        for room in 0..=48 {
            let Some(take) = frame.part(room, length) else {
                continue;
            };
            assert!(take == length || take >= MIN_PART && length - take >= MIN_PART);
        }
    }
}
