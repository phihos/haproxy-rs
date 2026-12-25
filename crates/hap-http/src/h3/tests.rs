//! What the recorded cases of `tests/h3.rs` do not show: how the parts are put
//! together by a caller, and input of any shape.

use super::*;
use crate::message::{Block, Message};

fn connection(client: bool) -> Connection {
    Connection::new(
        client,
        Settings {
            options: crate::h1::Options::default(),
            max_rewrite: 1024,
            relaxed: false,
        },
    )
}

fn frame(kind: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    hap_core::varint::put(&mut out, kind);
    hap_core::varint::put(&mut out, payload.len() as u64);
    out.extend_from_slice(payload);
    out
}

fn head() -> Vec<u8> {
    let mut section = qpack::Section::new(1000);
    assert!(section.prefix());
    assert!(section.method(crate::method::Method::Post, b"POST"));
    assert!(section.scheme(b"https"));
    assert!(section.path(b"/a"));
    assert!(section.authority(b"example.org"));
    assert!(section.header(b"x-one", b"1"));
    frame(frame_type::HEADERS, section.bytes())
}

/// Gives the bytes of a request stream as they come in, `step` at a time.
fn feed(h3: &mut Connection, data: &[u8], step: usize) -> (Vec<u8>, Vec<Outcome>, bool) {
    let counters = Counters::default();
    let (mut stream, reset) = h3.open(0);
    assert_eq!(reset, None);
    let mut msg = Message::new(16000);
    let mut pending = Vec::new();
    let mut outcomes = Vec::new();
    let mut body = Vec::new();
    let mut eom = false;
    let mut chunks = data.chunks(step).peekable();
    while let Some(chunk) = chunks.next() {
        pending.extend_from_slice(chunk);
        let fin = chunks.peek().is_none();
        loop {
            let got = h3.receive(&mut stream, &pending, fin, &mut msg, &counters);
            pending.drain(..got.consumed);
            match got.outcome {
                Outcome::More if got.consumed != 0 && !pending.is_empty() => {}
                Outcome::More => break,
                Outcome::Head => {
                    outcomes.push(got.outcome);
                    if pending.is_empty() {
                        break;
                    }
                }
                other => panic!("{other:?}"),
            }
        }
        eom |= msg.eom();
        for block in msg.blocks() {
            if let Block::Data(d) = block {
                body.extend_from_slice(d);
            }
        }
        if msg.blocks().any(|b| matches!(b, Block::Data(_))) {
            msg = Message::new(16000);
        }
    }
    assert!(pending.is_empty());
    (body, outcomes, eom)
}

#[test]
fn takes_a_request_cut_anywhere() {
    let mut data = head();
    data.extend(frame(0x21, b"ignored"));
    data.extend(frame(frame_type::DATA, b"hello "));
    data.extend(frame(frame_type::DATA, b"world"));
    for step in 1..=data.len() {
        let (body, outcomes, eom) = feed(&mut connection(false), &data, step);
        assert_eq!(body, b"hello world", "{step}");
        assert_eq!(outcomes, [Outcome::Head], "{step}");
        assert!(eom, "{step}");
    }
}

#[test]
fn waits_for_room() {
    let counters = Counters::default();
    let mut h3 = connection(false);
    let (mut stream, _) = h3.open(0);
    let mut data = head();
    data.extend(frame(frame_type::DATA, &[b'x'; 3000]));
    let mut msg = Message::new(2000);
    let got = h3.receive(&mut stream, &data, true, &mut msg, &counters);
    assert_eq!(got.outcome, Outcome::Head);
    let mut rest = data.split_off(got.consumed);
    let mut body = 0;
    let mut msg = Message::new(1000);
    while body < 3000 {
        let got = h3.receive(&mut stream, &rest, true, &mut msg, &counters);
        rest.drain(..got.consumed);
        for block in msg.blocks() {
            if let Block::Data(d) = block {
                body += d.len();
            }
        }
        match got.outcome {
            Outcome::Full => {
                assert!(!msg.eom());
                msg = Message::new(1000);
            }
            Outcome::More => assert!(msg.eom()),
            other => panic!("{other:?}"),
        }
    }
    assert!(rest.is_empty());
}

#[test]
fn starts_and_ends_a_connection() {
    let mut h3 = connection(false);
    assert_eq!(h3.start(2), Err(Code::H3_GENERAL_PROTOCOL_ERROR));
    let start = h3.start(3).expect("streams");
    assert_eq!(start[..2], [0, 4]);
    assert_eq!(h3.open(0).1, None);
    // identifier of the first request which is not taken
    assert_eq!(h3.goaway(), Some(vec![7, 1, 4]));
    assert_eq!(h3.open(4).1, Some(Code::H3_REQUEST_REJECTED));
}

#[test]
fn closes_one_side() {
    use LocalAction::{Finish, Reset};
    let cancelled = Reset(Code::H3_REQUEST_CANCELLED);
    assert_eq!(local_close(LocalClose::Normal { sent: true }), Finish);
    assert_eq!(local_close(LocalClose::Normal { sent: false }), cancelled);
    assert_eq!(local_close(LocalClose::Abort), cancelled);
    assert_eq!(
        local_close(LocalClose::KillConnection),
        LocalAction::ResetAndClose(Code::H3_EXCESSIVE_LOAD)
    );
    assert_eq!(
        local_close(LocalClose::Read),
        LocalAction::StopReading(Code::H3_REQUEST_CANCELLED)
    );
}

#[test]
fn writes_data_headers() {
    let mut out = Vec::new();
    data_header(&mut out, 5, false);
    assert_eq!(out, [0, 5]);
    out.clear();
    data_header(&mut out, 5, true);
    assert_eq!(out, [0, 0xc0, 0, 0, 0, 0, 0, 0, 5]);
}

#[test]
fn counts_errors() {
    let counters = Counters::default();
    counters.peer_error(Code::H3_NO_ERROR.0);
    counters.peer_error(Code::QPACK_DECOMPRESSION_FAILED.0);
    counters.peer_error(0x1234);
    let values = counters.values();
    assert_eq!(values.iter().sum::<u64>(), 2);
    assert_eq!(COLUMNS.len(), values.len());
    counters.clear();
    assert_eq!(counters.values(), [0; 27]);
}

/// Every kind of stream takes any bytes, without a panic and without more of
/// them than there are.
#[test]
fn takes_anything() {
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    let mut next = |n: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % n
    };
    let counters = Counters::default();
    for round in 0..3000 {
        let client = round % 2 == 0;
        let mut h3 = connection(client);
        for id in 0..4 {
            let id = id * 4 + [0, 2, 3][next(3) as usize];
            let (mut stream, _) = h3.open(id);
            let data: Vec<u8> = (0..next(60))
                .map(|_| match next(3) {
                    0 => next(8) as u8,
                    1 => [0x40, 0x80, 0xc0, 0xff, 0x21][next(5) as usize],
                    _ => next(256) as u8,
                })
                .collect();
            let mut msg = Message::new(200);
            let fin = next(2) == 0;
            let mut at = 0;
            for _ in 0..data.len() + 2 {
                let got = h3.receive(&mut stream, &data[at..], fin, &mut msg, &counters);
                at += got.consumed;
                assert!(at <= data.len());
                if got.consumed == 0 || matches!(got.outcome, Outcome::Close(_)) {
                    break;
                }
            }
        }
    }
}
