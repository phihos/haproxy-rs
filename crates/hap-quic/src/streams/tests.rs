//! Unit tests of the streams.

mod limits;
mod link;
mod released;
mod replay;

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use super::*;
use crate::frame::Frames;
use crate::packet::PacketType;

const BUFSIZE: u32 = 1024;

fn settings() -> Settings {
    Settings {
        small: 0,
        bufsize: BUFSIZE,
        max_frame_loss: 10,
        max_total_streams: 0,
        elasticity: None,
    }
}

/// Transport parameters with these limits of data: of the connection and of
/// each stream, and of bidirectional streams.
fn parameters(data: u64, stream: u64, bidi: u64) -> TransportParameters {
    TransportParameters {
        initial_max_data: data,
        initial_max_stream_data_bidi_local: stream,
        initial_max_stream_data_bidi_remote: stream,
        initial_max_stream_data_uni: stream,
        initial_max_streams_bidi: bidi,
        initial_max_streams_uni: 3,
        ..TransportParameters::default()
    }
}

/// A mux of `side` which announced `local` and was told `peer`.
fn mux(
    side: Side,
    local: &TransportParameters,
    peer: &TransportParameters,
    settings: Settings,
) -> Mux {
    let mut mux = Mux::new(side, local, settings);
    mux.peer_parameters(peer);
    mux.set_window(1 << 20);
    mux
}

fn frames(bytes: &[u8]) -> Vec<Frame<'_>> {
    if bytes.is_empty() {
        return Vec::new();
    }
    Frames::new(bytes, PacketType::OneRtt, Side::Client, 0)
        .map(|f| f.expect("a frame"))
        .collect()
}

/// All that one call of `fill` gives.
fn fill(mux: &mut Mux, room: usize) -> (Vec<u8>, Vec<Record>) {
    let mut bytes = Vec::new();
    let mut records = Vec::new();
    mux.fill(room, &mut bytes, &mut records);
    assert!(bytes.len() <= room);
    (bytes, records)
}

#[test]
fn elasticity_shares_streams_between_connections() {
    let committed = Arc::new(AtomicU32::new(0));
    let elasticity = Elasticity {
        percent: 200,
        thread_groups: 1,
        committed: committed.clone(),
        load: Arc::new(|| Load {
            hard_max_connections: 100,
            connections: 1,
        }),
    };
    // Nothing is committed: all 100 may be had.
    assert_eq!(elasticity.max_streams(100), 100);
    committed.store(100, Ordering::Relaxed);
    assert_eq!(elasticity.max_streams(100), 1);
    committed.store(60, Ordering::Relaxed);
    assert_eq!(elasticity.max_streams(100), 40);
    // Each connection which may still come is left one.
    committed.store(99, Ordering::Relaxed);
    assert_eq!(elasticity.max_streams(100), 2);
    assert_eq!(elasticity.max_streams(1), 1);

    let mut local = parameters(1000, 1000, 100);
    committed.store(60, Ordering::Relaxed);
    elasticity.cap(&mut local);
    assert_eq!(local.initial_max_streams_bidi, 40);
    let server = Mux::new(
        Side::Server,
        &local,
        Settings {
            elasticity: Some(elasticity.clone()),
            ..settings()
        },
    );
    assert_eq!(committed.load(Ordering::Relaxed), 60 + 39);
    drop(server);
    assert_eq!(committed.load(Ordering::Relaxed), 60);
}

#[test]
fn a_lost_frame_is_sent_again_without_what_was_acknowledged() {
    let limits = parameters(100_000, 10_000, 4);
    let mut client = mux(Side::Client, &limits, &limits, settings());
    let id = client.open(true).expect("a stream");
    assert_eq!(client.write(id, &[1; 300], true), 300);
    let (_, first) = fill(&mut client, 100);
    let (_, second) = fill(&mut client, 1000);
    assert!(!client.wants_to_send());
    assert!(client.lost(first[0].clone()));
    assert!(client.has_lost());
    // The second half is acknowledged: nothing of it is sent again.
    client.acked(second[0].clone());
    assert!(client.is_acked(&second[0]));
    let mut bytes = Vec::new();
    let mut records = Vec::new();
    client.fill_lost(1000, &mut bytes, &mut records);
    let [Frame::Stream(s)] = frames(&bytes)[..] else {
        panic!("one frame");
    };
    assert_eq!((s.offset, s.data.len() < 100, s.fin), (0, true, false));
    client.acked(records.remove(0));
    assert!(client.is_acked(&first[0]));
    assert!(!client.has_lost());
}

#[test]
fn a_probe_and_its_original_share_the_acknowledgement() {
    let limits = parameters(100_000, 10_000, 4);
    let mut client = mux(Side::Client, &limits, &limits, settings());
    let id = client.open(true).expect("a stream");
    client.write(id, b"hello", true);
    let (bytes, records) = fill(&mut client, 1000);
    let mut again = Vec::new();
    let mut copies = Vec::new();
    client.resend(&records[0], 1000, &mut again, &mut copies);
    assert_eq!(again, bytes);
    assert!(!client.is_acked(&records[0]));
    client.acked(copies.remove(0));
    assert!(client.is_acked(&records[0]));
    // Lost after all: nothing to do.
    assert!(client.lost(records[0].clone()));
    assert!(!client.has_lost());
}

#[test]
fn a_frame_lost_too_often_closes() {
    let limits = parameters(100_000, 10_000, 4);
    let mut client = mux(Side::Client, &limits, &limits, settings());
    let id = client.open(true).expect("a stream");
    client.write(id, b"hello", false);
    let (_, mut records) = fill(&mut client, 1000);
    for loss in 1..10 {
        assert!(client.lost(records.remove(0)), "{loss}");
        client.fill_lost(1000, &mut Vec::new(), &mut records);
    }
    assert!(!client.lost(records.remove(0)));
}

#[test]
fn the_part_which_a_split_sends_counts_no_loss() {
    let limits = parameters(100_000, 10_000, 4);
    let mut client = mux(Side::Client, &limits, &limits, settings());
    let id = client.open(true).expect("a stream");
    client.write(id, &[7; 300], false);
    let (_, mut records) = fill(&mut client, 1000);
    for _ in 0..8 {
        assert!(client.lost(records.remove(0)));
        client.fill_lost(1000, &mut Vec::new(), &mut records);
    }
    // The ninth loss, and no room for the whole of it any more.
    assert!(client.lost(records.remove(0)));
    let mut head = Vec::new();
    client.fill_lost(100, &mut Vec::new(), &mut head);
    let mut rest = Vec::new();
    client.fill_lost(1000, &mut Vec::new(), &mut rest);
    // What left first is a frame of its own, the rest is the one which was
    // lost nine times.
    assert!(client.lost(head.remove(0)));
    assert!(!client.lost(rest.remove(0)));
}

/// The data and the FINs of the STREAM frames of `bytes`, put together. A
/// frame which is not all of `length` bytes is a part of a cut.
fn parts_of(bytes: &[u8], length: usize, got: &mut [Option<u8>], fins: &mut Vec<u64>) {
    for frame in frames(bytes) {
        let Frame::Stream(s) = frame else {
            panic!("another frame");
        };
        let (from, count) = (s.offset as usize, s.data.len());
        assert!(
            count == length || count >= crate::frame::MIN_PART,
            "{count} of {length} at {from}"
        );
        for (at, &byte) in s.data.iter().enumerate() {
            assert!(got[from + at].replace(byte).is_none_or(|b| b == byte));
        }
        if s.fin {
            fins.push(s.offset + count as u64);
        }
    }
}

#[test]
fn a_cut_keeps_both_parts_at_eight_bytes() {
    let limits = parameters(100_000, 10_000, 4);
    for length in [1, 7, 8, 9, 15, 16, 17, 23, 30, 100, 300] {
        let body: Vec<u8> = (0..length).map(|i| (i * 7) as u8).collect();
        for room in 0..=40 {
            let mut client = mux(Side::Client, &limits, &limits, settings());
            let id = client.open(true).expect("a stream");
            assert_eq!(client.write(id, &body, true), length);
            // First sending, then all of it lost and sent again, each with
            // `room` and, for what that does not take, with a whole packet.
            let mut records = Vec::new();
            for lost in [false, true] {
                let mut got = vec![None; length];
                let mut fins = Vec::new();
                if lost {
                    for record in std::mem::take(&mut records) {
                        client.lost(record);
                    }
                }
                for size in [room, 1200] {
                    for turn in 0.. {
                        assert!(turn <= length + 1, "no end: {length} in {size}");
                        let mut bytes = Vec::new();
                        if lost {
                            client.fill_lost(size, &mut bytes, &mut records);
                        } else {
                            client.fill(size, &mut bytes, &mut records);
                        }
                        assert!(bytes.len() <= size);
                        if bytes.is_empty() {
                            break;
                        }
                        parts_of(&bytes, length, &mut got, &mut fins);
                    }
                    // A packet with real room makes progress.
                    if size >= 24 {
                        assert_eq!(got.iter().flatten().count(), length, "{length} in {size}");
                    }
                }
                let got: Vec<u8> = got.into_iter().flatten().collect();
                assert_eq!(got, body, "{length} in {room}, lost {lost}");
                assert_eq!(fins, [length as u64], "{length} in {room}, lost {lost}");
            }
        }
    }
}

#[test]
fn a_critical_stream_closes_the_connection() {
    let limits = parameters(100_000, 10_000, 4);
    for frame in [
        Frame::ResetStream {
            id: 2,
            code: 0,
            final_size: 0,
        },
        Frame::StopSending { id: 3, code: 0 },
    ] {
        let mut server = mux(Side::Server, &limits, &limits, settings());
        // The peer's control stream and ours.
        let data = Frame::Stream(crate::frame::Stream {
            id: 2,
            offset: 0,
            fin: false,
            with_length: true,
            data: b"x",
        });
        server.receive(&data).expect("accepted");
        assert_eq!(server.open(false), Ok(3));
        server.set_critical(2, 0x104);
        server.set_critical(3, 0x104);
        assert_eq!(
            server.receive(&frame),
            Err(Refused::Close(ConnectionError::application(0x104)))
        );
    }
}

#[test]
fn the_last_stream_of_a_connection_is_told() {
    let limits = parameters(100_000, 10_000, 2);
    let mut server = mux(
        Side::Server,
        &limits,
        &limits,
        Settings {
            max_total_streams: 2,
            ..settings()
        },
    );
    for (id, last) in [(0, false), (4, true)] {
        server
            .receive(&Frame::MaxStreamData { id, max: 1 })
            .expect("opens it");
        assert_eq!(server.attach(id), last);
    }
}

#[test]
fn heads_take_small_buffers_of_the_window() {
    let limits = parameters(100_000, 10_000, 8);
    let small = Settings {
        small: 100,
        ..settings()
    };
    let mut client = mux(Side::Client, &limits, &limits, small);
    client.set_window(u64::from(BUFSIZE));
    // Ten small buffers fit the window, one of `tune.bufsize` fills it.
    let ids: Vec<u64> = (0..3).filter_map(|_| client.open(true).ok()).collect();
    assert_eq!(ids.len(), 3);
    for &id in &ids {
        assert_eq!(client.write_head(id, &[1; 50], true), 50);
    }
    // A head which does not fit a small buffer takes a full one.
    let big = client.open(true).expect("a stream");
    assert_eq!(client.write_head(big, &[1; 500], false), 500);
    let blocked = client.open(true).expect("a stream");
    assert_eq!(client.write_head(blocked, &[1; 50], true), 0);
}

#[test]
fn a_body_is_framed_per_buffer() {
    let limits = parameters(100_000, 100_000, 4);
    let small = || Settings {
        small: 100,
        ..settings()
    };
    let mut client = mux(Side::Client, &limits, &limits, small());
    let mut server = mux(Side::Server, &limits, &limits, small());
    let id = client.open(true).expect("a stream");
    // A head whose length takes two bytes leaves two of its buffer unused.
    let mut head = vec![1, 0x40, 70];
    head.extend([7; 70]);
    assert_eq!(client.write_head(id, &head, false), 73);
    // What is left of it, less the room for the longest frame header.
    let taken = client.write_body(id, &[9; 500], true);
    assert_eq!(taken, 100 - 2 - 73 - 9);
    let (bytes, _) = fill(&mut client, 1000);
    for frame in frames(&bytes) {
        server.receive(&frame).expect("taken");
    }
    let (data, _) = server.read(id).expect("data");
    assert_eq!(data.len(), 73 + 2 + taken);
    assert_eq!(data[73..75], [0, taken as u8]);
}

#[test]
fn a_forwarded_body_has_lengths_of_eight_bytes() {
    let limits = parameters(100_000, 100_000, 4);
    let mut client = mux(Side::Client, &limits, &limits, settings());
    let mut server = mux(Side::Server, &limits, &limits, settings());
    let id = client.open(true).expect("a stream");
    assert_eq!(client.write_forwarded(id, &[9; 100], true), 100);
    let (bytes, _) = fill(&mut client, 1000);
    for frame in frames(&bytes) {
        server.receive(&frame).expect("taken");
    }
    let (data, _) = server.read(id).expect("data");
    assert_eq!(data[..9], [0, 0xc0, 0, 0, 0, 0, 0, 0, 100]);
    assert_eq!(data.len(), 109);
}

/// A server which asks for no more of a request is told of only while the
/// end of it is not sent: what `aborts_request()` of the proxy rests on.
#[test]
fn stop_sending_counts_until_the_fin_is_sent() {
    let limits = parameters(100_000, 10_000, 4);
    for sent in [false, true] {
        let mut client = mux(Side::Client, &limits, &limits, settings());
        let id = client.open(true).expect("a stream");
        assert_eq!(client.write(id, b"all of it", true), 9);
        if sent {
            fill(&mut client, 1000);
        }
        client
            .receive(&Frame::StopSending { id, code: 0x10c })
            .expect("taken");
        let mut told = false;
        while let Some(event) = client.poll_event() {
            told |= matches!(event, Event::StopSending { .. });
        }
        assert_eq!(told, !sent);
    }
}

#[test]
fn what_came_before_a_reset_can_still_be_read() {
    let limits = parameters(100_000, 10_000, 4);
    let mut client = mux(Side::Client, &limits, &limits, settings());
    let mut server = mux(Side::Server, &limits, &limits, settings());
    let id = client.open(true).expect("a stream");
    assert_eq!(client.write(id, b"head", false), 4);
    let (bytes, _) = fill(&mut client, 1000);
    for frame in frames(&bytes) {
        server.receive(&frame).expect("taken");
    }
    let reset = Frame::ResetStream {
        id,
        code: 0x10c,
        final_size: 4,
    };
    server.receive(&reset).expect("taken");
    assert_eq!(server.read(id), Some((&b"head"[..], false)));
    server.consume(id, 4);
    assert_eq!(server.read(id), Some((&[][..], false)));
}

#[test]
fn a_reset_behind_a_head_which_left_can_be_told_from_one_before_it() {
    let limits = parameters(100_000, 10_000, 4);
    let mut client = mux(Side::Client, &limits, &limits, settings());
    let id = client.open(true).expect("a stream");
    assert_eq!(client.write_head(id, b"head", false), 4);
    assert!(!client.has_left(id));
    fill(&mut client, 1000);
    assert!(client.has_left(id) && !client.pending(id));
    assert_eq!(client.write(id, b"body", false), 4);
    assert!(client.has_left(id) && client.pending(id));
    // The reset takes back what has not left.
    client.reset(id, 0x10c);
    assert!(!client.pending(id));
}
