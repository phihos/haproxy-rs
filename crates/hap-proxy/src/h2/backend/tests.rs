//! A connection to a server without a socket. What is expected is what the
//! reference does with the same frames.

use hap_config::global::H2LogErrors;
use hap_http::h1::Options;
use hap_http::h2::{FrameHeader, flag, frame_type, setting, settings_frame};
use hap_http::message::{Block, Message};

use super::super::conn::{Config, Conn, ErrorCode, H2s, Phase, State as StreamState};
use super::super::demux::{Demux, Events, Parsing};
use super::State;
use super::handle::drain;
use crate::server::idle::Place;

fn config() -> Config {
    Config {
        bufsize: 16384,
        initial_window: 16384,
        streams: 100,
        frame_size: 16384,
        table_size: 4096,
        rx_buffers: 100,
        buffer_payload: 16384,
        glitches: 0,
        glitch_max_idle: 100,
        back: true,
        max_total_streams: 0,
        frames_at_once: 0,
        rst_at_once: 0,
        log: H2LogErrors::None,
        websocket: true,
    }
}

fn connection(max_reuse: i32) -> (Conn, Demux) {
    let config = config();
    let mut conn = Conn::new(config);
    let place = Place {
        backend: 0,
        server: 0,
    };
    conn.server = Some(Box::new(State::new(&config, max_reuse, place, None)));
    conn.preface_seen = true;
    conn.phase = Phase::Settings;
    (conn, Demux::new(Vec::new()))
}

/// A stream whose whole request has gone out.
fn request(conn: &mut Conn, sid: u32) {
    let stream = H2s::sent(conn.config.initial_window);
    conn.streams.insert(sid, Box::new(stream));
    conn.max_id = sid;
    conn.open += 1;
    conn.attached += 1;
}

fn frame(ft: u8, flags: u8, sid: u32, payload: &[u8]) -> Vec<u8> {
    let header = FrameHeader {
        len: payload.len() as u32,
        ft,
        flags,
        sid,
    };
    [header.to_bytes().as_slice(), payload].concat()
}

fn head(sid: u32, flags: u8, fields: &[(&str, &str)]) -> Vec<u8> {
    let mut block = Vec::new();
    for (name, value) in fields {
        block.push(0);
        for part in [name, value] {
            block.push(part.len() as u8);
            block.extend_from_slice(part.as_bytes());
        }
    }
    frame(frame_type::HEADERS, flags, sid, &block)
}

fn feed(conn: &mut Conn, demux: &mut Demux, bytes: &[u8]) {
    let parsing = Parsing {
        hardening: hap_http::h1::LiveHardening::default(),
        options: Options::default(),
        relaxed: false,
        max_rewrite: 1024,
        capacity: 16344,
    };
    // One byte at a time: nothing depends on how it is cut.
    for &byte in bytes {
        demux.buffer.push(byte);
        demux.run(conn, &parsing, false, &mut Events::default());
    }
}

#[test]
fn the_server_limits_the_streams() {
    let (mut conn, mut demux) = connection(-1);
    assert_eq!(conn.available(), 100);
    let two = settings_frame(&[(setting::MAX_CONCURRENT_STREAMS, 2)]);
    feed(&mut conn, &mut demux, &two);
    assert_eq!(conn.available(), 2);
    request(&mut conn, 1);
    assert_eq!(conn.available(), 1);
    // Never more than we would have open ourselves.
    let many = settings_frame(&[(setting::MAX_CONCURRENT_STREAMS, 1000)]);
    feed(&mut conn, &mut demux, &many);
    assert_eq!(conn.available(), 99);
}

#[test]
fn max_reuse_counts_the_streams_there_have_been() {
    let (mut conn, _) = connection(0);
    assert_eq!(conn.available(), 1);
    conn.server.as_mut().expect("server").stream_count = 1;
    assert_eq!(conn.available(), 0);
}

#[test]
fn goaway_ends_the_streams_the_server_has_not_taken() {
    let (mut conn, mut demux) = connection(-1);
    feed(&mut conn, &mut demux, &settings_frame(&[]));
    request(&mut conn, 1);
    request(&mut conn, 3);
    let payload = [1u32.to_be_bytes(), 0u32.to_be_bytes()].concat();
    feed(
        &mut conn,
        &mut demux,
        &frame(frame_type::GOAWAY, 0, 0, &payload),
    );
    assert_eq!(conn.streams[&1].state, StreamState::HalfClosedLocal);
    assert_eq!(conn.streams[&3].state, StreamState::Error);
    assert_eq!(conn.available(), 0);
}

#[test]
fn responses_go_to_their_streams() {
    let (mut conn, mut demux) = connection(-1);
    feed(&mut conn, &mut demux, &settings_frame(&[]));
    request(&mut conn, 1);
    request(&mut conn, 3);
    let ok = [(":status", "200"), ("content-length", "2")];
    let mut bytes = head(3, flag::END_HEADERS, &ok);
    bytes.extend(head(1, flag::END_HEADERS, &ok));
    bytes.extend(frame(frame_type::DATA, flag::END_STREAM, 1, b"a1"));
    bytes.extend(frame(frame_type::DATA, flag::END_STREAM, 3, b"c3"));
    feed(&mut conn, &mut demux, &bytes);
    for (sid, body) in [(1, b"a1"), (3, b"c3")] {
        let stream = &conn.streams[&sid];
        assert_eq!(
            stream.rx.data.iter().flatten().copied().collect::<Vec<_>>(),
            body
        );
        assert!(stream.flags.end_received);
    }
}

#[test]
fn a_body_short_of_its_length_does_not_end() {
    let (mut conn, mut demux) = connection(-1);
    feed(&mut conn, &mut demux, &settings_frame(&[]));
    request(&mut conn, 1);
    let mut bytes = head(
        1,
        flag::END_HEADERS,
        &[(":status", "200"), ("content-length", "5")],
    );
    bytes.extend(frame(frame_type::DATA, flag::END_STREAM, 1, b"ab"));
    feed(&mut conn, &mut demux, &bytes);
    assert!(!conn.streams[&1].flags.end_received);
    assert_eq!(conn.streams[&1].error, ErrorCode::ProtocolError);
}

#[test]
fn a_stalled_stream_is_granted_no_more_than_its_window() {
    let (mut conn, mut demux) = connection(-1);
    feed(&mut conn, &mut demux, &settings_frame(&[]));
    request(&mut conn, 1);
    feed(
        &mut conn,
        &mut demux,
        &head(1, flag::END_HEADERS, &[(":status", "200")]),
    );
    let granted = conn.streams[&1].advertised;
    // All of it arrives and nothing is taken.
    let chunk = [0; 16000];
    let mut sent = 0;
    while sent + chunk.len() as u64 <= granted {
        feed(
            &mut conn,
            &mut demux,
            &frame(frame_type::DATA, 0, 1, &chunk),
        );
        sent += chunk.len() as u64;
    }
    let held = conn.streams[&1].rx.length as u64;
    assert_eq!(held, sent);
    assert!(conn.streams[&1].advertised - sent <= 2 * granted);
    assert!(conn.streams[&1].advertised <= granted + 2 * 16384);
}

#[test]
fn a_server_opens_no_streams() {
    let (mut conn, mut demux) = connection(-1);
    feed(&mut conn, &mut demux, &settings_frame(&[]));
    feed(
        &mut conn,
        &mut demux,
        &head(2, flag::END_HEADERS, &[(":status", "200")]),
    );
    assert_eq!(conn.phase, Phase::Error);
    assert_eq!(conn.error, ErrorCode::ProtocolError);
}

#[test]
fn a_head_waits_until_the_last_one_is_taken() {
    let (mut conn, mut demux) = connection(-1);
    feed(&mut conn, &mut demux, &settings_frame(&[]));
    request(&mut conn, 1);
    request(&mut conn, 3);
    let interim = head(1, flag::END_HEADERS, &[(":status", "103")]);
    let mut bytes = [interim.clone(), interim.clone(), interim].concat();
    bytes.extend(head(3, flag::END_HEADERS, &[(":status", "200")]));
    feed(&mut conn, &mut demux, &bytes);
    // The connection is held up, the other stream included.
    assert!(demux.held_up);
    assert_eq!(conn.streams[&1].rx.heads.len(), 1);
    assert!(conn.streams[&3].rx.heads.is_empty());
    for _ in 0..3 {
        conn.streams.get_mut(&1).expect("stream").rx.heads.clear();
        feed(&mut conn, &mut demux, &[0]);
        demux.buffer.pop();
    }
    assert_eq!(conn.streams[&3].rx.heads.len(), 1);
}

#[test]
fn a_head_without_room_stays_for_the_next_round() {
    let (mut conn, mut demux) = connection(-1);
    feed(&mut conn, &mut demux, &settings_frame(&[]));
    request(&mut conn, 1);
    let long = "v".repeat(120);
    let fields = [(":status", "103"), ("x-a", long.as_str())];
    feed(&mut conn, &mut demux, &head(1, flag::END_HEADERS, &fields));
    let stream = conn.streams.get_mut(&1).expect("stream");
    let size = stream.rx.heads[0].used();
    // Room for one and a half.
    let mut message = Message::new(size * 3 / 2);
    let mut copy = Message::new(size);
    for block in stream.rx.heads[0].blocks() {
        copy.push(block.clone()).expect("room");
    }
    stream.rx.heads.push_back(copy);
    assert!(drain(stream, &mut message, false, usize::MAX).is_ok());
    assert_eq!(stream.rx.heads.len(), 1);
    // Alone it has to fit.
    let mut small = Message::new(size - 1);
    assert!(drain(stream, &mut small, false, usize::MAX).is_err());
}

#[test]
fn an_empty_message_takes_the_head_as_it_was_built() {
    let (mut conn, mut demux) = connection(-1);
    feed(&mut conn, &mut demux, &settings_frame(&[]));
    request(&mut conn, 1);
    let fields = [(":status", "200"), ("x-a", "b")];
    feed(&mut conn, &mut demux, &head(1, flag::END_HEADERS, &fields));
    feed(&mut conn, &mut demux, &frame(frame_type::DATA, 0, 1, b"ok"));
    let stream = conn.streams.get_mut(&1).expect("stream");
    let head: Vec<Block> = stream.rx.heads[0].blocks().cloned().collect();
    let mut message = Message::new(stream.rx.heads[0].capacity());
    assert!(drain(stream, &mut message, false, usize::MAX).is_ok());
    assert!(stream.rx.heads.is_empty() && stream.rx.data.is_empty());
    let taken: Vec<&Block> = message.blocks().collect();
    assert!(taken[..head.len()].iter().copied().eq(&head));
    assert_eq!(taken[head.len()..], [&Block::Data(b"ok".to_vec())]);
}

#[test]
fn what_an_interim_response_declares_does_not_bound_the_final_one() {
    let (mut conn, mut demux) = connection(-1);
    feed(&mut conn, &mut demux, &settings_frame(&[]));
    request(&mut conn, 1);
    let interim = [(":status", "103"), ("content-length", "0")];
    feed(&mut conn, &mut demux, &head(1, flag::END_HEADERS, &interim));
    conn.streams.get_mut(&1).expect("stream").rx.heads.clear();
    assert_eq!(conn.streams[&1].declared, None);
    let ok = [(":status", "200"), ("content-length", "2")];
    let mut bytes = head(1, flag::END_HEADERS, &ok);
    bytes.extend(frame(frame_type::DATA, flag::END_STREAM, 1, b"ok"));
    feed(&mut conn, &mut demux, &bytes);
    assert_eq!(conn.streams[&1].declared, Some(2));
    assert!(conn.streams[&1].flags.end_received);
}

#[test]
fn a_204_bounds_no_data() {
    let (mut conn, mut demux) = connection(-1);
    feed(&mut conn, &mut demux, &settings_frame(&[]));
    request(&mut conn, 1);
    let fields = [(":status", "204"), ("content-length", "0")];
    feed(&mut conn, &mut demux, &head(1, flag::END_HEADERS, &fields));
    assert!(!conn.streams[&1].flags.content_length);
}

#[test]
fn after_a_failed_write_reading_goes_on() {
    let (mut conn, mut demux) = connection(-1);
    feed(&mut conn, &mut demux, &settings_frame(&[]));
    request(&mut conn, 1);
    conn.err_pending = true;
    assert!(conn.done_for());
    let mut bytes = head(1, flag::END_HEADERS, &[(":status", "200")]);
    bytes.extend(frame(frame_type::DATA, flag::END_STREAM, 1, b"ok"));
    feed(&mut conn, &mut demux, &bytes);
    assert!(conn.streams[&1].flags.end_received);
    conn.discard_output();
    assert!(conn.out.is_empty());
}

#[test]
fn a_head_after_a_refused_one_goes_unheard() {
    let refused = head(
        1,
        flag::END_HEADERS,
        &[(":status", "103"), ("content-length", "x")],
    );
    let next = head(
        1,
        flag::END_HEADERS | flag::END_STREAM,
        &[(":status", "200")],
    );
    let settings = frame(frame_type::SETTINGS, flag::ACK, 0, &[]);
    for (between, unheard) in [(Vec::new(), true), (settings, false)] {
        let (mut conn, mut demux) = connection(-1);
        feed(&mut conn, &mut demux, &settings_frame(&[]));
        request(&mut conn, 1);
        let all = [refused.clone(), between, next.clone()].concat();
        // All in one read: what has arrived later, C is done with.
        let parsing = Parsing {
            hardening: hap_http::h1::LiveHardening::default(),
            options: Options::default(),
            relaxed: false,
            max_rewrite: 1024,
            capacity: 16344,
        };
        demux.buffer = all;
        demux.run(&mut conn, &parsing, false, &mut Events::default());
        assert_eq!(conn.streams[&1].unheard, unheard);
    }
}

#[test]
fn what_the_endpoint_of_a_stream_is_told() {
    let ends = |conn: &Conn, sid: u32| {
        let mut text = String::new();
        conn.streams[&sid].seen.events.write_to(&mut text);
        text
    };
    let (mut conn, mut demux) = connection(-1);
    request(&mut conn, 1);
    request(&mut conn, 3);
    feed(&mut conn, &mut demux, &settings_frame(&[]));
    let response = head(1, flag::END_HEADERS, &[(":status", "200")]);
    feed(&mut conn, &mut demux, &response);
    let reset = frame(frame_type::RST_STREAM, 0, 1, &8u32.to_be_bytes());
    feed(&mut conn, &mut demux, &reset);
    assert_eq!(ends(&conn, 1), "E8E5");
    let flags = flag::END_HEADERS | flag::END_STREAM;
    let whole = head(3, flags, &[(":status", "200")]);
    feed(&mut conn, &mut demux, &whole);
    assert_eq!(ends(&conn, 3), "E2");
}

#[test]
fn a_response_which_ends_short_of_its_length_gives_its_head_first() {
    let (mut conn, mut demux) = connection(-1);
    feed(&mut conn, &mut demux, &settings_frame(&[]));
    request(&mut conn, 1);
    let flags = flag::END_HEADERS | flag::END_STREAM;
    let fields = [(":status", "200"), ("content-length", "9")];
    feed(&mut conn, &mut demux, &head(1, flags, &fields));
    assert_eq!(conn.glitches.load(std::sync::atomic::Ordering::Relaxed), 2);
    let stream = conn.streams.get_mut(&1).expect("stream");
    assert!(!stream.malformed);
    assert_eq!(stream.error, ErrorCode::ProtocolError);
    let mut message = Message::new(16344);
    assert!(drain(stream, &mut message, false, 16344).is_ok());
    assert!(!message.is_empty() && !message.eom());
}

#[test]
fn trailers_wait_for_the_data_and_are_counted_again() {
    let (mut conn, mut demux) = connection(-1);
    feed(&mut conn, &mut demux, &settings_frame(&[]));
    request(&mut conn, 1);
    let mut bytes = head(1, flag::END_HEADERS, &[(":status", "200")]);
    bytes.extend(frame(frame_type::DATA, 0, 1, b"ok"));
    bytes.extend(head(1, flag::END_HEADERS | flag::END_STREAM, &[("x", "y")]));
    feed(&mut conn, &mut demux, &bytes);
    assert!(!conn.streams[&1].flags.end_received);
    assert!(conn.streams[&1].behind);
    let counted = conn.counts[crate::runtime::counters::h2::HEADERS_RECEIVED];
    let stream = conn.streams.get_mut(&1).expect("stream");
    stream.asked = true;
    feed(&mut conn, &mut demux, &[0]);
    assert!(conn.streams[&1].flags.end_received);
    assert!(conn.counts[crate::runtime::counters::h2::HEADERS_RECEIVED] > counted);
}
