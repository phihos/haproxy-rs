//! The demultiplexer without a socket: what goes out and what the state
//! becomes. The answers expected are those of the reference.

use hap_config::global::H2LogErrors;
use hap_http::h1::Options;
use hap_http::h2::{FrameHeader, PREFACE, flag, frame_type, setting, settings_frame};
use std::sync::atomic::Ordering;

use super::conn::{Config, Conn, ErrorCode, Phase, State};
use super::demux::{Demux, Events, Parsing};
use crate::runtime::counters::h2;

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
        back: false,
        glitch_max_idle: 100,
        max_total_streams: 0,
        frames_at_once: 0,
        rst_at_once: 0,
        log: H2LogErrors::Stream,
        websocket: true,
    }
}

fn parsing() -> Parsing {
    Parsing {
        hardening: hap_http::h1::LiveHardening::default(),
        options: Options::default(),
        relaxed: false,
        max_rewrite: 1024,
        capacity: 16344,
    }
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

/// `GET /` or `POST /` as literal fields.
fn block(method: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, value) in [
        (":method", method),
        (":scheme", "http"),
        (":path", "/"),
        (":authority", "h"),
    ] {
        out.push(0);
        for part in [name, value] {
            out.push(part.len() as u8);
            out.extend_from_slice(part.as_bytes());
        }
    }
    out
}

/// The frames of `out` as type, flags, stream and payload.
fn frames(mut out: &[u8]) -> Vec<(u8, u8, u32, Vec<u8>)> {
    let mut found = Vec::new();
    while let Some(header) = FrameHeader::parse(out) {
        let end = 9 + header.len as usize;
        found.push((header.ft, header.flags, header.sid, out[9..end].to_vec()));
        out = &out[end..];
    }
    found
}

/// A connection past the preface and the settings.
fn open(config: Config) -> (Conn, Demux) {
    let mut conn = Conn::new(config);
    let mut demux = Demux::new([PREFACE, &settings_frame(&[])].concat());
    demux.run(&mut conn, &parsing(), false, &mut Events::default());
    assert_eq!(conn.phase, Phase::Open);
    conn.out.clear();
    (conn, demux)
}

fn feed(conn: &mut Conn, demux: &mut Demux, data: &[u8]) -> Events {
    let mut events = Events::default();
    demux.buffer.extend_from_slice(data);
    demux.run(conn, &parsing(), false, &mut events);
    events
}

#[test]
fn our_settings_are_the_reference_ones() {
    let got = frames(&config().settings());
    assert_eq!(got.len(), 1);
    let want = settings_frame(&[
        (setting::ENABLE_CONNECT_PROTOCOL, 1),
        (setting::INITIAL_WINDOW_SIZE, 16384),
        (setting::MAX_CONCURRENT_STREAMS, 100),
    ]);
    assert_eq!(config().settings(), want);
}

#[test]
fn preface_in_pieces() {
    let mut conn = Conn::new(config());
    let mut demux = Demux::default();
    for piece in [&PREFACE[..1], &PREFACE[1..18], &PREFACE[18..]] {
        assert!(conn.out.is_empty());
        feed(&mut conn, &mut demux, piece);
        assert!(conn.phase < Phase::Error);
    }
    assert_eq!(conn.phase, Phase::Settings);
    assert_eq!(super::preface(&PREFACE[..5]), Some(false));
    assert_eq!(super::preface(PREFACE), Some(true));
    assert_eq!(super::preface(b"PRX"), None);
    assert_eq!(super::preface(b""), None);
}

#[test]
fn first_window_update_of_a_receiving_stream() {
    let (mut conn, mut demux) = open(config());
    let head = frame(frame_type::HEADERS, flag::END_HEADERS, 1, &block("POST"));
    let events = feed(&mut conn, &mut demux, &head);
    assert_eq!(events.new.len(), 1);
    assert_eq!(
        frames(&conn.out),
        [(
            frame_type::WINDOW_UPDATE,
            0,
            1,
            0x0015_8000_u32.to_be_bytes().to_vec()
        )]
    );
    conn.out.clear();
    // the connection's window is opened with the first data
    feed(&mut conn, &mut demux, &frame(frame_type::DATA, 0, 1, b"ab"));
    let got = frames(&conn.out);
    assert_eq!(got[0].2, 1);
    assert_eq!(
        got[1],
        (
            frame_type::WINDOW_UPDATE,
            0,
            0,
            0x7fff_0002_u32.to_be_bytes().to_vec()
        )
    );
}

#[test]
fn rapid_reset_stops_at_the_stream_limit() {
    let (mut conn, mut demux) = open(config());
    let mut flood = Vec::new();
    for n in 0..1000 {
        let sid = 2 * n + 1;
        flood.extend(frame(
            frame_type::HEADERS,
            flag::END_HEADERS | flag::END_STREAM,
            sid,
            &block("GET"),
        ));
        flood.extend(frame(frame_type::RST_STREAM, 0, sid, &8_u32.to_be_bytes()));
    }
    let events = feed(&mut conn, &mut demux, &flood);
    // no stream task has finished: nothing further is taken in
    assert_eq!(events.new.len(), 101);
    assert!(demux.too_many);
    assert_eq!(conn.open, 0);
    assert_eq!(conn.attached, 101);
    // each cancelled before its task ran
    assert_eq!(conn.glitches.load(Ordering::Relaxed), 101);
}

#[test]
fn glitch_threshold() {
    let (mut conn, mut demux) = open(Config {
        glitches: 4,
        ..config()
    });
    let bad = frame(
        frame_type::HEADERS,
        flag::END_HEADERS | flag::END_STREAM,
        1,
        b"\0\x01X\x01y",
    );
    feed(&mut conn, &mut demux, &bad);
    assert_eq!(conn.glitches.load(Ordering::Relaxed), 1);
    assert!(!conn.goaway_sent);
    for sid in [3, 5] {
        let again = frame(
            frame_type::HEADERS,
            flag::END_HEADERS | flag::END_STREAM,
            sid,
            b"\0\x01X\x01y",
        );
        feed(&mut conn, &mut demux, &again);
    }
    // three quarters of the threshold: the connection is to end
    assert!(conn.goaway_sent);
    let last = frame(
        frame_type::HEADERS,
        flag::END_HEADERS | flag::END_STREAM,
        7,
        b"\0\x01X\x01y",
    );
    feed(&mut conn, &mut demux, &last);
    assert_eq!(conn.error, ErrorCode::EnhanceYourCalm);
}

#[test]
fn output_bounds_the_control_frames() {
    let (mut conn, mut demux) = open(config());
    let ping = frame(frame_type::PING, 0, 0, &[7; 8]);
    let flood = ping.repeat(40_000);
    feed(&mut conn, &mut demux, &flood);
    assert!(conn.pending() <= 32 * 16384 + 17);
    assert!(!demux.buffer.is_empty());
}

#[test]
fn errors_of_frames() {
    for (input, code) in [
        (
            frame(frame_type::DATA, 0, 1, b"x"),
            ErrorCode::ProtocolError,
        ),
        (
            frame(frame_type::PING, 0, 0, b"123"),
            ErrorCode::FrameSizeError,
        ),
        (
            frame(frame_type::WINDOW_UPDATE, 0, 0, &[0; 4]),
            ErrorCode::ProtocolError,
        ),
        (
            frame(frame_type::CONTINUATION, flag::END_HEADERS, 1, b""),
            ErrorCode::ProtocolError,
        ),
        (
            frame(frame_type::HEADERS, flag::END_HEADERS, 2, &block("GET")),
            ErrorCode::ProtocolError,
        ),
        (
            frame(
                frame_type::HEADERS,
                flag::END_HEADERS,
                1,
                b"\xff\xff\xff\x7f",
            ),
            ErrorCode::CompressionError,
        ),
    ] {
        let (mut conn, mut demux) = open(config());
        feed(&mut conn, &mut demux, &input);
        assert_eq!((conn.phase, conn.error), (Phase::Error, code), "{input:?}");
    }
}

#[test]
fn a_stream_reset_by_the_client_is_closed() {
    let (mut conn, mut demux) = open(config());
    let head = frame(frame_type::HEADERS, flag::END_HEADERS, 1, &block("POST"));
    let mut events = feed(&mut conn, &mut demux, &head);
    assert_eq!(events.new.pop().map(|h| h.sid), Some(1));
    feed(
        &mut conn,
        &mut demux,
        &frame(frame_type::RST_STREAM, 0, 1, &8_u32.to_be_bytes()),
    );
    let stream = &conn.streams[&1];
    assert_eq!(stream.state, State::Closed);
    assert!(stream.gone);
    // data after the reset is refused for the stream alone
    conn.out.clear();
    feed(&mut conn, &mut demux, &frame(frame_type::DATA, 0, 1, b"x"));
    assert_eq!(
        frames(&conn.out)[0],
        (frame_type::RST_STREAM, 0, 1, 5_u32.to_be_bytes().to_vec())
    );
    assert_eq!(conn.phase, Phase::Open);
}

/// A stream which is woken for another reason than its turn, or whose wait is
/// given up, leaves no name behind which would hold up the others.
#[test]
fn a_waiting_sender_leaves_the_queue() {
    let (mut conn, mut demux) = open(config());
    for sid in [1, 3] {
        let head = frame(
            frame_type::HEADERS,
            flag::END_HEADERS | flag::END_STREAM,
            sid,
            &block("GET"),
        );
        feed(&mut conn, &mut demux, &head);
    }
    conn.window = 0;
    let link = std::rc::Rc::new(std::cell::RefCell::new(conn));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("runtime");
    let wait = std::time::Duration::from_millis(10);
    runtime.block_on(async {
        let given_up = super::stream::turn(&link, 1, true, Some(wait)).await;
        assert!(given_up.is_err());
        assert!(link.borrow().senders.is_empty());
        link.borrow_mut().window = 100;
        assert!(
            super::stream::turn(&link, 3, true, Some(wait))
                .await
                .is_ok()
        );
    });
}

/// The trailers of a `CONNECT` whose tunnel data the stream has not come to
/// forward wait only until the stream has looked at its request.
#[test]
fn trailers_of_a_tunnel_do_not_wait_for_its_data_to_be_forwarded() {
    let (mut conn, mut demux) = open(config());
    let mut block = Vec::new();
    for (name, value) in [(":method", "CONNECT"), (":authority", "h:1")] {
        block.push(0);
        for part in [name, value] {
            block.push(part.len() as u8);
            block.extend_from_slice(part.as_bytes());
        }
    }
    let head = frame(frame_type::HEADERS, flag::END_HEADERS, 1, &block);
    let data = frame(frame_type::DATA, 0, 1, b"CLI>>");
    let trailers = frame(
        frame_type::HEADERS,
        flag::END_HEADERS | flag::END_STREAM,
        1,
        b"\x00\x01x\x011",
    );
    feed(&mut conn, &mut demux, &[head, data, trailers].concat());
    assert_eq!(conn.streams[&1].state, State::Open);
    conn.streams.get_mut(&1).unwrap().settled = true;
    conn.out.clear();
    let events = feed(&mut conn, &mut demux, &[]);
    assert_eq!((events.stream_logs, events.errors), (1, 1));
    assert_eq!(conn.streams[&1].state, State::Closed);
    assert!(frames(&conn.out).contains(&(frame_type::RST_STREAM, 0, 1, vec![0, 0, 0, 1])));
}

/// C: `htx_set_eom` adds a block of one byte to a buffer which the stream has
/// emptied, and not to one which still holds what the same read brought.
#[test]
fn an_end_which_comes_by_itself_is_told_apart() {
    for (own_read, want) in [(true, true), (false, false)] {
        let (mut conn, mut demux) = open(config());
        let head = frame(frame_type::HEADERS, flag::END_HEADERS, 1, &block("POST"));
        feed(&mut conn, &mut demux, &head);
        conn.streams.get_mut(&1).unwrap().started = true;
        let data = frame(frame_type::DATA, 0, 1, b"x");
        let end = frame(frame_type::DATA, flag::END_STREAM, 1, b"");
        if own_read {
            feed(&mut conn, &mut demux, &data);
            feed(&mut conn, &mut demux, &end);
        } else {
            feed(&mut conn, &mut demux, &[data, end].concat());
        }
        assert_eq!(conn.streams[&1].bare_end, want);
    }
}

/// What haterm answers a client which has closed its side goes by what the
/// stream had taken by then.
#[test]
fn a_close_behind_data_which_was_taken_leaves_haterm_without_an_answer() {
    for (data, taken, want) in [
        (&b"x"[..], false, true),
        (b"x", true, false),
        (b"", true, true),
    ] {
        let (mut conn, mut demux) = open(config());
        let head = frame(frame_type::HEADERS, flag::END_HEADERS, 1, &block("POST"));
        let body = frame(frame_type::DATA, 0, 1, data);
        feed(&mut conn, &mut demux, &[head, body].concat());
        if taken {
            conn.streams.get_mut(&1).unwrap().rx.length = 0;
        }
        conn.abort_streams(false);
        assert_eq!(conn.streams[&1].data_framed, want);
    }
}

/// C: mux_h2.c compares `htx_free_space`, which counts no further block,
/// with `tune.maxrewrite`.
#[test]
fn a_request_may_fill_all_but_the_rewrite_room() {
    let largest = (14000..16000)
        .rev()
        .find_map(|length| {
            let (mut conn, mut demux) = open(config());
            let mut fields = block("GET");
            fields.extend_from_slice(b"\x00\x01x\x7f");
            let mut rest = length - 127;
            while rest >= 128 {
                fields.push(rest as u8 | 0x80);
                rest >>= 7;
            }
            fields.push(rest as u8);
            fields.extend(std::iter::repeat_n(b'v', length));
            let flags = flag::END_HEADERS | flag::END_STREAM;
            let head = frame(frame_type::HEADERS, flags, 1, &fields);
            let mut events = feed(&mut conn, &mut demux, &head);
            events.new.pop()
        })
        .unwrap();
    assert_eq!(largest.message.free(), 1024);
}

#[test]
fn a_refused_payload_is_refused_again_with_each_piece() {
    let (mut conn, mut demux) = open(config());
    let head = frame(frame_type::HEADERS, flag::END_HEADERS, 1, &block("POST"));
    feed(&mut conn, &mut demux, &head);
    super::demux::reset(&mut conn, 1, frame_type::HEADERS, ErrorCode::Cancel);
    conn.streams.remove(&1);
    conn.out.clear();
    let data = frame(frame_type::DATA, 0, 1, &[b'x'; 12]);
    let resets = |conn: &mut Conn| {
        let sent = frames(&conn.out)
            .iter()
            .filter(|f| f.0 == frame_type::RST_STREAM)
            .count();
        conn.out.clear();
        sent
    };
    // The header, then the payload in two pieces; nothing without bytes.
    for (piece, expected) in [
        (&data[..9], 1),
        (&data[9..12], 1),
        (&[][..], 0),
        (&data[12..], 1),
    ] {
        feed(&mut conn, &mut demux, piece);
        assert_eq!(resets(&mut conn), expected);
        assert!(!demux.in_frame());
    }
}

#[test]
fn a_frame_begun_before_its_stream_went_waits_for_bytes() {
    let (mut conn, mut demux) = open(config());
    let head = frame(frame_type::HEADERS, flag::END_HEADERS, 1, &block("POST"));
    feed(&mut conn, &mut demux, &head);
    let data = frame(frame_type::DATA, 0, 1, &[b'x'; 12]);
    feed(&mut conn, &mut demux, &data[..9]);
    super::demux::reset(&mut conn, 1, frame_type::HEADERS, ErrorCode::Cancel);
    conn.streams.remove(&1);
    conn.out.clear();
    feed(&mut conn, &mut demux, &[]);
    assert!(conn.out.is_empty());
    feed(&mut conn, &mut demux, &data[9..]);
    let sent = frames(&conn.out);
    assert_eq!(
        sent.iter()
            .filter(|f| f.0 == frame_type::RST_STREAM)
            .count(),
        1
    );
}

#[test]
fn the_multiplexer_notes_what_it_says_goodbye_with() {
    let (mut conn, mut demux) = open(config());
    feed(
        &mut conn,
        &mut demux,
        &frame(frame_type::PING, 0, 1, &[0; 8]),
    );
    assert_eq!(conn.phase, Phase::Error);
    // Nothing yet: the line of the error is written before the GOAWAY.
    let mut text = String::new();
    conn.term.write_to(&mut text);
    assert_eq!(text, "");
    assert_eq!(conn.counts[h2::CONNECTION_ERRORS], 1);
    conn.goaway();
    conn.note_end(false);
    conn.term.write_to(&mut text);
    assert_eq!(text, "m9m2");
}

#[test]
fn frames_are_cut_where_a_buffer_ends() {
    let mut conn = Conn::new(config());
    let size = conn.config.bufsize;
    assert_eq!(conn.tail_room(), size);
    conn.frame(frame_type::DATA, 0, 1, &[0; 91]);
    assert_eq!(conn.tail_room(), size - 100);
    // What has no room behind goes to the next one.
    conn.frame(frame_type::DATA, 0, 1, &vec![0; size - 9]);
    assert_eq!(conn.tail_room(), 0);
    conn.frame(frame_type::DATA, 0, 1, &[0; 1]);
    assert_eq!(conn.tail_room(), size - 10);
    // All of it written, the next frame starts a buffer.
    conn.out.clear();
    assert_eq!(conn.tail_room(), size);
}

#[test]
fn a_frame_as_large_as_a_buffer_takes_two_reads() {
    // C: buf_room_for_htx_data of 16384 bytes, and a frame header more.
    assert_eq!(super::read_room(16384, 0), 16337);
    assert_eq!(super::read_room(16384, 100), 16284);
    assert_eq!(super::read_room(16384, 16384), 0);
}

#[test]
fn the_kept_timer_ends_at_the_deadline_it_is_asked_for() {
    use crate::runtime::timer::{sleep_until, timeout};
    use std::time::Duration;
    use tokio::time::Instant;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("a runtime");
    runtime.block_on(async {
        let start = Instant::now();
        let sleep = sleep_until(start + super::LONG);
        tokio::pin!(sleep);
        // An earlier one, a later one, which it ends before, and a past one.
        for after in [5, 25, 1] {
            let at = start + Duration::from_millis(after);
            let waited = timeout(
                Duration::from_secs(10),
                super::expired(sleep.as_mut(), Some(at)),
            );
            waited.await.expect("it ends");
            assert!(Instant::now() >= at);
        }
        let never = super::expired(sleep.as_mut(), None);
        assert!(timeout(Duration::from_millis(5), never).await.is_err());
    });
}

#[test]
fn a_full_read_within_a_frame_is_followed_by_another() {
    let mut reads = super::ReadTurn::default();
    reads.read(100, 100, 200);
    assert!(!reads.reads_on(false));
    assert!(reads.reads_on(true));
    reads.looked_at(true);
    assert!(reads.reads_on(true));
    // A short one leaves nothing to read.
    reads.read(10, 100, 200);
    assert!(!reads.reads_on(true));
}

#[test]
fn a_read_which_had_to_wait_is_noted() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime");
    runtime.block_on(async {
        let mut waited = false;
        super::noting_waits(async {}, &mut waited).await;
        assert!(!waited);
        super::noting_waits(tokio::task::yield_now(), &mut waited).await;
        assert!(waited);
    });
}

/// A frame made in the output is the one [`Conn::frame`] makes of the same bytes, and takes the
/// same room in C's buffers, with and without something ahead of it.
#[test]
fn a_frame_filled_in_place_is_as_one_which_is_copied() {
    let (mut copied, mut filled) = (Conn::new(config()), Conn::new(config()));
    for length in [100, 16375, 9000, 9000, 1] {
        let payload = vec![b'x'; length];
        copied.frame(frame_type::DATA, 0, 1, &payload);
        let sent = filled.data_from(1, 16375, |out| {
            out.extend_from_slice(&payload);
            false
        });
        assert_eq!(sent, length);
        assert_eq!(filled.out, copied.out);
        assert_eq!(filled.tail_room(), copied.tail_room());
    }
    // Nothing there, no frame; the last one says so.
    let before = filled.out.len();
    assert_eq!(filled.data_from(1, 16375, |_| true), 0);
    assert_eq!(filled.out.len(), before);
    filled.data_from(1, 16375, |out| {
        out.push(b'y');
        true
    });
    assert_eq!(filled.out[before + 4], flag::END_STREAM);
}

#[test]
fn output_which_waits_is_kept_in_one_buffer() {
    let link = std::rc::Rc::new(std::cell::RefCell::new(Conn::new(config())));
    let mut output = b"written and waiting".to_vec();
    let mut written = 8;
    link.borrow_mut().writing = 11;
    // Nothing new, and then little which waits: the buffers stay as they are.
    super::hold_what_waits(&link, &mut output, &mut written);
    link.borrow_mut().out.extend_from_slice(b" more");
    super::hold_what_waits(&link, &mut output, &mut written);
    assert_eq!(
        (output.as_slice(), written),
        (&b"written and waiting"[..], 8)
    );
    link.borrow_mut().out.resize(16384, b'x');
    super::hold_what_waits(&link, &mut output, &mut written);
    assert_eq!((output.len(), written), (11 + 16384, 0));
    assert!(output.starts_with(b"and waiting more"));
    let conn = link.borrow();
    assert_eq!((conn.out.len(), conn.pending()), (0, 11 + 16384));
}

/// The client takes nothing: the room of what has been sent is not kept.
#[test]
fn a_stalled_connection_holds_no_more_room_than_what_waits() {
    let link = std::rc::Rc::new(std::cell::RefCell::new(Conn::new(config())));
    let mut output = vec![b'x'; 3 * 16384];
    let mut written = 3 * 16384 - 100;
    link.borrow_mut().writing = 100;
    link.borrow_mut().out.reserve(16384);
    super::hold_what_waits(&link, &mut output, &mut written);
    assert_eq!((output.len(), written), (100, 0));
    assert!(output.capacity() < 4096);
    assert_eq!(link.borrow().out.capacity(), 0);
}

/// Nor after a frame which the stream has written itself, or did not make.
#[test]
fn a_frame_which_is_gone_leaves_no_room_behind() {
    let mut conn = Conn::new(config());
    conn.frame(frame_type::DATA, 0, 1, &vec![b'x'; 16375]);
    conn.wrote_now(16384);
    assert_eq!(conn.out.capacity(), 0);
    assert_eq!(conn.data_from(1, 16375, |_| false), 0);
    assert_eq!(conn.out.capacity(), 0);
}

/// C: h2s_make_data: no more buffers hold data than there are streams.
#[test]
fn a_client_which_takes_nothing_gets_one_buffer_a_stream() {
    let mut conn = Conn::new(config());
    let size = conn.config.bufsize;
    conn.open = 1;
    conn.frame(frame_type::DATA, 0, 1, &[b'x'; 5000]);
    assert_eq!(conn.data_room(), 2 * size - 5009);
    conn.blocked = true;
    assert_eq!(conn.data_room(), size - 5009);
    conn.frame(frame_type::DATA, 0, 1, &vec![b'x'; size - 5018]);
    assert_eq!(conn.data_room(), 0);
}

/// `H2_CF_END_REACHED`: the input is used up only once nothing of it waits.
/// Behind its end, what asks for no answer is taken while the output is full.
#[test]
fn the_end_of_the_input_waits_for_what_is_left_of_it() {
    let (mut conn, mut demux) = open(config());
    conn.out.resize(1 << 20, 0);
    demux.buffer = frame(1, 5, 1, &block("GET"));
    let mut events = Events::default();
    demux.run(&mut conn, &parsing(), false, &mut events);
    assert!(!demux.exhausted && events.new.is_empty());
    demux.run(&mut conn, &parsing(), true, &mut events);
    assert!(demux.exhausted && events.new.len() == 1);
    // One which asks for an answer waits for room, as in C.
    demux.buffer = frame(6, 0, 0, &[0; 8]);
    demux.run(&mut conn, &parsing(), true, &mut events);
    assert!(!demux.exhausted && !demux.buffer.is_empty());

    // C runs no demultiplexer which waits for a stream to leave, but has one
    // run with the last bytes and the end which came with them.
    let (mut conn, mut demux) = open(config());
    demux.too_many = true;
    demux.run(&mut conn, &parsing(), true, &mut events);
    assert!(!demux.exhausted);
    demux.ended_with_data = true;
    demux.run(&mut conn, &parsing(), true, &mut events);
    assert!(demux.exhausted);
}
