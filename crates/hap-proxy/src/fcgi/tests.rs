use std::sync::Arc;

use hap_http::fcgi::{kind, put_record, status};
use hap_http::h1::{Options, Parser};
use hap_http::method::Method;

use super::{App, Conn, Phase, Stream};
use crate::server::idle::Place;
use crate::server::mux::Listing;

const BUFSIZE: usize = 16384;

/// A connection with a request under way as identifier 1.
fn conn(get_values: bool) -> Conn {
    let app = Arc::new(App {
        name: b"a".to_vec(),
        docroot: b"/".to_vec(),
        software: Vec::new(),
        index: Vec::new(),
        path_info: None,
        keep_conn: true,
        get_values,
        mpxs: false,
        max_reqs: 1,
        loggers: Vec::new(),
    });
    let place = Place {
        backend: 0,
        server: 0,
    };
    let mut conn = Conn::new(app, BUFSIZE, -1, Listing::new(place, None));
    let stream = Stream {
        taken: 0,
        rx: Default::default(),
        news: false,
        refill: false,
        parser: Parser::fcgi_response(Options::default(), Method::Get, true),
        sent_end: true,
        received_end: false,
        closed: false,
        error: false,
        status: status::REQUEST_COMPLETE,
        readable: Arc::default(),
    };
    conn.streams.insert(1, Box::new(stream));
    conn
}

fn record(kind: u8, id: u16, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    put_record(&mut out, kind, id, content);
    out
}

fn end(id: u16) -> Vec<u8> {
    record(kind::END_REQUEST, id, &[0; 8])
}

/// Gives `bytes` to the demultiplexer, `step` at a time.
fn feed(conn: &mut Conn, bytes: &[u8], step: usize) -> Vec<Vec<u8>> {
    let mut input = super::Buffer::default();
    let mut errors = Vec::new();
    for part in bytes.chunks(step) {
        input.append(part);
        conn.demux(&mut input, &mut errors);
    }
    errors
}

#[test]
fn records_may_be_split_anywhere() {
    let bytes = [
        record(kind::STDOUT, 7, b"of no request"),
        record(42, 1, b"of no known kind"),
        record(kind::STDOUT, 1, b"A: b\r\n\r\n"),
        record(kind::STDERR, 1, b"bad\nnews"),
        record(kind::STDOUT, 1, b"body"),
        record(kind::STDOUT, 1, b""),
        end(1),
    ]
    .concat();
    for step in [1, 2, 3, 7, 8, 9, bytes.len()] {
        let mut conn = conn(false);
        let errors = feed(&mut conn, &bytes, step);
        // A record which is waited for whole gives one line.
        assert_eq!(errors, [b"bad.news".to_vec()], "step {step}");
        let stream = &conn.streams[&1];
        assert_eq!(&*stream.rx, b"A: b\r\n\r\nbody", "step {step}");
        assert!(stream.received_end && stream.closed, "step {step}");
        assert_eq!(conn.phase, Phase::Open);
    }
}

#[test]
fn a_record_of_the_connection_for_no_request_ends_it() {
    let mut conn = conn(false);
    feed(&mut conn, &record(kind::STDOUT, 0, b"x"), 64);
    assert_eq!(conn.phase, Phase::Closed);
    assert!(!conn.garbled);
}

#[test]
fn the_answer_to_get_values_comes_first() {
    let mut pairs = Vec::new();
    hap_http::fcgi::put_param(&mut pairs, b"FCGI_MPXS_CONNS", b"1");
    hap_http::fcgi::put_param(&mut pairs, b"FCGI_MAX_REQS", b"17");
    let mut good = conn(true);
    feed(&mut good, &record(kind::GET_VALUES_RESULT, 0, &pairs), 1);
    assert_eq!((good.phase, good.mpxs, good.limit), (Phase::Open, true, 17));
    let mut early = conn(true);
    feed(&mut early, &record(kind::STDOUT, 1, b"x"), 64);
    assert_eq!(early.phase, Phase::Closed);
    assert!(early.garbled);
}

#[test]
fn a_stream_takes_no_more_than_a_buffer() {
    let mut conn = conn(false);
    let bytes = record(kind::STDOUT, 1, &[b'x'; 40000]);
    let mut input = super::Buffer::from(bytes);
    conn.demux(&mut input, &mut Vec::new());
    assert!(conn.streams[&1].rx.len() < BUFSIZE);
    assert!(conn.held_up);
    assert!(input.len() > 40000 - BUFSIZE);
}

#[test]
fn an_end_of_request_which_cannot_be_read_ends_the_connection() {
    let mut conn = conn(false);
    conn.keep_conn = true;
    feed(&mut conn, &record(kind::END_REQUEST, 1, &[0; 2]), 64);
    assert!(conn.streams[&1].error);
    assert!(!conn.keep_conn);
}

#[test]
fn a_stdin_record_takes_what_the_buffer_has_left() {
    use super::handle::stdin_room;
    // The parameters wait in the buffer: C's first record of a body which ends with this.
    assert_eq!(stdin_room(16384, 379, true), 15981);
    // Where nothing fits any more, another buffer is taken.
    assert_eq!(stdin_room(16384, 16384, false), 16368);
    use super::handle::stdin_take;
    assert_eq!(stdin_take(16384, 368, 16000, true), 15992);
    assert_eq!(stdin_take(16384, 370, 16000, true), 16000);
    // What does not fit goes whole into another buffer.
    assert_eq!(stdin_take(16384, 371, 16200, true), 16200);
    assert_eq!(stdin_take(16384, 15217, 788, false), 788);
    assert_eq!(stdin_take(16384, 15217, 16328, false), 16328);
}

#[test]
fn the_date_of_a_response() {
    assert_eq!(
        &super::filter::date(784_111_777),
        b"Sun, 06 Nov 1994 08:49:37 GMT"
    );
    assert_eq!(&super::filter::date(0), b"Thu, 01 Jan 1970 00:00:00 GMT");
}

/// What the buffers hold is what two vectors would, whatever is read, moved
/// and taken.
#[test]
fn buffers_keep_their_bytes() {
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    let mut below = move |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        usize::try_from(seed % (n as u64 + 1)).expect("small")
    };
    let (mut input, mut rx) = (super::Buffer::default(), super::Buffer::default());
    let (mut model_in, mut model_rx) = (Vec::new(), Vec::new());
    let mut next = 0u8;
    for _ in 0..20_000 {
        let room = 64usize.saturating_sub(input.len());
        let part: Vec<u8> = (0..below(room))
            .map(|_| {
                next = next.wrapping_add(1);
                next
            })
            .collect();
        input.fill(room).extend_from_slice(&part);
        model_in.extend_from_slice(&part);
        let header = below(input.len().min(8));
        input.consume(header);
        model_in.drain(..header);
        let count = below(input.len());
        rx.take_from(&mut input, count);
        model_rx.extend(model_in.drain(..count));
        assert_eq!(&*input, &model_in[..]);
        assert_eq!(&*rx, &model_rx[..]);
        let taken = below(rx.len());
        rx.consume(taken);
        model_rx.drain(..taken);
    }
}

/// The reference stops giving a connection streams once identifier 32767 is
/// used, which those that wait for theirs do not get past.
#[test]
fn a_connection_has_identifiers_up_to_32767() {
    let mut conn = conn(false);
    conn.limit = 100;
    conn.attached = 1;
    for (max_id, waiting, left) in [(-1, 0, 32767), (32765, 0, 1), (32767, 0, 0), (32761, 2, 1)] {
        conn.max_id = max_id;
        conn.attached = 1 + waiting;
        assert_eq!(conn.ids_left(), left, "{max_id} {waiting}");
    }
}
