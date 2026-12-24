//! What the C functions gave for HPACK and HTTP/2 cases (`data/record_h2.py`).

#[path = "support/h2.rs"]
mod support;

use hap_http::h1::{Options, Parser};
use hap_http::h2::{self, Room};
use hap_http::message::{BUFFER_HEADER_SIZE, Block, Message};
use hap_http::method::Method;

#[test]
fn matches_the_c_functions() {
    let data = include_str!("data/h2.txt");
    let mut cases = 0;
    for case in data.split("== ").skip(1) {
        let (line, want) = case.split_once('\n').expect("dump");
        assert_eq!(support::run(line), want, "{line}");
        cases += 1;
    }
    assert!(cases > 300, "{cases}");
}

/// The HEADERS frames of the reference proxy for HTTP/1 messages
/// (`data/record_h2_send.py`), made from what our HTTP/1 parser reads.
#[test]
fn sends_the_frames_of_the_reference_proxy() {
    let data = include_str!("data/h2_send.txt");
    for case in data.lines() {
        let words: Vec<_> = case.split(' ').collect();
        let got = match words[..] {
            ["Q", connect, message, _] => request(&support::unhex(message), connect == "1"),
            ["S", update, method, message, _] => {
                response(&support::unhex(message), method, update == "1")
            }
            _ => panic!("{case}"),
        };
        let want = support::unhex(words[words.len() - 1]);
        assert_eq!(got, want, "{:.300}", case);
    }
}

const BUFFER: usize = 40000;
const MAX_HEADERS: usize = 101;

fn parse(mut parser: Parser, input: &[u8]) -> Message {
    let mut input = input.to_vec();
    let mut msg = Message::new(BUFFER - BUFFER_HEADER_SIZE);
    parser
        .parse(&mut input, &mut msg, usize::MAX)
        .expect("message");
    msg
}

fn options() -> Options {
    Options {
        buffer_size: BUFFER,
        ..Options::default()
    }
}

fn room(end_stream: bool, table_size_update: bool) -> Room {
    Room {
        stream: 1,
        end_stream,
        table_size_update,
        capacity: BUFFER,
        max_frame_size: 16384,
    }
}

/// What the reference sends; nothing if it refuses the request.
fn request(input: &[u8], connect: bool) -> Vec<u8> {
    let msg = parse(Parser::request(options()), input);
    let head = h2::request_head(&msg, None, true, connect, MAX_HEADERS).expect("head");
    let end_stream = h2::head_ends_message(&msg) && !head.tunnel();
    h2::request_frames(&head, room(end_stream, false)).expect("frames")
}

fn response(input: &[u8], method: &str, update: bool) -> Vec<u8> {
    let method = Method::from_bytes(method.as_bytes());
    let mut msg = parse(Parser::response(options(), method, None), input);
    let line = msg.status_line().expect("status line");
    let status = h2::response_status(line, h2::ResponseState::default()).expect("status");
    let end_stream = h2::head_ends_message(&msg);
    let mut out = h2::response_frames(&msg, status.status, MAX_HEADERS, room(end_stream, update))
        .expect("frames");
    while msg.pop_front().is_some_and(|b| b != Block::EndOfHeaders) {}
    while msg
        .blocks()
        .next()
        .is_some_and(|b| matches!(b, Block::Data(_)))
    {
        msg.pop_front();
    }
    if msg.blocks().next().is_some() {
        // the table size update went with the response head
        let trailers = h2::trailer_frames(&msg, false, MAX_HEADERS, room(true, false));
        out.extend(trailers.expect("trailers"));
    }
    out
}
