//! The parser's interface, rule by rule. Byte-level agreement with C is in
//! `corpus.rs`.

use hap_http::h1::{
    Hardening, MsgFlags, Options, ParseError, Parsed, Parser, State, Violations, serialize,
};
use hap_http::message::{BUFFER_HEADER_SIZE, Block, Message};
use hap_http::method::Method;

const CAPACITY: usize = 16384 - BUFFER_HEADER_SIZE;
const LIMIT: usize = CAPACITY - 1024;

fn run(parser: &mut Parser, input: &str) -> Result<(Parsed, Message), ParseError> {
    let mut buffer = input.as_bytes().to_vec();
    let mut msg = Message::new(CAPACITY);
    let parsed = parser.parse(&mut buffer, &mut msg, LIMIT)?;
    Ok((parsed, msg))
}

fn request(options: Options, input: &str) -> Result<(Parsed, Message), ParseError> {
    run(&mut Parser::request(options), input)
}

fn refusal(input: &str) -> (u16, usize, &'static str) {
    let e = request(Options::default(), input).expect_err("refused");
    (e.status, e.at.position, e.at.state.name())
}

#[test]
fn errors_carry_status_position_and_state() {
    for (input, expected) in [
        ("GET /\x01 HTTP/1.1\r\n", (400, 5, "MSG_RQURI")),
        ("GET / HTTP/1.1\r\n: v\r\n", (400, 16, "MSG_HDR_NAME")),
        (
            "GET / HTTP/1.1\r\nContent-Length: x\r\n\r\n",
            (400, 32, "MSG_HDR_L2_LWS"),
        ),
        ("GET * HTTP/1.1\r\n\r\n", (400, 4, "MSG_RQMETH")),
        ("GET / HTCPCP/1.0\r\n\r\n", (400, 6, "MSG_DATA")),
        (
            "POST / HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
            (422, 53, "MSG_CHUNK_SIZE"),
        ),
        (
            "GET / HTTP/1.0\r\nContent-Length: 1\r\n\r\n",
            (413, 37, "MSG_DATA"),
        ),
        (
            "GET / HTTP/1.1\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n",
            (400, 59, "MSG_DONE"),
        ),
    ] {
        assert_eq!(refusal(input), expected, "{input:?}");
    }
}

#[test]
fn a_head_that_fills_the_buffer_is_too_long() {
    let long = "a".repeat(16384);
    assert_eq!(refusal(&format!("GET /{long}")).0, 414);
    assert_eq!(refusal(&format!("GET / HTTP/1.1\r\nh: {long}")).0, 431);
    // fits the buffer but not what rewrites must leave free
    let header = "v".repeat(15300);
    assert_eq!(
        refusal(&format!("GET / HTTP/1.1\r\nh: {header}\r\n\r\n")).0,
        431
    );
}

#[test]
fn header_count_is_limited() {
    let options = Options {
        max_headers: 3,
        ..Options::default()
    };
    assert!(request(options, "GET / HTTP/1.1\r\na: 1\r\nb: 2\r\n\r\n").is_ok());
    let three = "GET / HTTP/1.1\r\na: 1\r\nb: 2\r\nc: 3\r\n\r\n";
    assert_eq!(request(options, three).expect_err("full").status, 400);
}

#[test]
fn accepted_violations_are_captured() {
    let options = Options {
        accept: Violations::URL_NON_ASCII,
        ..Options::default()
    };
    let (parsed, msg) = request(options, "GET /\u{e9} HTTP/1.1\r\n\r\n").expect("accepted");
    let capture = parsed.capture.expect("captured");
    assert_eq!((capture.position, capture.state), (5, State::Done));
    assert!(msg.eom());
    assert_eq!(
        request(options, "GET /# HTTP/1.1\r\n\r\n")
            .map(|_| ())
            .map_err(|e| e.status),
        Err(400)
    );
}

#[test]
fn hardening_is_reported() {
    let mut parser = Parser::request(Options {
        hardening: Hardening::DEL_USCORE_HDR_NAM,
        ..Options::default()
    });
    let (_, msg) = run(&mut parser, "GET / HTTP/1.1\r\na_b: 1\r\n\r\n").expect("accepted");
    assert_eq!(msg.blocks().count(), 2);
    let (found, fixed) = parser.hardening_report();
    assert!(found.has(Hardening::REJ_USCORE_HDR_NAM));
    assert_eq!(fixed, Hardening::DEL_USCORE_HDR_NAM);
}

#[test]
fn a_response_waits_for_room_after_interim_ones() {
    let options = Options::default();
    let mut parser = Parser::response(options, Method::Get, None);
    let interim = format!("HTTP/1.1 100 Continue\r\nh: {}\r\n\r\n", "a".repeat(8000));
    let last = format!(
        "HTTP/1.1 200 OK\r\nh: {}\r\nContent-Length: 0\r\n\r\n",
        "b".repeat(8000)
    );
    let mut buffer = [interim.as_bytes(), last.as_bytes()].concat();
    let mut msg = Message::new(CAPACITY);
    let parsed = parser.parse(&mut buffer, &mut msg, LIMIT).expect("interim");
    assert!(parsed.congested);
    assert_eq!(parsed.consumed, interim.len());
    buffer.drain(..parsed.consumed);
    let mut msg = Message::new(CAPACITY);
    let parsed = parser.parse(&mut buffer, &mut msg, LIMIT).expect("final");
    assert_eq!(parsed.consumed, last.len());
    assert_eq!(
        (parser.status(), parser.is_done(), msg.eom()),
        (200, true, true)
    );
}

#[test]
fn without_room_a_head_is_not_looked_at() {
    let mut parser = Parser::request(Options::default());
    let mut buffer = b"not a request\r\n".to_vec();
    let mut msg = Message::new(CAPACITY);
    let parsed = parser.parse(&mut buffer, &mut msg, 0).expect("untouched");
    assert_eq!((parsed.consumed, parsed.congested), (0, true));
    assert_eq!(parser.state(), State::RqBefore);
}

#[test]
fn head_and_connect_change_the_response() {
    let text = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n";
    let mut parser = Parser::response(Options::default(), Method::Head, None);
    run(&mut parser, text).expect("accepted");
    assert!(parser.is_done());
    let mut parser = Parser::response(Options::default(), Method::Connect, None);
    let (_, msg) = run(&mut parser, text).expect("accepted");
    assert!(parser.is_done());
    assert_eq!(msg.blocks().count(), 2, "content-length is dropped");

    parser.set_tunnel();
    let (parsed, msg) = run(&mut parser, "raw").expect("tunnel");
    assert_eq!(parsed.consumed, 3);
    assert_eq!(msg.blocks().next(), Some(&Block::Tunnel(b"raw".to_vec())));
}

#[test]
fn a_response_without_length_ends_at_close() {
    let mut parser = Parser::response(Options::default(), Method::Get, None);
    let (_, mut msg) = run(&mut parser, "HTTP/1.0 200 OK\r\n\r\nbody").expect("accepted");
    assert!(!msg.eom());
    assert!(parser.end_of_input(&mut msg));
    assert!(msg.eom());

    let mut parser = Parser::response(Options::default(), Method::Get, None);
    let (_, mut msg) = run(
        &mut parser,
        "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nbody",
    )
    .expect("accepted");
    assert!(!parser.end_of_input(&mut msg), "truncated");
    assert_eq!(parser.curr_len(), 5);
}

#[test]
fn websocket_answers_are_checked_against_our_key() {
    let answer = |key: Option<[u8; 24]>| {
        let mut parser = Parser::response(Options::default(), Method::Get, key);
        let text = "HTTP/1.1 101 x\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\
                    Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
        run(&mut parser, text).map(|_| ()).map_err(|e| e.status)
    };
    assert_eq!(answer(None), Ok(()));
    assert_eq!(answer(Some(*b"dGhlIHNhbXBsZSBub25jZQ==")), Ok(()));
    assert_eq!(answer(Some([b'a'; 24])), Err(502));
}

#[test]
fn body_bytes_come_as_they_arrive() {
    let mut parser = Parser::request(Options::default());
    let head = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
    run(&mut parser, head).expect("head");
    assert!(parser.flags().has(MsgFlags::CHNK));
    for (input, state) in [
        ("5\r\nab", State::Data),
        ("cde", State::ChunkCrlf),
        ("\r\n", State::ChunkSize),
        ("0\r\n", State::Trailers),
        ("\r\n", State::Done),
    ] {
        let (parsed, _) = run(&mut parser, input).expect("body");
        assert_eq!(
            (parsed.consumed, parser.state()),
            (input.len(), state),
            "{input:?}"
        );
    }
    assert_eq!(parser.body_len(), 5);
}

#[test]
fn a_whole_message_is_serialized() {
    let (_, msg) = request(
        Options::default(),
        "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\nT: 1\r\n\r\n",
    )
    .expect("accepted");
    let mut out = Vec::new();
    serialize::message(&msg, None, &mut out);
    // as C, nothing closes the trailers
    assert_eq!(
        out,
        b"POST / HTTP/1.1\r\ntransfer-encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\nt: 1\r\n"
    );
}

/// Whatever arrives, in whatever pieces, there is no panic and the output stays
/// within its capacity.
#[test]
fn arbitrary_input_does_no_harm() {
    let mut seed = 0x2545_f491_4f6c_dd1d_u64;
    let mut random = move |below: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % below as u64) as usize
    };
    let pieces: [&[u8]; 16] = [
        b"GET ",
        b"HTTP/1.1",
        b" 200 ",
        b"\r\n",
        b"\n",
        b"\r",
        b": ",
        b" ",
        b",",
        b";",
        b"Transfer-Encoding: chunked",
        b"Content-Length: 3",
        b"Connection: upgrade",
        b"http://a:80",
        b"5",
        b"\"",
    ];
    for _ in 0..20_000 {
        let mut input = Vec::new();
        for _ in 0..random(40) {
            match random(4) {
                0 => input.push(random(256) as u8),
                _ => input.extend_from_slice(pieces[random(pieces.len())]),
            }
        }
        let options = Options {
            accept: Violations(random(1 << 15) as u32),
            hardening: Hardening(random(1 << 19) as u32),
            max_headers: 1 + random(8),
            buffer_size: 100 + random(400),
            ..Options::default()
        };
        let mut parser = if random(2) == 0 {
            Parser::request(options)
        } else {
            Parser::response(options, Method::Get, None)
        };
        let capacity = options.buffer_size;
        let mut buffer = Vec::new();
        let mut rest = input.as_slice();
        loop {
            let take = random(30).min(rest.len()).min(capacity - buffer.len());
            buffer.extend_from_slice(&rest[..take]);
            rest = &rest[take..];
            let mut msg = Message::new(capacity);
            let Ok(parsed) = parser.parse(&mut buffer, &mut msg, capacity * 3 / 4) else {
                break;
            };
            assert!(msg.used() <= capacity);
            buffer.drain(..parsed.consumed);
            if parser.is_done() || rest.is_empty() || buffer.len() == capacity {
                break;
            }
        }
    }
}

/// A filter which holds the body back keeps its room too: the trailers wait for it and are not refused.
#[test]
fn trailers_wait_while_the_caller_holds_the_body() {
    let mut parser = Parser::response(Options::default(), Method::Get, None);
    let mut buffer =
        b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n1\r\na\r\n0\r\n".to_vec();
    let mut msg = Message::new(CAPACITY);
    let parsed = parser.parse(&mut buffer, &mut msg, LIMIT).expect("head");
    buffer.drain(..parsed.consumed);
    buffer.extend_from_slice(b"x-t: end\r\n\r\n");
    parser.set_held(true);
    let mut msg = Message::new(CAPACITY);
    let parsed = parser.parse(&mut buffer, &mut msg, 4).expect("waits");
    assert_eq!((parsed.consumed, parsed.congested), (0, true));
    parser.set_held(false);
    assert!(parser.parse(&mut buffer, &mut msg, 4).is_err());
}

#[test]
fn errors_say_what_show_errors_needs() {
    let error = request(Options::default(), "GET / HTTP/1.1\r\nfo o: 1\r\n\r\n").unwrap_err();
    assert!(!error.in_body && !error.unmarked && error.overtaken == 0);
    let chunked = "POST / HTTP/1.1\r\ntransfer-encoding: chunked\r\n\r\nzz\r\n";
    assert!(request(Options::default(), chunked).unwrap_err().in_body);
    let websocket = "GET / HTTP/1.1\r\nconnection: upgrade\r\nupgrade: websocket\r\n\r\n";
    assert!(request(Options::default(), websocket).unwrap_err().unmarked);
    // A key let pass is recorded, then the other violation again.
    let options = Options {
        accept: Violations(Violations::WEBSOCKET_KEY.0 | Violations::URL_NON_ASCII.0),
        ..Options::default()
    };
    let both = websocket.replace("GET /", "GET /\u{e9}");
    let (parsed, _) = request(options, &both).expect("accepted");
    assert_eq!(parsed.overtaken, 1);
    // Each of the two is a glitch, a head which is taken without any none.
    assert_eq!(parsed.glitches, 2);
    let (parsed, _) = request(options, websocket).expect("accepted");
    assert_eq!(parsed.glitches, 1);
    let (parsed, _) = request(options, "GET / HTTP/1.1\r\n\r\n").expect("accepted");
    assert_eq!(parsed.glitches, 0);
}

#[test]
fn a_response_below_100_ends_without_another_head() {
    let options = Options {
        accept: Violations::STATUS_SHORT,
        ..Options::default()
    };
    let mut parser = Parser::response(options, Method::Get, None);
    let (_, msg) =
        run(&mut parser, "HTTP/1.1 1 OK\r\ncontent-length: 0\r\n\r\n").expect("accepted");
    assert!(parser.is_done() && msg.eom());
}

#[test]
fn a_close_asked_by_an_interim_response_holds() {
    let mut parser = Parser::response(Options::default(), Method::Get, None);
    let buffer = b"HTTP/1.1 100 Continue\r\nConnection: close\r\n\r\n\
                   HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    let mut msg = Message::new(CAPACITY);
    parser
        .parse(&mut buffer.to_vec(), &mut msg, LIMIT)
        .expect("accepted");
    assert!(parser.interim_close());
}

#[test]
fn the_end_of_a_chunked_body_waits_for_room_behind_its_last_data() {
    let mut parser = Parser::response(Options::default(), Method::Get, None);
    run(
        &mut parser,
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
    )
    .expect("head");
    let mut buffer = b"5\r\nhello\r\n0\r\n\r\n".to_vec();
    // Room for the data block and its descriptor, and 8 bytes: a block for
    // the end takes 9.
    let mut msg = Message::new(8 + 5 + 8);
    let parsed = parser.parse(&mut buffer, &mut msg, LIMIT).expect("data");
    assert!(parsed.congested && !msg.eom());
    assert_eq!(parsed.consumed, buffer.len() - 2);
    buffer.drain(..parsed.consumed);
    let mut msg = Message::new(CAPACITY);
    parser.parse(&mut buffer, &mut msg, LIMIT).expect("end");
    assert!(parser.is_done() && msg.eom());
}
