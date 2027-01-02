use std::sync::Arc;

use hap_http::h1::serialize::CaseMap;
use hap_http::h1::{MsgFlags, Options, Parser};
use hap_http::message::{Block, Message};
use hap_http::method::Method;

use super::{Exchange, Modes, Passage, Want, Writer};

fn parsed(mut parser: Parser, input: &str) -> Message {
    let mut input = input.as_bytes().to_vec();
    let mut message = Message::new(16_000);
    parser
        .parse(&mut input, &mut message, 15_000)
        .expect("parses");
    message
}

fn request(text: &str) -> Message {
    parsed(Parser::request(Options::default()), text)
}

fn response(text: &str) -> Message {
    parsed(
        Parser::response(Options::default(), Method::Get, None),
        text,
    )
}

fn write(
    writer: &mut Writer,
    exchange: &mut Exchange,
    message: &mut Message,
) -> Result<String, String> {
    let mut out = Vec::new();
    let written = writer.write(exchange, message, 0, false, &mut out);
    let out = String::from_utf8_lossy(&out).into_owned();
    match written {
        Ok(()) => Ok(out),
        Err(_) => Err(out),
    }
}

fn to_server(modes: Modes, text: &str) -> (String, Want) {
    let mut exchange = Exchange::default();
    exchange.modes = modes;
    let out = write(&mut Writer::new(false), &mut exchange, &mut request(text));
    (out.expect("written"), exchange.want)
}

#[test]
fn the_server_connection_mode() {
    let get = "GET / HTTP/1.1\r\nhost: a\r\n\r\n";
    let close = Modes {
        force_close: true,
        ..Modes::default()
    };
    let pretend = Modes {
        pretend_keepalive: true,
        ..close
    };
    let (out, want) = to_server(Modes::default(), get);
    assert_eq!((out.as_str(), want), (get, Want::KeepAlive));
    let (out, want) = to_server(close, get);
    assert_eq!(
        out,
        "GET / HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\r\n"
    );
    assert_eq!(want, Want::Close);
    let (out, want) = to_server(pretend, get);
    assert_eq!((out.as_str(), want), (get, Want::Close));
    let (out, _) = to_server(pretend, "GET / HTTP/1.0\r\n\r\n");
    assert_eq!(out, "GET / HTTP/1.0\r\nconnection: keep-alive\r\n\r\n");
}

#[test]
fn a_frontend_which_closes_says_so() {
    let mut exchange = Exchange::default();
    exchange.modes.force_close = true;
    exchange.client_request(Method::Get, MsgFlags(MsgFlags::VER_11), false);
    let mut message = response("HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok");
    let out = write(&mut Writer::new(true), &mut exchange, &mut message).expect("written");
    assert_eq!(
        out,
        "HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok"
    );
}

#[test]
fn trailers_are_dropped_and_names_respelled() {
    let text =
        "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\nok\r\n0\r\nx-t: 1\r\n\r\n";
    let mut map = CaseMap::default();
    map.insert(b"transfer-encoding", b"Transfer-Encoding");
    let mut writer = Writer::new(true);
    writer.case_map = Some(Arc::new(map));
    writer.drop_trailers = true;
    let mut exchange = Exchange::default();
    exchange.client_request(Method::Get, MsgFlags(MsgFlags::VER_11), false);
    let out = write(&mut writer, &mut exchange, &mut response(text)).expect("written");
    assert_eq!(
        out,
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n"
    );
}

#[test]
fn a_body_behind_an_interim_status_is_not_written() {
    let mut message = response("HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok");
    message
        .replace_response_status(b"102", Some(b"Processing"))
        .expect("room");
    let mut exchange = Exchange::default();
    exchange.client_request(Method::Get, MsgFlags(MsgFlags::VER_11), false);
    let head = write(&mut Writer::new(true), &mut exchange, &mut message).expect_err("refused");
    assert_eq!(head, "HTTP/1.1 102 Processing\r\ncontent-length: 2\r\n\r\n");
}

#[test]
fn only_the_proxy_names_the_server() {
    let mut message = request("GET / HTTP/1.1\r\nX-Srv: evil\r\nB: 2\r\n\r\n");
    let mut writer = Writer::new(false);
    writer.server_name = Some(Arc::from(&b"x-srv"[..]));
    let mut out = Vec::new();
    writer
        .write(&mut Exchange::default(), &mut message, 0, false, &mut out)
        .expect("written");
    let at = writer.server_name_at.expect("a place for the name");
    assert_eq!(&out[..at], b"GET / HTTP/1.1\r\nb: 2\r\n");
    assert_eq!(&out[at..], b"\r\n");
}

/// A request whose `content-length` a rule has set to `length`, its head and
/// `bytes` of its body written by one call.
fn resized(length: &str, bytes: &str) -> (Writer, Exchange, Result<String, String>) {
    let text = format!("POST / HTTP/1.1\r\ncontent-length: {length}\r\n\r\n{bytes}");
    let mut writer = Writer::new(false);
    let mut exchange = Exchange::default();
    let out = write(&mut writer, &mut exchange, &mut request(&text));
    (writer, exchange, out)
}

fn part(data: &str, end: bool) -> Message {
    let mut message = Message::new(16_000);
    message
        .push(Block::Data(data.as_bytes().to_vec()))
        .expect("fits");
    if end {
        message.set_eom();
    }
    message
}

#[test]
fn a_body_longer_than_announced_fails_without_its_data() {
    let head = "POST / HTTP/1.1\r\ncontent-length: 2\r\n\r\n";
    let (mut writer, mut exchange, out) = resized("2", "");
    assert_eq!(out.as_deref(), Ok(head));
    let out = write(&mut writer, &mut exchange, &mut part("abc", false));
    assert_eq!(out, Err(String::new()));
}

#[test]
fn a_body_shorter_than_announced() {
    // Copied straight through, the data goes out first.
    for (fast_forward, sent) in [(true, "abc"), (false, "")] {
        let (mut writer, mut exchange, _) = resized("10", "");
        writer.fast_forward = fast_forward;
        let out = write(&mut writer, &mut exchange, &mut part("abc", true));
        assert_eq!(out, Err(sent.to_owned()));
    }
}

#[test]
fn what_follows_the_announced_length_of_a_later_part_is_dropped() {
    let (mut writer, mut exchange, _) = resized("2", "");
    let out = write(&mut writer, &mut exchange, &mut part("ab", false));
    assert_eq!(out.as_deref(), Ok("ab"));
    assert!(!writer.cut);
    let out = write(&mut writer, &mut exchange, &mut part("c", true));
    assert_eq!(out.as_deref(), Ok(""));
    assert!(writer.cut && writer.is_done());
}

#[test]
fn a_header_which_cannot_be_written_takes_the_others_with_it() {
    let mut message = request("GET / HTTP/1.1\r\nhost: a\r\ncontent-length: 0\r\n\r\n");
    let mut out = Vec::new();
    let mut writer = Writer::new(false);
    let mut at = message
        .find_header(b"content-length", None, false)
        .expect("there");
    message
        .replace_header_value(&mut at, b"abc", false)
        .expect("fits");
    let written = writer.write(&mut Exchange::default(), &mut message, 0, false, &mut out);
    assert!(written.is_err());
    assert_eq!(out, b"GET / HTTP/1.1\r\n");
}

/// Data which passes through a pipe: the writer counts it, and the line end of
/// a chunk goes with what comes next.
#[test]
fn what_passes_the_writer_is_counted() {
    let mut parser = Parser::response(Options::default(), Method::Get, None);
    let mut input = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r\nab".to_vec();
    let mut message = Message::new(16_000);
    let read = parser.parse(&mut input, &mut message, 15_000).unwrap();
    input.drain(..read.consumed);
    assert_eq!(parser.body_left(), Some(3));
    let mut exchange = Exchange::default();
    exchange.request_flags = MsgFlags::VER_11 | MsgFlags::CONN_KAL;
    let mut writer = Writer::new(false);
    let mut out = Vec::new();
    writer
        .write(&mut exchange, &mut message, 3, false, &mut out)
        .unwrap();
    assert!(out.ends_with(b"5\r\nab"));
    assert_eq!(writer.body_room(&exchange), Some(3));
    parser.pass_body(3);
    writer.pass_body(3);
    assert_eq!(
        (parser.body_left(), writer.body_room(&exchange)),
        (None, None)
    );
    input.extend_from_slice(b"\r\n0\r\n\r\n");
    parser.parse(&mut input, &mut message, 15_000).unwrap();
    out.clear();
    writer
        .write(&mut exchange, &mut message, 0, false, &mut out)
        .unwrap();
    assert_eq!(out, b"\r\n0\r\n\r\n");
}

/// Three quarters of the threshold, rounded up, ends keep-alive; the whole
/// of it the connection.
#[test]
fn glitch_thresholds() {
    let judge = |threshold, total| {
        super::GlitchLimit {
            threshold,
            max_idle: 100,
        }
        .judge(total)
    };
    use super::Glitched::{Closes, Fails, Tolerated};
    assert_eq!(judge(0, 100), Tolerated);
    assert_eq!(judge(1, 1), Fails);
    assert_eq!(judge(2, 1), Closes);
    assert_eq!(judge(2, 2), Fails);
    assert_eq!(judge(4, 2), Tolerated);
    assert_eq!(judge(4, 3), Closes);
    assert_eq!(judge(4, 4), Fails);
}

/// A writer of a chunked request whose head has gone.
fn chunked_request() -> (Writer, Exchange) {
    let (mut writer, mut exchange) = (Writer::new(false), Exchange::default());
    let mut head = request("POST / HTTP/1.1\r\nhost: a\r\ntransfer-encoding: chunked\r\n\r\n");
    write(&mut writer, &mut exchange, &mut head).expect("written");
    (writer, exchange)
}

#[test]
fn what_is_held_back_at_the_server() {
    let (mut writer, mut exchange) = chunked_request();
    assert!(!writer.holds(&exchange, Passage::WithHead, false));
    // Forwarded data goes as what went before it, which the stream decides.
    assert!(!writer.holds(&exchange, Passage::Forwarded, false));
    assert!(writer.holds(&exchange, Passage::Stream, false));
    assert!(writer.holds(&exchange, Passage::Forwarded, false));
    assert!(!writer.holds(&exchange, Passage::Stream, true));
    let mut end = part("x", true);
    write(&mut writer, &mut exchange, &mut end).expect("written");
    assert!(!writer.holds(&exchange, Passage::Stream, false));
}

#[test]
fn a_forwarded_chunk_is_closed_by_what_follows() {
    let (mut writer, mut exchange) = chunked_request();
    writer.passes(Passage::Forwarded);
    let out = write(&mut writer, &mut exchange, &mut part("abc", false));
    assert_eq!(out.as_deref(), Ok("3\r\nabc"));
    writer.passes(Passage::Stream);
    let out = write(&mut writer, &mut exchange, &mut part("de", false));
    assert_eq!(out.as_deref(), Ok("\r\n2\r\nde\r\n"));
    writer.passes(Passage::Forwarded);
    let out = write(&mut writer, &mut exchange, &mut part("f", false));
    assert_eq!(out.as_deref(), Ok("1\r\nf"));
    writer.passes(Passage::Stream);
    let mut end = Message::new(16_000);
    end.set_eom();
    let out = write(&mut writer, &mut exchange, &mut end);
    assert_eq!(out.as_deref(), Ok("\r\n0\r\n\r\n"));
}

/// Every request which waits for its response holds this future.
#[test]
fn a_read_with_a_limit_holds_its_timer_and_the_read_only() {
    let mut reader = crate::h1::Reader::new(tokio::io::empty(), 16 * 1024);
    let read = std::mem::size_of_val(&reader.fill());
    let limited = std::mem::size_of_val(&reader.fill_before(None, None));
    assert!(limited <= std::mem::size_of::<crate::runtime::timer::Sleep>() + read + 8);
}
