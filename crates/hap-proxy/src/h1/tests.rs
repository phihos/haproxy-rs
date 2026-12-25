use std::sync::Arc;

use hap_http::h1::serialize::CaseMap;
use hap_http::h1::{MsgFlags, Options, Parser};
use hap_http::message::Message;
use hap_http::method::Method;

use super::{Exchange, Modes, Want, Writer};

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
