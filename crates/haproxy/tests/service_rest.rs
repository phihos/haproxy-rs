//! Requests with a body which the statistics page answers: one whose rest is waited
//! for in vain leaves it to the connection, and one which ends short of its length
//! over HTTP/2 is refused with 400, not served.
#![allow(clippy::unwrap_used)]

mod common;

use std::io::{Read, Write};
use std::process::Stdio;
use std::thread;
use std::time::Duration;

use common::{Files, connect, front, start};

#[test]
fn the_rest_of_a_request_is_read_after_the_stream_has_timed_out() {
    let front = front();
    let text = format!(
        "defaults\n mode http\n timeout client 30s\n timeout server 30s\n timeout connect 30s\n\
         listen l\n bind {front}\n http-request set-timeout client 100ms\n \
         stats enable\n stats uri /u\n"
    );
    let mut files = Files::new();
    let config = files.write("service-rest.cfg", front, &text);
    let _proxy = start(&config, Stdio::null());
    let mut client = connect(front);
    client
        .write_all(b"POST /u HTTP/1.1\r\nhost: h\r\ncontent-length: 8\r\n\r\nac")
        .unwrap();
    thread::sleep(Duration::from_millis(600));
    client
        .write_all(b"tion=xGET /u HTTP/1.1\r\nhost: h\r\nconnection: close\r\n\r\n")
        .unwrap();
    let mut got = Vec::new();
    client.read_to_end(&mut got).unwrap();
    let got = String::from_utf8_lossy(&got);
    assert!(got.starts_with("HTTP/1.1 303"), "{got}");
    assert!(got.contains("HTTP/1.1 200 OK"), "{got}");
}

fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = (payload.len() as u32).to_be_bytes()[1..].to_vec();
    out.extend([kind, flags]);
    out.extend(stream.to_be_bytes());
    out.extend(payload);
    out
}

#[test]
fn a_body_which_ends_short_of_its_length_is_not_a_request() {
    let (front, cli) = (front(), front());
    let text = format!(
        "global\n stats socket {cli}\ndefaults\n mode http\n timeout client 5s\n timeout server 5s\n timeout connect 5s\n\
         listen l\n bind {front} proto h2\n option http-buffer-request\n \
         stats enable\n stats uri /u\n stats admin if TRUE\n"
    );
    let mut files = Files::new();
    let config = files.write("service-short.cfg", front, &text);
    let _proxy = start(&config, Stdio::null());
    let mut head = Vec::new();
    for (name, value) in [
        (":method", "POST"),
        (":scheme", "http"),
        (":path", "/u"),
        (":authority", "h"),
        ("content-length", "40"),
    ] {
        head.extend([0, name.len() as u8]);
        head.extend(name.as_bytes());
        head.push(value.len() as u8);
        head.extend(value.as_bytes());
    }
    let mut client = connect(front);
    let mut sent = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    sent.extend(frame(4, 0, 0, b""));
    sent.extend(frame(1, 4, 1, &head));
    client.write_all(&sent).unwrap();
    thread::sleep(Duration::from_millis(100));
    client.write_all(&frame(0, 1, 1, b"0123456789")).unwrap();
    thread::sleep(Duration::from_millis(300));
    let mut asked = connect(cli);
    asked.write_all(b"show stat\n").unwrap();
    let mut said = String::new();
    asked.read_to_string(&mut said).unwrap();
    let column = said
        .lines()
        .next()
        .unwrap()
        .split(',')
        .position(|name| name == "hrsp_4xx")
        .unwrap();
    let row = said.lines().find(|l| l.starts_with("l,FRONTEND,")).unwrap();
    assert_eq!(row.split(',').nth(column), Some("1"), "{row}");
}

/// C's buffer holds what came with the head before the service runs: it neither ends the wait for the
/// rest nor resets the stream, and the empty frame which ends the request is a byte of `bin`.
#[test]
fn the_body_which_came_with_the_head_does_not_end_the_wait_for_the_rest() {
    let (front, cli) = (front(), front());
    let mut files = Files::new();
    let script = files.write(
        "service-held.lua",
        front,
        "core.register_service('ok', 'http', function(a) a:set_status(200) \
         a:add_header('content-length', '2') a:start_response() a:send('ok') end)\n",
    );
    let text = format!(
        "global\n stats socket {cli}\n lua-load {}\ndefaults\n mode http\n timeout client 5s\n \
         timeout server 5s\n timeout connect 5s\nfrontend l\n bind {front} proto h2\n \
         http-request use-service lua.ok\n",
        script.display()
    );
    let config = files.write("service-held.cfg", front, &text);
    let _proxy = start(&config, Stdio::null());
    let mut head = Vec::new();
    for (name, value) in [
        (":method", "POST"),
        (":scheme", "http"),
        (":path", "/u"),
        (":authority", "a"),
        ("content-length", "10"),
    ] {
        head.extend([0, name.len() as u8]);
        head.extend(name.as_bytes());
        head.push(value.len() as u8);
        head.extend(value.as_bytes());
    }
    let mut client = connect(front);
    let mut sent = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    sent.extend(frame(4, 0, 0, b""));
    sent.extend(frame(1, 4, 1, &head));
    sent.extend(frame(0, 0, 1, b"0123456789"));
    client.write_all(&sent).unwrap();
    thread::sleep(Duration::from_millis(300));
    client.write_all(&frame(0, 1, 1, b"")).unwrap();
    client
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let mut got = Vec::new();
    let _ = client.read_to_end(&mut got);
    let mut rest = &got[..];
    while rest.len() >= 9 {
        assert_ne!(rest[3], 3, "the stream was reset: {got:?}");
        let length = u32::from_be_bytes([0, rest[0], rest[1], rest[2]]);
        rest = &rest[9 + length as usize..];
    }
    let mut asked = connect(cli);
    asked.write_all(b"show stat\n").unwrap();
    let mut said = String::new();
    asked.read_to_string(&mut said).unwrap();
    let column = said
        .lines()
        .next()
        .unwrap()
        .split(',')
        .position(|name| name == "bin")
        .unwrap();
    let row = said.lines().find(|l| l.starts_with("l,FRONTEND,")).unwrap();
    assert_eq!(row.split(',').nth(column), Some("75"), "{row}");
}

/// A `mode haterm` frontend answers a whole request in one go, its `100` and the response: the stream
/// read with it comes behind both.
#[test]
fn haterm_answers_a_whole_request_before_the_next_stream() {
    let front = front();
    let text =
        format!("defaults\n mode haterm\n timeout client 5s\nfrontend f\n bind {front} proto h2\n");
    let mut files = Files::new();
    let config = files.write("haterm-order.cfg", front, &text);
    let _proxy = start(&config, Stdio::null());
    let head = |expects: bool| {
        let mut out = Vec::new();
        let expect = expects.then_some(("expect", "100-continue"));
        let fields = [
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            (":authority", "a"),
        ];
        for (name, value) in fields.into_iter().chain(expect) {
            out.extend([0, name.len() as u8]);
            out.extend(name.as_bytes());
            out.push(value.len() as u8);
            out.extend(value.as_bytes());
        }
        out
    };
    let mut client = connect(front);
    let mut sent = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    sent.extend(frame(4, 0, 0, b""));
    sent.extend(frame(1, 5, 1, &head(true)));
    sent.extend(frame(1, 5, 3, &head(false)));
    client.write_all(&sent).unwrap();
    let mut streams = Vec::new();
    while streams.len() < 3 {
        let mut header = [0; 9];
        client.read_exact(&mut header).unwrap();
        let length = u32::from_be_bytes([0, header[0], header[1], header[2]]);
        client.read_exact(&mut vec![0; length as usize]).unwrap();
        if header[3] == 1 {
            streams.push(header[8]);
        }
    }
    assert_eq!(streams, [1, 1, 3]);
}
