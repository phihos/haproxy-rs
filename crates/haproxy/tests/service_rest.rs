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
