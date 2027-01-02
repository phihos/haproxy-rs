//! A `mode haterm` stream of HTTP/2 which gives its request up (`?t=` with
//! `?A=1`, `timeout client`) is gone for the multiplexer too: the trailers
//! which waited behind its body find a closed stream, which ends the
//! connection.
#![allow(clippy::unwrap_used)]

mod common;

use std::io::{Read, Write};
use std::process::Stdio;

use common::{Files, connect, front, start};

fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut frame = u32::try_from(payload.len()).unwrap().to_be_bytes()[1..].to_vec();
    frame.extend_from_slice(&[kind, flags]);
    frame.extend_from_slice(&stream.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

/// A header block of literals without indexing.
fn block(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut block = Vec::new();
    for (name, value) in fields {
        block.push(0);
        for text in [name, value] {
            block.push(u8::try_from(text.len()).unwrap());
            block.extend_from_slice(text.as_bytes());
        }
    }
    block
}

#[test]
fn trailers_behind_a_given_up_request_end_the_connection() {
    let front = front();
    let mut files = Files::new();
    let text = format!(
        "defaults\n mode haterm\n timeout client 500ms\nfrontend f\n bind {front} proto h2\n"
    );
    let config = files.write("released.cfg", front, &text);
    let _proxy = start(&config, Stdio::null());
    let mut client = connect(front);

    let mut request = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    request.extend(frame(4, 0, 0, &[]));
    let head = block(&[
        (":method", "POST"),
        (":scheme", "http"),
        (":path", "/?t=1&A=1"),
        (":authority", "h"),
        ("content-length", "16000"),
    ]);
    request.extend(frame(1, 4, 1, &head));
    request.extend(frame(0, 0, 1, &[b'a'; 16000]));
    request.extend(frame(1, 5, 1, &block(&[("x-t", "1")])));
    client.write_all(&request).unwrap();

    let mut got = Vec::new();
    client.read_to_end(&mut got).unwrap();
    // GOAWAY: last stream 1, STREAM_CLOSED.
    let goaway = frame(7, 0, 0, &[0, 0, 0, 1, 0, 0, 0, 5]);
    assert!(
        got.windows(goaway.len()).any(|w| w == goaway),
        "no GOAWAY in {got:?}"
    );
}
