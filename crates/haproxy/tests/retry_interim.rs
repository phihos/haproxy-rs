//! An interim response of an HTTP/2 server which comes with a status to send
//! the request again for goes with that response, as it does for HTTP/1.
#![allow(clippy::unwrap_used)]

mod common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::Stdio;
use std::thread;

use common::{Files, connect, front, server, start};

fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut frame = (payload.len() as u32).to_be_bytes()[1..].to_vec();
    frame.extend([kind, flags]);
    frame.extend(stream.to_be_bytes());
    frame.extend(payload);
    frame
}

/// A head of `:status` alone, a literal field without indexing.
fn head(stream: u32, flags: u8, status: &str) -> Vec<u8> {
    let mut block = vec![0, 7];
    block.extend(b":status");
    block.push(status.len() as u8);
    block.extend(status.as_bytes());
    frame(1, flags, stream, &block)
}

/// Answers each request with `103` and `503`, written together.
fn answer(mut peer: TcpStream) -> Option<()> {
    let mut preface = [0; 24];
    peer.read_exact(&mut preface).ok()?;
    peer.write_all(&frame(4, 0, 0, &[])).ok()?;
    loop {
        let mut header = [0; 9];
        peer.read_exact(&mut header).ok()?;
        let length = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
        let stream = u32::from_be_bytes([header[5], header[6], header[7], header[8]]);
        let mut payload = vec![0; length];
        peer.read_exact(&mut payload).ok()?;
        match header[3] {
            4 if header[4] & 1 == 0 => peer.write_all(&frame(4, 1, 0, &[])).ok()?,
            1 => {
                let mut answer = head(stream, 4, "103");
                answer.extend(head(stream, 4, "503"));
                answer.extend(frame(0, 1, stream, b"no"));
                peer.write_all(&answer).ok()?;
            }
            _ => {}
        }
    }
}

#[test]
fn only_the_last_attempts_interim_response_reaches_the_client() {
    let (origin, port) = server();
    thread::spawn(move || {
        for peer in origin.incoming().flatten() {
            thread::spawn(move || answer(peer));
        }
    });
    let front = front();
    let mut files = Files::new();
    let config = files.write(
        "retry.cfg",
        front,
        &format!(
            "global\n nbthread 1\ndefaults\n mode http\n timeout client 20s\n \
             timeout server 5s\n timeout connect 5s\nlisten f\n bind {front}\n retries 2\n \
             retry-on 503\n http-reuse never\n server s 127.0.0.1:{port} proto h2\n"
        ),
    );
    let _proxy = start(&config, Stdio::null());
    let mut client = connect(front);
    client
        .write_all(b"GET / HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\r\n")
        .unwrap();
    let mut got = String::new();
    client.read_to_string(&mut got).unwrap();
    assert_eq!(got.matches("HTTP/1.1 103").count(), 1, "{got}");
    assert_eq!(got.matches("HTTP/1.1 503").count(), 1, "{got}");
}
