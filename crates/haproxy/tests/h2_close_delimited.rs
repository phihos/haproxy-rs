//! A response without a length, which its server's close ends while the client's
//! window is shut: the end leaves with the last DATA frame, not in one of its own.
#![allow(clippy::unwrap_used)]

mod common;

use std::io::{Read, Write};
use std::process::Stdio;
use std::thread;
use std::time::Duration;

use common::{Files, accept, connect, front, server, start};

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
fn the_end_of_a_close_delimited_response_goes_with_its_data() {
    let (server, port) = server();
    let front = front();
    let mut files = Files::new();
    let text = format!(
        "defaults\n mode http\n timeout client 10s\n timeout server 10s\n \
         timeout connect 10s\nlisten l\n bind {front} proto h2\n server s 127.0.0.1:{port}\n"
    );
    let config = files.write("ends.cfg", front, &text);
    let _proxy = start(&config, Stdio::null());
    let mut client = connect(front);

    // No room for any DATA yet (SETTINGS_INITIAL_WINDOW_SIZE 0).
    let mut request = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    request.extend(frame(4, 0, 0, &[0, 4, 0, 0, 0, 0]));
    let head = block(&[
        (":method", "GET"),
        (":scheme", "http"),
        (":path", "/"),
        (":authority", "h"),
    ]);
    request.extend(frame(1, 5, 1, &head));
    client.write_all(&request).unwrap();
    let mut peer = accept(&server);
    let mut got = [0; 1024];
    assert_ne!(peer.read(&mut got).unwrap(), 0);
    let mut response = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
    response.resize(response.len() + 30_000, b'y');
    peer.write_all(&response).unwrap();
    drop(peer);
    thread::sleep(Duration::from_millis(200));
    let mut update = frame(8, 0, 0, &100_000_u32.to_be_bytes());
    update.extend(frame(8, 0, 1, &100_000_u32.to_be_bytes()));
    client.write_all(&update).unwrap();

    // The DATA frames, up to the one which ends the stream.
    let mut data: Vec<(usize, bool)> = Vec::new();
    let mut have = Vec::new();
    let mut part = [0; 16384];
    while data.last().is_none_or(|&(_, ends)| !ends) {
        while have.len() >= 9 {
            let length = u32::from_be_bytes([0, have[0], have[1], have[2]]) as usize;
            if have.len() < 9 + length {
                break;
            }
            if have[3] == 0 {
                data.push((length, have[4] & 1 != 0));
            }
            have.drain(..9 + length);
        }
        if data.last().is_some_and(|&(_, ends)| ends) {
            break;
        }
        let count = client.read(&mut part).unwrap();
        assert_ne!(count, 0, "closed after {data:?}");
        have.extend_from_slice(&part[..count]);
    }
    assert_eq!(
        data.iter().map(|&(length, _)| length).sum::<usize>(),
        30_000
    );
    assert!(data.iter().all(|&(length, _)| length != 0), "{data:?}");
}
