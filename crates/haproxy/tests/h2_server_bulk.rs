//! Large answers of an HTTP/2 server, many at once over few connections, all
//! arrive, also beside small ones, which make the connections' turns short: no
//! window update which the server waits for stays behind.
#![allow(clippy::unwrap_used)]

mod common;

use std::io::{Read, Write};
use std::net::{SocketAddrV4, TcpStream};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use common::{Files, connect, front, server, start, within};

const SIZE: usize = 1 << 20;
const CLIENTS: usize = 20;
const REQUESTS: usize = 40;

/// Reads a head, and returns it and what came behind it.
fn head(stream: &mut TcpStream) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut got = Vec::new();
    let mut buffer = [0; 4096];
    loop {
        if let Some(end) = got.windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = got.split_off(end + 4);
            return Some((got, rest));
        }
        match stream.read(&mut buffer) {
            Ok(n) if n != 0 => got.extend_from_slice(&buffer[..n]),
            _ => return None,
        }
    }
}

/// Answers the requests of a connection with [`SIZE`] bytes, or one for `/small`.
fn answer(mut stream: TcpStream) {
    let reply = |size: usize| {
        let mut reply = format!("HTTP/1.1 200 OK\r\ncontent-length: {size}\r\n\r\n").into_bytes();
        reply.resize(reply.len() + size, b'x');
        reply
    };
    let (large, small) = (reply(SIZE), reply(1));
    while let Some((request, _)) = head(&mut stream) {
        let small_one = request.starts_with(b"GET /small");
        if stream
            .write_all(if small_one { &small } else { &large })
            .is_err()
        {
            break;
        }
    }
}

/// How many of `requests` for `size` bytes of `path` got the whole answer.
fn client(to: SocketAddrV4, path: &str, size: usize, requests: usize) -> usize {
    let mut stream = connect(to);
    let mut buffer = vec![0; 1 << 16];
    for done in 0..requests {
        stream
            .write_all(format!("GET {path} HTTP/1.1\r\nhost: a\r\n\r\n").as_bytes())
            .unwrap();
        let Some((_, rest)) = head(&mut stream) else {
            return done;
        };
        let mut left = size - rest.len();
        while left != 0 {
            match stream.read(&mut buffer) {
                Ok(n) if n != 0 => left -= n,
                _ => return done,
            }
        }
    }
    requests
}

#[test]
fn large_answers_of_an_http2_server_all_arrive() {
    let (origin, port) = server();
    thread::spawn(move || {
        for stream in origin.incoming().flatten() {
            thread::spawn(move || answer(stream));
        }
    });
    let defaults = "global\n nbthread 1\ndefaults\n mode http\n timeout client 20s\n \
                    timeout server 5s\n timeout connect 5s\n http-reuse always\n";
    let (back, front) = (front(), front());
    let mut files = Files::new();
    let first = files.write(
        "back.cfg",
        back,
        &format!("{defaults}listen o\n bind {back} proto h2\n server s 127.0.0.1:{port}\n"),
    );
    let second = files.write(
        "front.cfg",
        front,
        &format!("{defaults}listen f\n bind {front}\n server s {back} proto h2\n"),
    );
    let _back = start(&first, Stdio::null());
    connect(back);
    let _front = start(&second, Stdio::null());
    let over = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&over);
    let small = thread::spawn(move || {
        while !seen.load(Ordering::Relaxed) {
            assert_eq!(client(front, "/small", 1, 10), 10);
        }
    });
    let clients: Vec<_> = (0..CLIENTS)
        .map(|_| thread::spawn(move || client(front, "/", SIZE, REQUESTS)))
        .collect();
    let whole = within(move || {
        clients
            .into_iter()
            .map(|c| c.join().unwrap())
            .sum::<usize>()
    });
    over.store(true, Ordering::Relaxed);
    assert_eq!(whole, CLIENTS * REQUESTS);
    within(move || small.join()).unwrap();
}
