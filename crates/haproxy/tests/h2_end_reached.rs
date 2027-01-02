//! An HTTP/2 client which ends its side behind requests that are not taken at
//! once: the streams made of them are told that it has gone, as the ones before
//! (`H2_CF_END_REACHED`), and none waits for its server until the timeout.
#![allow(clippy::unwrap_used)]

mod common;

use std::fs::File;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use common::{Files, LIMIT, connect, front, server, start};

/// Above what any case needs, far below the timeouts of the proxy.
const SOON: Duration = Duration::from_secs(10);

fn frame(kind: u8, flags: u8, sid: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = (payload.len() as u32).to_be_bytes()[1..].to_vec();
    out.extend_from_slice(&[kind, flags]);
    out.extend_from_slice(&sid.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// A whole GET of `/w`, which the server never answers.
fn request(sid: u32) -> Vec<u8> {
    frame(1, 5, sid, b"\x82\x86\x04\x02/w\x01\x01h")
}

fn reset(sid: u32) -> Vec<u8> {
    frame(3, 0, sid, &8u32.to_be_bytes())
}

/// What the client's `sent` leaves open: the connections of the server which
/// are still there [`SOON`] after the proxy has closed the client's.
fn left_open(global: &str, sent: &[u8]) -> usize {
    let (server, port) = server();
    let open = Arc::new(AtomicUsize::new(0));
    let counted = open.clone();
    thread::spawn(move || {
        while let Ok((mut peer, _)) = server.accept() {
            counted.fetch_add(1, Ordering::SeqCst);
            let counted = counted.clone();
            thread::spawn(move || {
                let mut buffer = [0; 4096];
                while peer.read(&mut buffer).is_ok_and(|n| n != 0) {}
                counted.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    let front = front();
    let mut files = Files::new();
    let config = files.write(
        "h2-end.cfg",
        front,
        &format!(
            "global\n nbthread 1\n{global}defaults\n mode http\n timeout client 60s\n \
             timeout server 60s\n timeout connect 5s\n\
             frontend f\n bind {front} proto h2\n default_backend b\n\
             backend b\n server s 127.0.0.1:{port}\n"
        ),
    );
    let _proxy = start(&config, Stdio::null());
    let mut client: TcpStream = connect(front);
    let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    out.extend(frame(4, 0, 0, b""));
    client.write_all(&out).unwrap();
    // The proxy's SETTINGS: what follows is read apart from the preface.
    let mut buffer = [0; 4096];
    assert!(client.read(&mut buffer).unwrap() != 0);
    client.write_all(sent).unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    client.set_read_timeout(Some(SOON)).unwrap();
    while client.read(&mut buffer).unwrap() != 0 {}
    let end = Instant::now() + LIMIT.min(SOON);
    while open.load(Ordering::SeqCst) != 0 && Instant::now() < end {
        thread::sleep(Duration::from_millis(20));
    }
    open.load(Ordering::SeqCst)
}

#[test]
fn requests_left_over_by_the_frames_at_once() {
    let sent: Vec<u8> = (0..5).flat_map(|n| request(1 + 2 * n)).collect();
    assert_eq!(left_open(" tune.h2.fe.max-frames-at-once 1\n", &sent), 0);
}

/// The last HEADERS waits for a stream to leave, which is the last one: nothing
/// is made of it.
#[test]
fn a_request_held_at_the_limit_of_streams() {
    let sent = [request(1), reset(1), request(3), reset(3), request(5)].concat();
    assert_eq!(
        left_open(" tune.h2.fe.max-concurrent-streams 1\n", &sent),
        0
    );
}

/// Streams which have left between two turns of `max-frames-at-once` do not
/// take the rest of the requests with them.
#[test]
fn answered_requests_do_not_drop_the_ones_left_over() {
    let front = front();
    let mut files = Files::new();
    let config = files.write(
        "h2-end-answered.cfg",
        front,
        &format!(
            "global\n nbthread 1\n log stdout format raw daemon\n \
             tune.h2.fe.max-frames-at-once 1\n\
             defaults\n mode http\n log global\n log-format 'one %ST'\n \
             timeout client 60s\n\
             frontend f\n bind {front} proto h2\n http-request return status 200\n"
        ),
    );
    let log = config.with_extension("log");
    let _proxy = start(&config, Stdio::from(File::create(&log).unwrap()));
    let lines = || {
        let text = std::fs::read_to_string(&log).unwrap_or_default();
        text.matches("one 200").count()
    };
    let mut client: TcpStream = connect(front);
    let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    out.extend(frame(4, 0, 0, b""));
    client.write_all(&out).unwrap();
    let mut buffer = [0; 4096];
    assert!(client.read(&mut buffer).unwrap() != 0);
    let sent: Vec<u8> = (0..5).flat_map(|n| request(1 + 2 * n)).collect();
    client.write_all(&sent).unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    client.set_read_timeout(Some(SOON)).unwrap();
    while client.read(&mut buffer).unwrap() != 0 {}
    let end = Instant::now() + SOON;
    while lines() != 5 && Instant::now() < end {
        thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(lines(), 5);
}
