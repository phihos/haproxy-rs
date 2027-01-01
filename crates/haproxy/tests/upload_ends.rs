//! How an upload ends, towards the server and against its time.

#![allow(clippy::unwrap_used)]

mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::process::Stdio;
use std::thread;
use std::time::{Duration, Instant};

use common::{Files, accept, connect, front, server, start, within};

const TIMEOUT: Duration = Duration::from_millis(250);
const PAUSE: Duration = Duration::from_millis(100);

#[test]
fn a_chunk_which_came_apart_leaves_each_piece_sent_starting_the_time_anew() {
    let (server, to) = server();
    let front = front();
    let mut files = Files::new();
    let config = files.write(
        "upload-ends.cfg",
        front,
        &format!(
            "defaults\n mode http\n timeout client 5s\n timeout connect 5s\n timeout server {}ms\n\
             listen l\n bind {front}\n server s 127.0.0.1:{to}\n",
            TIMEOUT.as_millis()
        ),
    );
    let _proxy = start(&config, Stdio::null());
    let quiet = thread::spawn(move || {
        let mut conn = accept(&server);
        let mut part = [0; 4096];
        while conn.read(&mut part).is_ok_and(|n| n > 0) {}
    });
    let mut client = connect(front);
    client
        .write_all(b"POST / HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n1\r\n")
        .unwrap();
    thread::sleep(PAUSE);
    client.write_all(b"x\r\n").unwrap();
    for _ in 0..6 {
        thread::sleep(PAUSE);
        client.write_all(b"1\r\nx\r\n").unwrap();
    }
    let sent = Instant::now();
    let mut line = String::new();
    BufReader::new(client).read_line(&mut line).unwrap();
    assert!(line.starts_with("HTTP/1.1 504 "), "{line}");
    assert!(sent.elapsed() > TIMEOUT / 2, "{:?}", sent.elapsed());
    within(|| quiet.join()).unwrap();
}

#[test]
fn an_unannounced_body_from_http2_ends_behind_a_filter() {
    let (server, to) = server();
    let front = front();
    let mut files = Files::new();
    let script = files.write(
        "h2-end.lua",
        front,
        "local F = {flags = filter.FLT_CFG_FL_HTX}\n\
         function F:new() return setmetatable({}, {__index = self}) end\n\
         function F:start_analyze(txn, chn) filter.register_data_filter(self, chn); return filter.CONTINUE end\n\
         function F:http_payload(txn, msg) end\n\
         core.register_filter(\"all\", F, function(c) return c end)\n",
    );
    let config = files.write(
        "h2-end.cfg",
        front,
        &format!(
            "global\n lua-load {}\ndefaults\n mode http\n timeout client 5s\n \
             timeout connect 5s\n timeout server 5s\nlisten l\n bind {front} proto h2\n \
             filter lua.all\n server s 127.0.0.1:{to}\n",
            script.display()
        ),
    );
    let _proxy = start(&config, Stdio::null());
    let mut client = connect(front);
    // The preface, `SETTINGS`, the head of a `POST` without a length and its body with the end.
    let mut request = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0".to_vec();
    request.extend_from_slice(b"\0\0\x06\x01\x04\0\0\0\x01\x83\x86\x84\x41\x01h");
    request.extend_from_slice(b"\0\0\x03\0\x01\0\0\0\x01abc");
    client.write_all(&request).unwrap();
    let mut peer = accept(&server);
    let mut got = Vec::new();
    let mut part = [0; 4096];
    while !got.ends_with(b"0\r\n\r\n") {
        let n = peer.read(&mut part).unwrap();
        assert!(n > 0, "{}", String::from_utf8_lossy(&got));
        got.extend_from_slice(&part[..n]);
    }
}

#[test]
fn a_server_gets_nothing_of_a_body_which_a_filter_meets_as_bad() {
    let (server, to) = server();
    let front = front();
    let mut files = Files::new();
    let config = files.write(
        "bad-body.cfg",
        front,
        &format!(
            "defaults\n mode http\n timeout client 5s\n timeout connect 5s\n timeout server 5s\n\
             listen l\n bind {front}\n filter trace quiet\n server s 127.0.0.1:{to}\n"
        ),
    );
    let _proxy = start(&config, Stdio::null());
    let received = thread::spawn(move || {
        let mut conn = accept(&server);
        let mut part = [0; 4096];
        let mut received = 0;
        loop {
            match conn.read(&mut part) {
                Ok(0) | Err(_) => return received,
                Ok(n) => received += n,
            }
        }
    });
    let mut client = connect(front);
    // More than one read takes, less than two: the second one meets the fault.
    let mut request =
        b"POST / HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n3c8c\r\n".to_vec();
    request.extend_from_slice(&[b'a'; 0x3c8c]);
    request.extend_from_slice(b"\r\nzz\r\n");
    client.write_all(&request).unwrap();
    let mut line = String::new();
    BufReader::new(client).read_line(&mut line).unwrap();
    assert!(line.starts_with("HTTP/1.1 400 "), "{line}");
    assert_eq!(within(|| received.join()).unwrap(), 0);
}
