//! What a client and the log see of messages which filters pass on in parts.

#![allow(clippy::unwrap_used)]

mod common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::Stdio;
use std::thread;
use std::time::{Duration, Instant};

use nix::sys::socket::{setsockopt, sockopt};

use common::{Files, accept, connect, front, line, server, start, within};

/// The log's end state for such a response over HTTP/1, whose client `leaves` once it has all of it.
fn ends_over_http1(limit: &str, leaves: impl FnOnce(TcpStream)) -> (String, Duration) {
    let (server, to) = server();
    let front = front();
    let mut files = Files::new();
    let script = files.write(
        "three.lua",
        front,
        "local F = {flags = filter.FLT_CFG_FL_HTX}\n\
         function F:new() return setmetatable({}, {__index = self}) end\n\
         function F:start_analyze(txn, chn) filter.register_data_filter(self, chn); return filter.CONTINUE end\n\
         function F:http_payload(txn, msg) if msg:is_resp() then return math.min(msg:input(), 3) end end\n\
         core.register_filter(\"three\", F, function(c) return c end)\n",
    );
    let config = files.write(
        "three.cfg",
        front,
        &format!(
            "global\n lua-load {}\ndefaults\n mode http\n timeout client {limit}\n \
             timeout connect 5s\n timeout server 5s\n log stdout format raw local0\n \
             log-format %ts\nlisten l\n bind {front}\n filter lua.three\n server s 127.0.0.1:{to}\n",
            script.display()
        ),
    );
    let mut proxy = start(&config, Stdio::piped());
    let mut client = connect(front);
    client
        .write_all(b"GET / HTTP/1.1\r\nhost: h\r\n\r\n")
        .unwrap();
    let mut peer = accept(&server);
    let mut part = [0; 4096];
    assert!(peer.read(&mut part).unwrap() > 0);
    peer.write_all(
        b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\na\r\nabcdefghij\r\n0\r\nx-t: 1\r\n\r\n",
    )
    .unwrap();
    let sent = Instant::now();
    let mut got = Vec::new();
    while !got.ends_with(b"x-t: 1\r\n\r\n") {
        let n = client.read(&mut part).unwrap();
        assert!(n > 0, "{}", String::from_utf8_lossy(&got));
        got.extend_from_slice(&part[..n]);
    }
    // The server's close, which comes later, is not looked for.
    thread::sleep(Duration::from_millis(50));
    drop(peer);
    leaves(client);
    (line(&mut proxy), sent.elapsed())
}

#[test]
fn a_response_whose_trailers_pass_in_parts_ends_at_the_clients_time() {
    let mut kept = None;
    let (end, after) = ends_over_http1("300ms", |client| kept = Some(client));
    assert_eq!(end, "cD\n");
    assert!(after >= Duration::from_millis(250));
}

#[test]
fn a_reset_ends_a_response_which_waits_for_its_lost_end() {
    let (end, after) = ends_over_http1("60s", |client| {
        let at_once = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        setsockopt(&client, sockopt::Linger, &at_once).unwrap();
    });
    assert_eq!(end, "CD\n");
    assert!(after < Duration::from_secs(30));
}

#[test]
fn the_filters_are_given_two_reads_of_small_chunks_at_once() {
    const CHUNKS: usize = 100_000;
    let (server, to) = server();
    let front = front();
    let mut files = Files::new();
    let config = files.write(
        "small-chunks.cfg",
        front,
        &format!(
            "defaults\n mode http\n timeout client 5s\n timeout connect 5s\n timeout server 5s\n\
             listen l\n bind {front}\n filter compression\n compression algo gzip\n \
             server s 127.0.0.1:{to}\n"
        ),
    );
    let _proxy = start(&config, Stdio::null());
    let mut client = connect(front);
    client
        .write_all(b"GET / HTTP/1.1\r\nhost: h\r\naccept-encoding: gzip\r\n\r\n")
        .unwrap();
    let mut peer = accept(&server);
    let mut part = [0; 65536];
    assert!(peer.read(&mut part).unwrap() > 0);
    let writer = thread::spawn(move || {
        let mut response = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n".to_vec();
        response.extend_from_slice(&b"1\r\nq\r\n".repeat(CHUNKS));
        response.extend_from_slice(b"0\r\n\r\n");
        peer.write_all(&response).unwrap();
        peer
    });
    let mut got = Vec::new();
    while !got.ends_with(b"\r\n0\r\n\r\n") {
        let n = client.read(&mut part).unwrap();
        assert!(n > 0);
        got.extend_from_slice(&part[..n]);
    }
    // A compressed chunk for each call of the filter, which is one for two reads of 16 kB: some 19
    // of them, and twice as many where each read has its own.
    let mut body = &got[got.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4..];
    let mut chunks = 0;
    loop {
        let end = body.windows(2).position(|w| w == b"\r\n").unwrap();
        let size = usize::from_str_radix(std::str::from_utf8(&body[..end]).unwrap(), 16).unwrap();
        if size == 0 {
            break;
        }
        chunks += 1;
        body = &body[end + 2 + size + 2..];
    }
    assert!(chunks < 30, "{chunks}");
    within(|| writer.join()).unwrap();
}

/// An HTTP/2 frame.
fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut frame = u32::try_from(payload.len()).unwrap().to_be_bytes()[1..].to_vec();
    frame.extend_from_slice(&[kind, flags]);
    frame.extend_from_slice(&stream.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

/// How the log tells the end of a response of `size` bytes with a trailer which an HTTP/2 client gets
/// through a filter which takes three bytes a call.
fn ends_over_http2(size: usize) -> String {
    let (server, to) = server();
    let front = front();
    let mut files = Files::new();
    let script = files.write(
        "three.lua",
        front,
        "local F = {flags = filter.FLT_CFG_FL_HTX}\n\
         function F:new() return setmetatable({}, {__index = self}) end\n\
         function F:start_analyze(txn, chn) filter.register_data_filter(self, chn); return filter.CONTINUE end\n\
         function F:http_payload(txn, msg) if msg:is_resp() then return math.min(msg:input(), 3) end end\n\
         core.register_filter(\"three\", F, function(c) return c end)\n",
    );
    let config = files.write(
        "three-h2.cfg",
        front,
        &format!(
            "global\n lua-load {}\ndefaults\n mode http\n timeout client 2s\n \
             timeout connect 5s\n timeout server 5s\n log stdout format raw local0\n \
             log-format %ts\nlisten l\n bind {front} proto h2\n filter lua.three\n \
             server s 127.0.0.1:{to}\n",
            script.display()
        ),
    );
    let mut proxy = start(&config, Stdio::piped());
    let mut client = connect(front);
    let mut head = Vec::new();
    for (name, value) in [
        (":method", "GET"),
        (":scheme", "http"),
        (":path", "/"),
        (":authority", "h"),
    ] {
        head.push(0);
        for part in [name, value] {
            head.push(u8::try_from(part.len()).unwrap());
            head.extend_from_slice(part.as_bytes());
        }
    }
    // Windows which nothing of this runs into.
    let mut request = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    request.extend(frame(4, 0, 0, &[0, 4, 1, 0, 0, 0]));
    request.extend(frame(8, 0, 0, &(1_u32 << 24).to_be_bytes()));
    request.extend(frame(1, 5, 1, &head));
    client.write_all(&request).unwrap();
    let mut peer = accept(&server);
    let mut part = [0; 4096];
    assert!(peer.read(&mut part).unwrap() > 0);
    let mut response = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n".to_vec();
    response.extend_from_slice(format!("{size:x}\r\n").as_bytes());
    response.resize(response.len() + size, b'r');
    response.extend_from_slice(b"\r\n0\r\nx-t: 1\r\n\r\n");
    let writer = thread::spawn(move || {
        peer.write_all(&response).unwrap();
        peer
    });
    // To the frame which ends the stream.
    let mut got = Vec::new();
    loop {
        if got.len() >= 9 {
            let length = usize::from(got[0]) << 16 | usize::from(got[1]) << 8 | usize::from(got[2]);
            if got.len() >= 9 + length {
                let ends = got[3] <= 1 && got[4] & 1 == 1 && got[8] == 1;
                got.drain(..9 + length);
                if ends {
                    break;
                }
                continue;
            }
        }
        let n = client.read(&mut part).unwrap();
        assert!(n > 0);
        got.extend_from_slice(&part[..n]);
    }
    let end = line(&mut proxy);
    within(|| writer.join()).unwrap();
    end
}

#[test]
fn a_longer_response_with_trailers_does_not_wait_for_the_client_over_http2() {
    assert_eq!(ends_over_http2(40_000), "--\n");
    // The write which meets the trailers has waited for the filter to pass the rest.
    assert_eq!(ends_over_http2(6000), "--\n");
    // It has not, and the end is never seen.
    assert_eq!(ends_over_http2(1000), "cD\n");
}
