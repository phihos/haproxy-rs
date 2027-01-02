//! What a client and the log see of messages which filters pass on in parts.

#![allow(clippy::unwrap_used)]

mod common;

use std::io::{Read, Write};
use std::process::Stdio;
use std::thread;
use std::time::{Duration, Instant};

use common::{Files, accept, connect, front, line, server, start};

#[test]
fn a_response_whose_trailers_pass_in_parts_ends_at_the_clients_time() {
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
            "global\n lua-load {}\ndefaults\n mode http\n timeout client 300ms\n \
             timeout connect 5s\n timeout server 5s\n log stdout format raw local0\n \
             log-format %ts\nlisten l\n bind {front}\n filter lua.three\n server s 127.0.0.1:{to}\n",
            script.display()
        ),
    );
    let mut proxy = start(&config, Stdio::piped());
    let mut client = connect(front);
    client.write_all(b"GET / HTTP/1.1\r\nhost: h\r\n\r\n").unwrap();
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
    assert_eq!(line(&mut proxy), "cD\n");
    assert!(sent.elapsed() >= Duration::from_millis(250));
}
