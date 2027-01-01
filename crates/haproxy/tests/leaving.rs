//! A filtered request whose client closes its side behind the body ends once what
//! is left of the body has been read. With `no option abortonclose` it is read,
//! passed on and ended as one whose client stays. One whose client's connection
//! is reset ends.
#![allow(clippy::unwrap_used)]

mod common;

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::process::Stdio;

use common::{Files, Proxy, accept, connect, front, line, server, start};

/// Passes on three bytes each time it is asked, so that a buffer takes
/// thousands of rounds.
const FILTER: &str = r#"
local F = {flags = filter.FLT_CFG_FL_HTX}
function F:new() return setmetatable({}, {__index = self}) end
function F:start_analyze(txn, chn) filter.register_data_filter(self, chn); return filter.CONTINUE end
function F:http_payload(txn, msg)
  if msg:is_resp() then return end
  msg:forward(3)
  return 0
end
core.register_filter("slow", F, function(c) return c end)
"#;

const BODY: usize = 60_000;

/// A proxy with the filter in front of `server`, and a client which has sent its whole request through it.
/// The last is the server's end of the request.
fn upload(server: &TcpListener, settings: &str) -> (Proxy, TcpStream, TcpStream) {
    let to = server.local_addr().unwrap().port();
    let front = front();
    let mut files = Files::new();
    let script = files.write("leaving.lua", front, FILTER);
    let text = format!(
        "global\n lua-load {}\n log stdout format raw daemon\ndefaults\n mode http\n log global\n \
         log-format %U\n timeout client 20s\n timeout server 20s\n \
         timeout connect 20s\n \
         {settings}\nlisten l\n bind {front}\n filter lua.slow\n \
         server s 127.0.0.1:{to}\n",
        script.display()
    );
    let config = files.write("leaving.cfg", front, &text);
    let proxy = start(&config, Stdio::piped());
    let mut client = connect(front);
    let mut request =
        format!("POST / HTTP/1.1\r\nhost: h\r\ncontent-length: {BODY}\r\n\r\n").into_bytes();
    request.resize(request.len() + BODY, b'q');
    client.write_all(&request).unwrap();
    let peer = accept(server);
    (proxy, client, peer)
}

/// How much of the body reaches the server before the proxy ends the request, or all of it has.
fn received(peer: &mut TcpStream) -> usize {
    let mut got = Vec::new();
    let mut part = [0; 4096];
    let mut body = 0;
    while body < BODY {
        match peer.read(&mut part) {
            Ok(count) if count > 0 => got.extend_from_slice(&part[..count]),
            _ => break,
        }
        body = got.iter().filter(|&&b| b == b'q').count();
    }
    body
}

/// The bytes which the proxy says it has read from the client, from the line it logs at the end.
fn read_from_client(proxy: &mut Proxy) -> usize {
    line(proxy).trim().parse().unwrap()
}

#[test]
fn a_half_closed_client_ends_its_request_once_the_rest_of_the_body_is_read() {
    let (server, _) = server();
    let (mut proxy, client, mut peer) = upload(&server, "");
    client.shutdown(Shutdown::Write).unwrap();
    let got = received(&mut peer);
    // All but a buffer at most has been read from the client by then, head included.
    let read = read_from_client(&mut proxy);
    assert!((BODY - 16_384..BODY + 100).contains(&read), "{read}");
    // The server has less than was passed on: what is held back for more to follow is lost with the reset
    // which ends the connection, and how much that is depends on when the kernel sent its segments, in the
    // reference too.
    assert!((BODY / 4..BODY).contains(&got), "{got}");
}

#[test]
fn a_half_closed_client_has_all_of_its_body_passed_on() {
    let (server, _) = server();
    let (_proxy, client, mut peer) = upload(&server, "no option abortonclose");
    client.shutdown(Shutdown::Write).unwrap();
    assert_eq!(received(&mut peer), BODY);
}

#[test]
fn a_reset_client_has_no_more_of_its_body_passed_on() {
    let (server, _) = server();
    let (_proxy, client, mut peer) = upload(&server, "no option abortonclose");
    // A close with something unread is a reset.
    peer.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
        .unwrap();
    client.peek(&mut [0]).unwrap();
    drop(client);
    assert!(received(&mut peer) < BODY);
}
