//! `show sess all` of a tunnel which has passed bytes on: both sides have the counts and
//! `timeout tunnel`.
#![allow(clippy::unwrap_used)]

mod common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::process::Stdio;
use std::time::Duration;

use common::{Files, accept, connect, front, server, start};

fn read_exact(from: &mut TcpStream, count: usize) -> Vec<u8> {
    let mut got = vec![0; count];
    from.read_exact(&mut got).unwrap();
    got
}

/// The lines of the two sides of the stream whose frontend is `l`.
fn sides(socket: &std::path::Path) -> [String; 2] {
    let mut cli = UnixStream::connect(socket).unwrap();
    cli.write_all(b"show sess all\n").unwrap();
    let mut text = String::new();
    cli.read_to_string(&mut text).unwrap();
    let stream = text.split("\n0x").find(|s| s.contains("frontend=l "));
    let stream = stream.unwrap_or_else(|| panic!("{text}"));
    ["  scf=", "  scb="].map(|side| {
        let line = stream.lines().find(|line| line.starts_with(side));
        line.unwrap_or_else(|| panic!("{stream}")).to_owned()
    })
}

/// A tunnel of `mode`, after `request` and `response` have passed its front and a kilobyte each
/// way has followed, and what `show sess` then says of it.
fn dumped(mode: &str, request: &[u8], response: &[u8]) -> [String; 2] {
    let (server, to) = server();
    let front = front();
    let mut files = Files::new();
    let socket = std::env::temp_dir().join(format!("sess-{}-{}.sock", front.port(), mode));
    let text = format!(
        "global\n stats socket {} level admin\ndefaults\n mode {mode}\n timeout client 20s\n \
         timeout server 20s\n timeout connect 20s\n timeout tunnel 70s\n\
         listen l\n bind {front}\n server s 127.0.0.1:{to}\n",
        socket.display()
    );
    let config = files.write("sess.cfg", front, &text);
    let _proxy = start(&config, Stdio::null());
    let mut client = connect(front);
    // A first byte, for `mode tcp`, which connects once something has come.
    client.write_all(request).unwrap();
    client.write_all(b"q").unwrap();
    let mut peer = accept(&server);
    if !request.is_empty() {
        let mut head = Vec::new();
        while !head.windows(4).any(|w| w == b"\r\n\r\n") {
            head.push(read_exact(&mut peer, 1)[0]);
        }
        peer.write_all(response).unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(read_exact(&mut client, 1)[0]);
        }
    }
    read_exact(&mut peer, 1);
    client.write_all(&[b'q'; 999]).unwrap();
    read_exact(&mut peer, 999);
    peer.write_all(&[b'r'; 1000]).unwrap();
    read_exact(&mut client, 1000);
    // The proxy has noted what it has sent by the time of the next turn.
    std::thread::sleep(Duration::from_millis(100));
    let sides = sides(&socket);
    let _ = std::fs::remove_file(socket);
    sides
}

fn assert_side(line: &str, counts: (usize, usize)) {
    let counts = format!(" in={} out={} ", counts.0, counts.1);
    assert!(line.contains(&counts), "{counts} in {line}");
    assert!(line.contains(" ioto=1m10s "), "{line}");
    assert!(line.contains(" rex=1m"), "{line}");
}

#[test]
fn a_tunnel_of_mode_tcp_shows_its_bytes_and_timeout_tunnel() {
    let [client, server] = dumped("tcp", b"", b"");
    assert_side(&client, (1000, 1000));
    assert_side(&server, (1000, 1000));
}

#[test]
fn a_websocket_shows_its_bytes_and_timeout_tunnel() {
    let request = b"GET / HTTP/1.1\r\nhost: h\r\nconnection: upgrade\r\nupgrade: websocket\r\n\
        sec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
    let response = b"HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\n\
        upgrade: websocket\r\nsec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
    let [client, server] = dumped("http", request, response);
    // The heads as C counts them, which is not as they are on the wire.
    let head = |line: &str, name: &str| -> usize {
        let value = line.split_once(name).unwrap().1.split(' ').next().unwrap();
        value.parse().unwrap()
    };
    let (up, down) = (head(&client, " in="), head(&client, " out="));
    assert!((1050..1200).contains(&up), "{client}");
    assert!((1050..1200).contains(&down), "{client}");
    assert_side(&client, (up, down));
    assert_side(&server, (down, up));
}
