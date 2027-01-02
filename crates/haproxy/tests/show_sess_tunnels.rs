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

/// What `show sess all` says of the stream whose frontend is `l`.
fn listed(socket: &std::path::Path) -> String {
    let mut cli = UnixStream::connect(socket).unwrap();
    cli.write_all(b"show sess all\n").unwrap();
    let mut text = String::new();
    cli.read_to_string(&mut text).unwrap();
    let stream = text.split("\n0x").find(|s| s.contains("frontend=l "));
    stream.unwrap_or_else(|| panic!("{text}")).to_owned()
}

/// The line of `stream` which begins with `start`.
fn line<'a>(stream: &'a str, start: &str) -> &'a str {
    let found = stream.lines().find(|line| line.starts_with(start));
    found.unwrap_or_else(|| panic!("{start} in {stream}"))
}

/// A tunnel of `mode`, after `request` and `response` have passed its front and a kilobyte each
/// way has followed, and what `show sess` then says of it. `extra` are lines of the `listen`
/// section, and with `half` the client has shut its side down by then.
fn dumped(mode: &str, extra: &str, half: bool, request: &[u8], response: &[u8]) -> String {
    let (server, to) = server();
    let front = front();
    let mut files = Files::new();
    let socket = std::env::temp_dir().join(format!("sess-{}-{}.sock", front.port(), mode));
    let _ = std::fs::remove_file(&socket);
    let text = format!(
        "global\n stats socket {} level admin\ndefaults\n mode {mode}\n timeout client 20s\n \
         timeout server 20s\n timeout connect 20s\n timeout tunnel 70s\n\
         listen l\n bind {front}\n{extra} server s 127.0.0.1:{to}\n",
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
    if half {
        client.shutdown(std::net::Shutdown::Write).unwrap();
        // The server has been told.
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
    }
    // The proxy has noted what it has sent by the time of the next turn.
    std::thread::sleep(Duration::from_millis(100));
    let listed = listed(&socket);
    let _ = std::fs::remove_file(socket);
    listed
}

const UPGRADE: &[u8] =
    b"GET / HTTP/1.1\r\nhost: h\r\nconnection: upgrade\r\nupgrade: websocket\r\n\
    sec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
const SWITCHED: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\n\
    upgrade: websocket\r\nsec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";

fn assert_has(line: &str, part: &str) {
    assert!(line.contains(part), "{part} in {line}");
}

fn assert_side(line: &str, counts: (usize, usize)) {
    let counts = format!(" in={} out={} ", counts.0, counts.1);
    assert!(line.contains(&counts), "{counts} in {line}");
    assert!(line.contains(" ioto=1m10s "), "{line}");
    assert!(line.contains(" rex=1m"), "{line}");
}

#[test]
fn a_tunnel_of_mode_tcp_shows_its_bytes_and_timeout_tunnel() {
    let stream = dumped("tcp", "", false, b"", b"");
    assert_side(line(&stream, "  scf="), (1000, 1000));
    assert_side(line(&stream, "  scb="), (1000, 1000));
}

#[test]
fn a_websocket_shows_its_bytes_and_timeout_tunnel() {
    let stream = dumped("http", "", false, UPGRADE, SWITCHED);
    let (client, server) = (line(&stream, "  scf="), line(&stream, "  scb="));
    // The heads as C counts them, which is not as they are on the wire.
    let head = |line: &str, name: &str| -> usize {
        let value = line.split_once(name).unwrap().1.split(' ').next().unwrap();
        value.parse().unwrap()
    };
    let (up, down) = (head(client, " in="), head(client, " out="));
    assert!((1050..1200).contains(&up), "{client}");
    assert!((1050..1200).contains(&down), "{client}");
    assert_side(client, (up, down));
    assert_side(server, (down, up));
}

#[test]
fn a_half_closed_tunnel_shows_which_end_was_read() {
    let stream = dumped("tcp", "", true, b"", b"");
    let client = line(&stream, "  scf=");
    assert_has(client, " flags=0x00040002 ");
    assert_has(client, ",0x5060c041 sub=0 ");
    assert_has(client, " rex=<NEVER> ");
    let server = line(&stream, "  scb=");
    assert_has(server, " flags=0x00020001 ");
    assert_has(server, ",0x50600441 sub=1 ");
    assert_has(&stream, "  p_con=2 p_stc=3 p_req=6 p_res=6 p_prp=6\n");
    assert_has(&stream, "flags=0x00040300 ");
    assert_has(&stream, "flags=0x10080300 ");
    assert_has(line(&stream, "  req="), "(f=0x848000 ");
}

#[test]
fn a_half_closed_websocket_shows_the_events_of_its_multiplexers() {
    let stream = dumped("http", "", true, UPGRADE, SWITCHED);
    assert_has(line(&stream, "  scf="), " flags=0x00041002 ");
    assert_has(line(&stream, "  scb="), " flags=0x00021001 ");
    assert_has(&stream, " .sd.evts=e2 ");
    assert_has(&stream, " .sc.evts=S1");
    assert_has(&stream, "h1c.flg=0x100 .sub=0 ");
    assert_has(&stream, " .evts=M1 ");
}

#[test]
fn a_traced_tunnel_shows_the_analysers_of_its_filters() {
    let stream = dumped("tcp", " filter trace quiet\n", false, b"", b"");
    // CF_ISRESP and CF_FLT_ANALYZE, without CF_AUTO_CLOSE.
    let request = line(&stream, "  req=");
    assert_has(request, "(f=0x208");
    assert_has(request, " an=0x60000 tofwd=0)");
    let response = line(&stream, "  res=");
    assert_has(response, "(f=0xa0");
    assert_has(response, " an=0x30000000 tofwd=0)");
    assert_has(line(&stream, "  scf="), ",0x50640041 ");
}

#[test]
fn a_spliced_tunnel_is_no_streamer() {
    let stream = dumped("tcp", " option splice-request\n", false, b"", b"");
    // Neither CF_WROTE_DATA nor a streamer.
    assert_has(line(&stream, "  req="), "(f=0x808");
}
