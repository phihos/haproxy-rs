//! What of a statistics page larger than a buffer goes past the stream: the first two pieces go through it,
//! which shows in `h1_bytes_out` and in the DATA frame which ends an HTTP/2 response.
#![allow(clippy::unwrap_used)]

mod common;

use std::io::{Read, Write};
use std::net::SocketAddrV4;
use std::process::Stdio;

use common::{Files, connect, front, start};

fn config(front: SocketAddrV4, cli: SocketAddrV4, proto: &str, backends: usize) -> String {
    let mut text = format!(
        "global\n nbthread 1\n stats socket {cli}\ndefaults\n mode http\n timeout client 20s\n \
         timeout server 20s\n timeout connect 20s\nfrontend st\n bind {front} {proto}\n stats enable\n \
         stats uri /u\n"
    );
    for i in 0..backends {
        text += &format!(
            "backend some_backend_number_{i}\n server s 127.0.0.1:1\n server t 127.0.0.1:1\n"
        );
    }
    text
}

fn h1_bytes_out(cli: SocketAddrV4) -> u64 {
    let mut socket = connect(cli);
    socket.write_all(b"show stat\n").unwrap();
    let mut said = String::new();
    socket.read_to_string(&mut said).unwrap();
    let mut lines = said.lines();
    let column = lines
        .next()
        .unwrap()
        .split(',')
        .position(|name| name == "h1_bytes_out")
        .unwrap();
    let row = lines.find(|l| l.starts_with("st,FRONTEND,")).unwrap();
    row.split(',').nth(column).unwrap().parse().unwrap()
}

#[test]
fn only_what_goes_past_the_stream_is_counted_twice() {
    let (front, cli) = (front(), front());
    let mut files = Files::new();
    let text = config(front, cli, "", 10);
    let _proxy = start(&files.write("past.cfg", front, &text), Stdio::null());
    let before = h1_bytes_out(cli);
    let mut client = connect(front);
    client
        .write_all(b"GET /u HTTP/1.1\r\nhost: h\r\nconnection: close\r\n\r\n")
        .unwrap();
    let mut wire = Vec::new();
    client.read_to_end(&mut wire).unwrap();
    let mut rest = &wire[wire.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4..];
    let mut chunks = Vec::new();
    loop {
        let end = rest.windows(2).position(|w| w == b"\r\n").unwrap();
        let size = usize::from_str_radix(std::str::from_utf8(&rest[..end]).unwrap(), 16).unwrap();
        if size == 0 {
            break;
        }
        chunks.push(size as u64);
        rest = &rest[end + 2 + size + 2..];
    }
    assert!(chunks.len() > 3, "{chunks:?}");
    let past: u64 = chunks[2..].iter().sum();
    assert_eq!(h1_bytes_out(cli) - before, wire.len() as u64 + past);
}

#[test]
fn a_page_of_two_pieces_ends_with_its_data_over_h2() {
    let (front, cli) = (front(), front());
    let mut files = Files::new();
    let text = config(front, cli, "proto h2", 1);
    let _proxy = start(&files.write("end.cfg", front, &text), Stdio::null());
    let mut client = connect(front);
    // A window which takes all of the page, and the request.
    let mut hello = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    hello.extend_from_slice(b"\0\0\x06\x04\0\0\0\0\0\0\x04\x7f\xff\xff\xff");
    hello.extend_from_slice(b"\0\0\x04\x08\0\0\0\0\0\x7f\xff\0\0");
    let mut block = Vec::new();
    for (name, value) in [
        (":method", "GET"),
        (":scheme", "http"),
        (":path", "/u"),
        (":authority", "a"),
    ] {
        block.extend_from_slice(&[0, name.len() as u8]);
        block.extend_from_slice(name.as_bytes());
        block.push(value.len() as u8);
        block.extend_from_slice(value.as_bytes());
    }
    hello.extend_from_slice(&[0, 0, block.len() as u8, 1, 5, 0, 0, 0, 1]);
    hello.extend_from_slice(&block);
    client.write_all(&hello).unwrap();
    let mut sizes = Vec::new();
    loop {
        let mut head = [0; 9];
        client.read_exact(&mut head).unwrap();
        let length = u32::from_be_bytes([0, head[0], head[1], head[2]]);
        let mut payload = vec![0; length as usize];
        client.read_exact(&mut payload).unwrap();
        if head[3] == 0 {
            sizes.push(length);
            if head[4] & 1 != 0 {
                break;
            }
        }
    }
    assert!(sizes.len() == 2 && sizes[1] > 0, "{sizes:?}");
}
