//! The process has one descriptor for each listener, whatever the number of
//! threads, so that a small `maxconn` leaves room for connections behind many
//! `bind` lines.
#![allow(clippy::unwrap_used)]

mod common;

use std::io::{Read, Write};
use std::net::SocketAddrV4;
use std::process::Stdio;

use common::{Files, connect, free_ports, own_address, start};

#[test]
fn many_bind_lines_under_a_small_maxconn() {
    const LINES: usize = 100;
    let address = own_address();
    let ports = free_ports(address, LINES);
    let mut text = "global\n maxconn 100\n nbthread 4\ndefaults\n mode http\n \
                    timeout client 5s\n timeout server 5s\n timeout connect 5s\n"
        .to_string();
    for (at, port) in ports.iter().enumerate() {
        text +=
            &format!("frontend f{at}\n bind {address}:{port}\n http-request return status 200\n");
    }
    let mut files = Files::new();
    let config = files.write("listeners.cfg", SocketAddrV4::new(address, ports[0]), &text);
    let proxy = start(&config, Stdio::null());
    for &port in &ports {
        let mut client = connect(SocketAddrV4::new(address, port));
        client
            .write_all(b"GET / HTTP/1.1\r\nhost: h\r\nconnection: close\r\n\r\n")
            .unwrap();
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).unwrap();
        assert!(
            answer.starts_with(b"HTTP/1.1 200 "),
            "port {port}: {answer:?}"
        );
    }
    let descriptors = std::fs::read_dir(format!("/proc/{}/fd", proxy.0.id()))
        .unwrap()
        .count();
    // The listeners, what each thread has for its event loop, and a few more.
    assert!(descriptors < LINES + 40, "{descriptors} descriptors");
}
