//! A stream of the statistics page which has waited in vain for the rest of its
//! request leaves that to the connection, which has the frontend's `timeout client`:
//! a request behind it is answered.
#![allow(clippy::unwrap_used)]

mod common;

use std::io::{Read, Write};
use std::process::Stdio;
use std::thread;
use std::time::Duration;

use common::{Files, connect, front, start};

#[test]
fn the_rest_of_a_request_is_read_after_the_stream_has_timed_out() {
    let front = front();
    let text = format!(
        "defaults\n mode http\n timeout client 30s\n timeout server 30s\n timeout connect 30s\n\
         listen l\n bind {front}\n http-request set-timeout client 100ms\n \
         stats enable\n stats uri /u\n"
    );
    let mut files = Files::new();
    let config = files.write("service-rest.cfg", front, &text);
    let _proxy = start(&config, Stdio::null());
    let mut client = connect(front);
    client
        .write_all(b"POST /u HTTP/1.1\r\nhost: h\r\ncontent-length: 8\r\n\r\nac")
        .unwrap();
    thread::sleep(Duration::from_millis(600));
    client
        .write_all(b"tion=xGET /u HTTP/1.1\r\nhost: h\r\nconnection: close\r\n\r\n")
        .unwrap();
    let mut got = Vec::new();
    client.read_to_end(&mut got).unwrap();
    let got = String::from_utf8_lossy(&got);
    assert!(got.starts_with("HTTP/1.1 303"), "{got}");
    assert!(got.contains("HTTP/1.1 200 OK"), "{got}");
}
