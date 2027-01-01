//! A request body which comes in one go and is larger than what is read with the
//! head reaches the server whole, whatever filters the proxy has.
#![allow(clippy::unwrap_used)]

mod common;

use std::io::{Read, Write};
use std::process::Stdio;

use common::{Files, accept, connect, front, server, start};

/// Uploads `body` through a proxy with `filter` and returns what the server got of it.
fn upload(filter: &str, body: &[u8]) -> Vec<u8> {
    let (server, to) = server();
    let front = front();
    let text = format!(
        "defaults\n mode http\n timeout client 20s\n timeout server 20s\n timeout connect 20s\n\
         listen l\n bind {front}\n {filter}\n server s 127.0.0.1:{to}\n"
    );
    let mut files = Files::new();
    let config = files.write("upload.cfg", front, &text);
    let _proxy = start(&config, Stdio::null());
    let mut client = connect(front);
    let mut request = format!(
        "POST / HTTP/1.1\r\nhost: h\r\ncontent-length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    request.extend_from_slice(body);
    client.write_all(&request).unwrap();
    let mut peer = accept(&server);
    let mut got = Vec::new();
    let mut part = [0; 4096];
    loop {
        let head = got.windows(4).position(|w| w == b"\r\n\r\n");
        if head.is_some_and(|at| got.len() - at - 4 >= body.len()) {
            break;
        }
        match peer.read(&mut part) {
            Ok(count) if count > 0 => got.extend_from_slice(&part[..count]),
            _ => break,
        }
    }
    let head = got.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    got.split_off(head + 4)
}

#[test]
fn filters_which_do_not_look_at_a_body_lose_nothing_of_it() {
    let body: Vec<u8> = (0..2000)
        .flat_map(|i| format!("{i:07},").into_bytes())
        .collect();
    for filter in [
        "filter compression\n compression algo gzip",
        "filter bwlim-in unused default-limit 100m default-period 1s",
    ] {
        let got = upload(filter, &body);
        assert_eq!(got.len(), body.len(), "{filter}");
        assert!(got == body, "{filter}");
    }
}
