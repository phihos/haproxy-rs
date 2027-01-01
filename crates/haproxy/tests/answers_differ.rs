//! What once differed from the reference in every run: the first chunk of the statistics page, the end of a
//! connection which closes behind a request body, a status below 100, and the rules behind a Lua function which
//! a gone client cut off.
#![allow(clippy::unwrap_used)]

mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::process::Stdio;
use std::thread;
use std::time::Duration;

use common::{Files, accept, connect, front, server, start, within};

const DEFAULTS: &str =
    "defaults\n mode http\n timeout client 20s\n timeout server 20s\n timeout connect 20s\n";

/// Reads from `from` until what has come ends with `end`.
fn read_to(from: &mut impl Read, end: &[u8]) -> Vec<u8> {
    let mut got = Vec::new();
    let mut byte = [0];
    while !got.ends_with(end) {
        from.read_exact(&mut byte).unwrap();
        got.push(byte[0]);
    }
    got
}

#[test]
fn the_first_chunk_of_the_statistics_page_fills_the_buffer_as_c_does() {
    let front = front();
    let mut files = Files::new();
    let text = format!(
        "global\n nbthread 1\n{DEFAULTS}listen li\n bind {front}\n stats enable\n stats uri /u\n \
         server s 127.0.0.1:1\n"
    );
    let _proxy = start(&files.write("stats.cfg", front, &text), Stdio::null());
    let mut client = connect(front);
    client
        .write_all(b"GET /u HTTP/1.1\r\nhost: h\r\n\r\n")
        .unwrap();
    read_to(&mut client, b"\r\n\r\n");
    assert_eq!(read_to(&mut client, b"\r\n"), b"3B44\r\n");
}

#[test]
fn a_request_pipelined_behind_a_body_does_not_make_the_close_a_reset() {
    let (server, to) = server();
    let front = front();
    let mut files = Files::new();
    let text = format!("{DEFAULTS}listen li\n bind {front}\n server s 127.0.0.1:{to}\n");
    let _proxy = start(&files.write("close.cfg", front, &text), Stdio::null());
    let mut client = connect(front);
    client
        .write_all(b"POST / HTTP/1.1\r\nhost: h\r\nconnection: close\r\ncontent-length: 40\r\n\r\n")
        .unwrap();
    let mut peer = accept(&server);
    read_to(&mut peer, b"\r\n\r\n");
    peer.write_all(b"HTTP/1.1 413 Big\r\nconnection: close\r\ncontent-length: 2\r\n\r\nno")
        .unwrap();
    read_to(&mut client, b"no");
    client.write_all(b"0123456789").unwrap();
    read_to(&mut peer, b"0123456789");
    // The end of the body, and what the proxy has no use for, in one piece.
    client
        .write_all(b"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxGET /next HTTP/1.1\r\nhost: h\r\n\r\n")
        .unwrap();
    client
        .read_to_end(&mut Vec::new())
        .expect("reset instead of a close");
    // A close with the request unread sends the end first and the reset right behind it.
    thread::sleep(Duration::from_millis(300));
    let error = client.take_error().unwrap();
    assert!(error.is_none(), "reset behind the end: {error:?}");
}

#[test]
fn a_status_below_100_with_a_length_keeps_both_connections() {
    let (server, to) = server();
    let front = front();
    let mut files = Files::new();
    let text = format!("{DEFAULTS}listen li\n bind {front}\n server s 127.0.0.1:{to}\n");
    let _proxy = start(&files.write("status.cfg", front, &text), Stdio::null());
    let mut client = connect(front);
    client
        .write_all(b"GET /1 HTTP/1.1\r\nhost: h\r\n\r\n")
        .unwrap();
    let mut peer = accept(&server);
    for round in 0..2 {
        if round > 0 {
            client
                .write_all(b"GET /2 HTTP/1.1\r\nhost: h\r\n\r\n")
                .unwrap();
        }
        // Both on the one connection which has been accepted.
        read_to(&mut peer, b"\r\n\r\n");
        peer.write_all(b"HTTP/1.1 099 X\r\ncontent-length: 2\r\n\r\nok")
            .unwrap();
        let answer = read_to(&mut client, b"ok");
        assert!(
            answer.starts_with(b"HTTP/1.1 099 "),
            "{}",
            answer.escape_ascii()
        );
    }
}

/// Says that it is there, then waits far longer than the test takes.
const SLEEPER: &str = r#"
core.register_action("sleeper", {"http-req"}, function(txn)
  txn:Info("waiting")
  for i = 1, 600 do core.msleep(100) end
end, 0)
"#;

#[test]
fn the_rules_behind_a_function_cut_off_by_a_leaving_client_still_answer() {
    let front = front();
    let mut files = Files::new();
    let script = files.write("sleeper.lua", front, SLEEPER);
    let text = format!(
        "global\n lua-load {}\n log stdout format raw daemon\n{DEFAULTS} log global\n \
         log-format \"end %ST %tsc\"\nlisten li\n bind {front}\n http-request lua.sleeper\n \
         http-request return status 200\n",
        script.display()
    );
    let mut proxy = start(&files.write("sleeper.cfg", front, &text), Stdio::piped());
    let mut client = connect(front);
    client
        .write_all(b"GET / HTTP/1.1\r\nhost: h\r\n\r\n")
        .unwrap();
    let mut said = BufReader::new(proxy.0.stdout.take().unwrap());
    within(move || {
        let mut line = String::new();
        while !line.contains("waiting") {
            line.clear();
            assert!(said.read_line(&mut line).unwrap() > 0);
        }
        drop(client);
        while !line.starts_with("end ") {
            line.clear();
            assert!(said.read_line(&mut line).unwrap() > 0);
        }
        assert_eq!(line, "end 200 LR--\n");
    });
}
