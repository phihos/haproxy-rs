//! `timeout server` while a request is uploaded to a server which says nothing.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

struct Proxy(Child);

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

const TIMEOUT: Duration = Duration::from_millis(250);
const PAUSE: Duration = Duration::from_millis(100);

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[test]
fn a_chunk_which_came_apart_leaves_each_piece_sent_starting_the_time_anew() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let to = server.local_addr().unwrap().port();
    let port = free_port();
    let config =
        std::env::temp_dir().join(format!("haproxy-upload-{}-{port}.cfg", std::process::id()));
    std::fs::write(
        &config,
        format!(
            "defaults\n mode http\n timeout client 5s\n timeout connect 5s\n timeout server {}ms\n\
             listen l\n bind 127.0.0.1:{port}\n server s 127.0.0.1:{to}\n",
            TIMEOUT.as_millis()
        ),
    )
    .unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_haproxy"))
        .args(["-db", "-f"])
        .arg(&config)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _proxy = Proxy(child);
    let quiet = thread::spawn(move || {
        let (mut conn, _) = server.accept().unwrap();
        let mut part = [0; 4096];
        while conn.read(&mut part).is_ok_and(|n| n > 0) {}
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut client = loop {
        match TcpStream::connect(("127.0.0.1", port)) {
            Ok(client) => break client,
            Err(error) => assert!(Instant::now() < deadline, "{error}"),
        }
        thread::sleep(Duration::from_millis(10));
    };
    std::fs::remove_file(&config).unwrap();
    client
        .write_all(b"POST / HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n1\r\n")
        .unwrap();
    thread::sleep(PAUSE);
    client.write_all(b"x\r\n").unwrap();
    for _ in 0..6 {
        thread::sleep(PAUSE);
        client.write_all(b"1\r\nx\r\n").unwrap();
    }
    let sent = Instant::now();
    let mut line = String::new();
    BufReader::new(client).read_line(&mut line).unwrap();
    assert!(line.starts_with("HTTP/1.1 504 "), "{line}");
    assert!(sent.elapsed() > TIMEOUT / 2, "{:?}", sent.elapsed());
    quiet.join().unwrap();
}
