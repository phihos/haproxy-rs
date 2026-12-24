//! TCP streams through a running proxy.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

use crate::tests::{Proxying, free_port};

const DEFAULTS: &str = "\
defaults
    mode tcp
    timeout client 5s
    timeout server 5s
    timeout connect 1s
";

/// A server which reads until the end of the stream and answers with what
/// came, then closes.
fn echo() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("address").port();
    thread::spawn(move || {
        for connection in listener.incoming() {
            let Ok(mut connection) = connection else {
                return;
            };
            thread::spawn(move || {
                let mut all = Vec::new();
                if connection.read_to_end(&mut all).is_ok() {
                    let _ = connection.write_all(&all);
                }
            });
        }
    });
    port
}

fn connect(port: u16) -> TcpStream {
    let address = SocketAddr::from(([127, 0, 0, 1], port));
    let client = TcpStream::connect(address).expect("connect");
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    client
}

/// All that comes until the proxy closes; a reset counts as closing.
fn rest(client: &mut TcpStream) -> Vec<u8> {
    let mut all = Vec::new();
    let _ = client.read_to_end(&mut all);
    all
}

fn send_and_shut(client: &mut TcpStream, data: &[u8]) -> Vec<u8> {
    client.write_all(data).expect("send");
    // The proxy may have refused and reset the connection already.
    if let Err(error) = client.shutdown(Shutdown::Write) {
        assert_eq!(error.kind(), std::io::ErrorKind::NotConnected, "shutdown");
    }
    rest(client)
}

#[test]
fn a_half_closed_client_gets_all_of_a_large_answer() {
    let server = echo();
    let fe = free_port();
    let _proxy = Proxying::start(&format!(
        "{DEFAULTS}listen li\n    bind 127.0.0.1:{fe}\n    server s 127.0.0.1:{server}\n"
    ));
    let data: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    assert!(send_and_shut(&mut connect(fe), &data) == data);
}

#[test]
fn content_rules_wait_for_data_until_the_delay_ends() {
    let server = echo();
    let fe = free_port();
    let _proxy = Proxying::start(&format!(
        "{DEFAULTS}listen li\n    bind 127.0.0.1:{fe}\n    server s 127.0.0.1:{server}\n    \
         tcp-request inspect-delay 300ms\n    \
         tcp-request content accept if {{ req.payload(0,3) -m str abc }}\n    \
         tcp-request content reject\n"
    ));
    // In pieces.
    let mut client = connect(fe);
    client.write_all(b"a").expect("send");
    thread::sleep(Duration::from_millis(50));
    assert_eq!(send_and_shut(&mut client, b"bcd"), b"abcd");
    // Not what is asked for.
    assert_eq!(send_and_shut(&mut connect(fe), b"xyz"), b"");
    // Too little, until the delay ends.
    let mut client = connect(fe);
    let started = Instant::now();
    client.write_all(b"ab").expect("send");
    assert_eq!(rest(&mut client), b"");
    assert!(started.elapsed() >= Duration::from_millis(250));
}

#[test]
fn a_proxy_header_gives_the_addresses_and_a_server_is_told_them() {
    let server = echo();
    let (fe, relay) = (free_port(), free_port());
    let _proxy = Proxying::start(&format!(
        "{DEFAULTS}listen li\n    bind 127.0.0.1:{fe} accept-proxy\n    \
         tcp-request content reject if {{ src 10.9.9.9 }}\n    \
         server s 127.0.0.1:{relay} send-proxy\n\
         listen next\n    bind 127.0.0.1:{relay} accept-proxy\n    \
         server s 127.0.0.1:{server} send-proxy\n"
    ));
    let header = "PROXY TCP4 10.1.2.3 10.4.5.6 1111 2222\r\n";
    let got = send_and_shut(&mut connect(fe), format!("{header}hi").as_bytes());
    assert_eq!(String::from_utf8_lossy(&got), format!("{header}hi"));
    let refused = b"PROXY TCP4 10.9.9.9 10.4.5.6 1 2\r\nhi";
    assert_eq!(send_and_shut(&mut connect(fe), refused), b"");
    assert_eq!(send_and_shut(&mut connect(fe), b"hi, no header"), b"");
}

#[test]
fn an_idle_stream_ends_with_the_timeout_of_the_half_closed_side() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let server = listener.local_addr().expect("address").port();
    let fe = free_port();
    let _proxy = Proxying::start(&format!(
        "{DEFAULTS}    timeout server-fin 200ms\nlisten li\n    bind 127.0.0.1:{fe}\n    \
         server s 127.0.0.1:{server}\n"
    ));
    let mut client = connect(fe);
    client.shutdown(Shutdown::Write).expect("shutdown");
    let started = Instant::now();
    let (_held, _) = listener.accept().expect("accept");
    assert_eq!(rest(&mut client), b"");
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[test]
fn http_fetches_wait_for_the_head_of_a_tcp_request() {
    let server = echo();
    let fe = free_port();
    let _proxy = Proxying::start(&format!(
        "{DEFAULTS}listen li\n    bind 127.0.0.1:{fe}\n    server s 127.0.0.1:{server}\n    \
         tcp-request inspect-delay 2s\n    \
         tcp-request content reject if {{ path /no }}\n    \
         tcp-request content accept if HTTP\n    tcp-request content reject\n"
    ));
    let request = b"GET /yes HTTP/1.1\r\nhost: a\r\n\r\n";
    let mut client = connect(fe);
    client.write_all(&request[..9]).expect("send");
    thread::sleep(Duration::from_millis(50));
    let answer = send_and_shut(&mut client, &request[9..]);
    assert_eq!(answer, request);
    let refused = send_and_shut(&mut connect(fe), b"GET /no HTTP/1.1\r\n\r\n");
    assert_eq!(refused, b"");
}

#[test]
fn response_rules_of_an_http_proxy_refuse_a_response() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let server = listener.local_addr().expect("address").port();
    thread::spawn(move || {
        for mut connection in listener.incoming().flatten() {
            let mut buffer = [0; 1024];
            let _ = connection.read(&mut buffer);
            let _ = connection.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok");
            let _ = connection.read(&mut buffer);
        }
    });
    let fe = free_port();
    let _proxy = Proxying::start(&format!(
        "{DEFAULTS}listen li\n    mode http\n    bind 127.0.0.1:{fe}\n    \
         server s 127.0.0.1:{server}\n    tcp-response inspect-delay 1s\n    \
         tcp-response content reject if {{ status 200 }}\n"
    ));
    let mut client = connect(fe);
    client
        .write_all(b"GET / HTTP/1.1\r\nhost: a\r\n\r\n")
        .expect("send");
    assert_eq!(rest(&mut client), b"");
}

#[test]
fn a_connection_told_of_one_client_serves_no_other() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let server = listener.local_addr().expect("address").port();
    // Answers each request with the PROXY line of its connection.
    thread::spawn(move || {
        for connection in listener.incoming().flatten() {
            thread::spawn(move || {
                let mut reader = BufReader::new(connection);
                let mut told = String::new();
                let _ = reader.read_line(&mut told);
                let mut line = String::new();
                while matches!(reader.read_line(&mut line), Ok(1..)) {
                    if line == "\r\n" {
                        let answer = format!(
                            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{told}",
                            told.len()
                        );
                        let _ = reader.get_mut().write_all(answer.as_bytes());
                    }
                    line.clear();
                }
            });
        }
    });
    let fe = free_port();
    let _proxy = Proxying::start(&format!(
        "{DEFAULTS}listen li\n    mode http\n    http-reuse always\n    \
         bind 127.0.0.1:{fe} accept-proxy\n    server s 127.0.0.1:{server} send-proxy\n"
    ));
    for source in ["10.0.0.1", "10.0.0.2", "10.0.0.1"] {
        let header = format!("PROXY TCP4 {source} 10.9.9.9 7 80\r\n");
        let mut client = connect(fe);
        let request = format!("{header}GET / HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\r\n");
        client.write_all(request.as_bytes()).expect("send");
        let answer = String::from_utf8_lossy(&rest(&mut client)).into_owned();
        assert!(answer.ends_with(&header), "{answer:?}");
    }
}
