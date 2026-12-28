//! What the recorded comparison with the reference (tests/reference.rs) cannot
//! show: servers, timers, dates, UNIX sockets and TLS.

use super::*;
use crate::context::{Addresses, Context};
use crate::expr::ParseEnv;
use crate::place::val;
use std::net::SocketAddr;

struct Stream {
    timing: Timing,
    early: bool,
    unix: bool,
    /// The server's source was never filled in.
    unfilled: bool,
    /// The line is a session's, which has no stream.
    sessionless: bool,
    captures: Vec<Option<Vec<u8>>>,
}

impl Default for Stream {
    fn default() -> Stream {
        Stream {
            timing: Timing {
                // 2024-04-26 07:41:11.0075 UTC
                accept: (1_714_117_271, 7_500),
                handshake: 2,
                idle: 3000,
                request: 3010,
                queue: 3011,
                connect: 3031,
                data: 3061,
                close: 3101,
            },
            early: false,
            unix: false,
            unfilled: false,
            sessionless: false,
            captures: Vec::new(),
        }
    }
}

impl Context for Stream {
    fn without_stream(&self) -> bool {
        self.sessionless
    }

    fn as_log(&mut self) -> Option<&mut dyn LogContext> {
        Some(self)
    }

    fn client(&self) -> Addresses {
        Addresses {
            source: "10.0.0.1:4660".parse().ok(),
            destination: "[2001:db8::1]:443".parse().ok(),
        }
    }
}

impl LogContext for Stream {
    fn log_address(&self, end: Endpoint) -> Option<LogAddress> {
        let server: SocketAddr = "192.168.1.2:8080".parse().ok()?;
        match end {
            _ if self.unix => Some(LogAddress::Unix),
            Endpoint::BackendSource if self.unfilled => Some(LogAddress::Unspecified),
            Endpoint::Client => self.client().source.map(LogAddress::Ip),
            Endpoint::Frontend => self.client().destination.map(LogAddress::Ip),
            _ => Some(LogAddress::Ip(server)),
        }
    }

    fn timing(&self) -> Timing {
        self.timing
    }

    fn counts(&self) -> Counts {
        Counts {
            retries: 2,
            redispatched: true,
            bytes_from_server: 5,
            ..Counts::default()
        }
    }

    fn logs_early(&self) -> bool {
        self.early
    }

    fn frontend_is_ssl(&self) -> bool {
        true
    }

    fn target_name(&self) -> Option<&[u8]> {
        Some(b"srv1")
    }

    fn request_captures(&self) -> Option<&[Option<Vec<u8>>]> {
        Some(&self.captures)
    }
}

fn render(text: &str, stream: &mut Stream, size: usize) -> String {
    let resolve = &|_: &[u8]| None;
    let read = &|_: &[u8]| Err(std::io::Error::other("no files"));
    let mut env = ParseEnv::new(resolve, read);
    let mut format = compile(text.as_bytes(), &mut env, 0, val::FE_LOG_END).expect(text);
    let proxy = LogProxy {
        without_transaction: false,
        http: true,
        defaults: false,
        kind: "frontend",
        id: b"fe",
    };
    format.check(proxy, &mut env);
    String::from_utf8_lossy(&format.render(stream, size)).into_owned()
}

fn line(text: &str) -> String {
    render(text, &mut Stream::default(), 1024)
}

#[test]
fn timers() {
    assert_eq!(
        line("%Th %Ti %TR %Tq %Tw %Tc %Tr %Td %Ta %Tt %Tu"),
        "2 3000 8 3010 1 20 30 40 99 3101 101"
    );
    let mut early = Stream {
        early: true,
        ..Stream::default()
    };
    assert_eq!(
        render("%Ta %Tt %Tu %B %rc", &mut early, 1024),
        "+99 +3101 +101 +5 +2"
    );
    assert_eq!(
        render("%{+json}o %(a)Tt %(b:str)B %(c:bool)rc", &mut early, 1024),
        r#"{"a": 3101, "b": "5", "c": true}"#
    );
}

#[test]
fn dates() {
    assert_eq!(
        line("%t|%T|%Tl|%tr|%trg|%Ts|%ms|%{+X}Ts|%{+X}ms"),
        "26/Apr/2024:07:41:11.007|26/Apr/2024:07:41:11 +0000|26/Apr/2024:07:41:11 +0000\
         |26/Apr/2024:07:41:14.009|26/Apr/2024:07:41:14 +0000|1714117271|007|662B5A97|07"
    );
    // a plain date is written whole or not at all, and never quoted
    assert_eq!(line("%{+Q}t"), "26/Apr/2024:07:41:11.007");
    assert_eq!(render("a%t", &mut Stream::default(), 25), "a");
    assert_eq!(
        line("%{+json}o %(d)T"),
        r#"{"d": "26/Apr/2024:07:41:11 +0000"}"#
    );
}

#[test]
fn connections() {
    assert_eq!(
        line("%ci:%cp %fi:%fp %bi:%bp %si:%sp %s %ft"),
        "10.0.0.1:4660 2001:db8::1:443 192.168.1.2:8080 192.168.1.2:8080 srv1 ~"
    );
    assert_eq!(
        line("%{+X}ci:%{+X}cp %{+X}fi"),
        "0A000001:1234 20010DB8000000000000000000000001"
    );
    let mut unix = Stream {
        unix: true,
        ..Stream::default()
    };
    // the listener's id stands for the client's port
    assert_eq!(render("%ci:%cp %si:%sp", &mut unix, 1024), "unix:0 unix:0");
    // there is no address to write in hexadecimal: the line ends
    assert_eq!(render("a %{+X}ci b", &mut unix, 1024), "a ");
}

#[test]
fn unfilled_addresses() {
    let mut reversed = Stream {
        unfilled: true,
        ..Stream::default()
    };
    assert_eq!(
        render("%bi:%bp %si:%sp", &mut reversed, 1024),
        // a log line writes `-` for what a mandatory field leaves empty
        ":0 192.168.1.2:8080"
    );
}

#[test]
fn a_line_without_a_stream() {
    let text = "%[txn.timer.total] %[bc_be_queue] %[fc.timer.handshake]";
    let mut session = Stream {
        sessionless: true,
        ..Stream::default()
    };
    // only the handshake is the session's to tell
    let line = render(text, &mut session, 1024);
    assert_eq!(line, "  2");
    assert_ne!(render(text, &mut Stream::default(), 1024), line);
}

#[test]
fn capture_lists() {
    let mut stream = Stream {
        captures: vec![Some(b"a|b".to_vec()), None],
        ..Stream::default()
    };
    assert_eq!(render("%hr %hrl", &mut stream, 1024), "{a#7Cb|} a#7Cb -");
    assert_eq!(
        render("%{+json}o %(h)hrl", &mut stream, 1024),
        r#"{"h": ["a#7Cb", "-"]}"#
    );
}

#[test]
fn room() {
    let mut stream = Stream::default();
    assert_eq!(render("abcdef", &mut stream, 4), "abc");
    // an escape needs one byte more than plain text
    assert_eq!(render("%{+json}[str(\"a\\\"\")]", &mut stream, 5), r#""a""#);
    assert_eq!(render("%{+Q}[str(abc)]", &mut stream, 4), "");
    assert_eq!(render("%{+json}o %(a)[int(1)]", &mut stream, 3), "{\"");
}
