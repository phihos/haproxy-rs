//! Queues of a running proxy: a stream which waits is served once, gives up
//! once or is refused, and no slot is lost.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread;
use std::time::{Duration, Instant};

use crate::tests::{Proxying, command, free_port};

/// A server which answers a request when the test says so, and tells which
/// ones it has.
struct Held {
    port: u16,
    seen: Receiver<(u32, Sender<()>)>,
    /// Those which have been taken from `seen` and are not answered.
    pending: RefCell<VecDeque<Sender<()>>>,
}

fn held_server() -> Held {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("address").port();
    let (tell, seen) = channel();
    thread::spawn(move || {
        for connection in listener.incoming() {
            let Ok(mut connection) = connection else {
                return;
            };
            let tell = tell.clone();
            thread::spawn(move || {
                let mut request = Vec::new();
                let mut buffer = [0; 4096];
                loop {
                    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                        match connection.read(&mut buffer) {
                            Ok(n) if n > 0 => request.extend_from_slice(&buffer[..n]),
                            _ => return,
                        }
                    }
                    let path = String::from_utf8_lossy(&request);
                    let number = path
                        .split(['/', ' '])
                        .nth(2)
                        .and_then(|word| word.parse().ok())
                        .unwrap_or(0);
                    request.clear();
                    // Each request has a gate of its own: one of a client
                    // which has gone may arrive after the next.
                    let (release, gate) = channel::<()>();
                    let _ = tell.send((number, release));
                    if gate.recv().is_err() {
                        return;
                    }
                    let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
                    if connection.write_all(answer).is_err() {
                        return;
                    }
                }
            });
        }
    });
    Held {
        port,
        seen,
        pending: RefCell::default(),
    }
}

impl Held {
    fn next(&self) -> u32 {
        let (number, release) = self
            .seen
            .recv_timeout(Duration::from_secs(5))
            .expect("a request");
        self.pending.borrow_mut().push_back(release);
        number
    }

    /// Answers the oldest request which [`Held::next`] has given.
    fn answer(&self) {
        let oldest = self.pending.borrow_mut().pop_front();
        // Its connection may be gone.
        let _ = oldest.expect("a request to answer").send(());
    }
}

/// A proxy with one server which takes one stream at a time.
struct Setup {
    proxy: Proxying,
    port: u16,
    socket: PathBuf,
    server: Held,
}

impl Setup {
    fn new(backend: &str, threads: usize) -> Setup {
        let server = held_server();
        let port = free_port();
        let socket = std::env::temp_dir().join(format!("hap-queue-{}-{port}", std::process::id()));
        let config = format!(
            "global\n    stats socket {} level admin\ndefaults\n    mode http\n    \
             timeout client 20s\n    timeout server 20s\n    timeout connect 5s\nlisten l\n    \
             bind 127.0.0.1:{port}\n    {backend}\n    server s 127.0.0.1:{} maxconn 1\n",
            socket.display(),
            server.port
        );
        Setup {
            proxy: Proxying::with(&config, threads, 1000),
            port,
            socket,
            server,
        }
    }

    fn send(&self, number: u32) -> TcpStream {
        let mut client = TcpStream::connect(("127.0.0.1", self.port)).expect("connect");
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("timeout");
        write!(
            client,
            "GET /{number} HTTP/1.1\r\nhost: h\r\nconnection: close\r\n\r\n"
        )
        .expect("send");
        client
    }

    /// The value of a column of `show stat` in the row of `name`.
    fn stat(&self, name: &str, column: &str) -> String {
        let table = command(&self.socket, "show stat\n");
        let mut lines = table.lines();
        let header = lines.next().expect("a header").trim_start_matches("# ");
        let at = header
            .split(',')
            .position(|c| c == column)
            .expect("the column");
        let row = lines
            .find(|l| l.split(',').nth(1) == Some(name))
            .expect("the row");
        row.split(',').nth(at).unwrap_or_default().to_string()
    }

    fn until(&self, name: &str, column: &str, value: &str) {
        let start = Instant::now();
        while self.stat(name, column) != value {
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "{name} {column} is {} and not {value}",
                self.stat(name, column)
            );
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// Sends `number` and waits until it is in a queue, which then has
    /// `queued` streams.
    fn queue(&self, number: u32, queued: u32) -> TcpStream {
        let client = self.send(number);
        self.until("BACKEND", "qcur", &queued.to_string());
        client
    }

    fn end(self) {
        drop(self.proxy);
        let _ = std::fs::remove_file(self.socket);
    }
}

fn status(mut client: TcpStream) -> String {
    let mut answer = String::new();
    client.read_to_string(&mut answer).expect("an answer");
    answer.split(' ').nth(1).unwrap_or_default().to_string()
}

#[test]
fn queued_streams_are_served_in_order_and_once() {
    let setup = Setup::new("", 4);
    let first = setup.send(0);
    assert_eq!(setup.server.next(), 0);
    let waiting: Vec<_> = (1..=3).map(|n| setup.queue(n, n)).collect();
    setup.server.answer();
    for number in 1..=3 {
        assert_eq!(setup.server.next(), number);
        setup.server.answer();
    }
    assert_eq!(status(first), "200");
    for client in waiting {
        assert_eq!(status(client), "200");
    }
    setup.until("BACKEND", "qcur", "0");
    assert_eq!(setup.stat("BACKEND", "qmax"), "3");
    // A slot given back while nobody waits is there for the next.
    let later = setup.send(9);
    assert_eq!(setup.server.next(), 9);
    setup.server.answer();
    assert_eq!(status(later), "200");
    assert!(setup.server.seen.try_recv().is_err(), "served twice");
    setup.end();
}

#[test]
fn a_client_which_gives_up_passes_its_turn() {
    let setup = Setup::new("", 2);
    let first = setup.send(0);
    assert_eq!(setup.server.next(), 0);
    let second = setup.queue(1, 1);
    let third = setup.queue(2, 2);
    drop(second);
    setup.until("BACKEND", "qcur", "1");
    setup.server.answer();
    assert_eq!(setup.server.next(), 2);
    setup.server.answer();
    assert_eq!((status(first), status(third)), ("200".into(), "200".into()));
    setup.until("BACKEND", "cli_abrt", "1");
    setup.end();
}

#[test]
fn a_client_may_leave_as_it_is_given_the_slot() {
    let setup = Setup::new("", 4);
    for round in 0..150u64 {
        let first = setup.send(0);
        setup.server.next();
        let second = setup.queue(1, 1);
        let third = setup.queue(2, 2);
        // The slot is offered to the second while it is closing.
        let closing = thread::spawn(move || {
            if round % 3 == 0 {
                thread::sleep(Duration::from_micros(round * 7));
            }
            drop(second);
        });
        setup.server.answer();
        closing.join().expect("closed");
        loop {
            let number = setup.server.next();
            setup.server.answer();
            if number == 2 {
                break;
            }
        }
        assert_eq!((status(first), status(third)), ("200".into(), "200".into()));
        setup.until("s", "scur", "0");
        setup.until("BACKEND", "qcur", "0");
    }
    setup.end();
}

#[test]
fn a_server_in_maintenance_turns_its_waiting_streams_away() {
    let setup = Setup::new("", 2);
    let first = setup.send(0);
    assert_eq!(setup.server.next(), 0);
    let waiting: Vec<_> = (1..=2).map(|n| setup.queue(n, n)).collect();
    command(&setup.socket, "set server l/s state maint\n");
    for client in waiting {
        assert_eq!(status(client), "503");
    }
    setup.server.answer();
    assert_eq!(status(first), "200");
    command(&setup.socket, "set server l/s state ready\n");
    let later = setup.send(3);
    assert_eq!(setup.server.next(), 3);
    setup.server.answer();
    assert_eq!(status(later), "200");
    setup.end();
}

#[test]
fn a_higher_maxconn_takes_those_who_wait() {
    let setup = Setup::new("", 4);
    let first = setup.send(0);
    assert_eq!(setup.server.next(), 0);
    let waiting: Vec<_> = (1..=3).map(|n| setup.queue(n, n)).collect();
    command(&setup.socket, "set maxconn server l/s 3\n");
    let mut taken = [setup.server.next(), setup.server.next()];
    taken.sort_unstable();
    assert_eq!(taken, [1, 2]);
    setup.until("BACKEND", "qcur", "1");
    command(&setup.socket, "set maxconn server l/s 0\n");
    assert_eq!(setup.server.next(), 3);
    (0..4).for_each(|_| setup.server.answer());
    for client in waiting.into_iter().chain([first]) {
        assert_eq!(status(client), "200");
    }
    setup.until("s", "scur", "0");
    setup.end();
}

#[test]
fn a_stream_waits_for_the_queue_timeout_only() {
    let setup = Setup::new("timeout queue 200ms", 2);
    let first = setup.send(0);
    assert_eq!(setup.server.next(), 0);
    let second = setup.queue(1, 1);
    assert_eq!(status(second), "503");
    setup.server.answer();
    assert_eq!(status(first), "200");
    assert_eq!(setup.stat("BACKEND", "econ"), "1");
    let later = setup.send(2);
    assert_eq!(setup.server.next(), 2);
    setup.server.answer();
    assert_eq!(status(later), "200");
    setup.end();
}

#[test]
fn a_server_marked_down_ends_the_streams_which_hold_it() {
    let server = held_server();
    let port = free_port();
    let socket = std::env::temp_dir().join(format!("hap-kill-{}-{port}", std::process::id()));
    let config = format!(
        "global\n    stats socket {} level admin\ndefaults\n    mode http\n    \
         timeout client 20s\n    timeout server 20s\n    timeout connect 5s\nlisten l\n    \
         bind 127.0.0.1:{port}\n    server s 127.0.0.1:{} maxconn 1 on-marked-down \
         shutdown-sessions\n",
        socket.display(),
        server.port
    );
    let setup = Setup {
        proxy: Proxying::with(&config, 4, 1000),
        port,
        socket,
        server,
    };
    let first = setup.send(0);
    assert_eq!(setup.server.next(), 0);
    let second = setup.queue(1, 1);
    command(&setup.socket, "set server l/s health down\n");
    command(&setup.socket, "set server l/s state maint\n");
    // Closed without an answer, and the one which waited is refused.
    assert_eq!(status(first), "");
    assert_eq!(status(second), "503");
    setup.until("s", "scur", "0");
    command(&setup.socket, "set server l/s state ready\n");
    let later = setup.send(2);
    assert_eq!(setup.server.next(), 2);
    setup.server.answer();
    setup.server.answer();
    assert_eq!(status(later), "200");
    setup.end();
}

#[test]
fn a_drained_backup_which_left_maintenance_takes_those_without_a_server() {
    let setup = Setup::new("balance sticky\n    default-server backup", 1);
    command(&setup.socket, "disable server l/s\n");
    command(&setup.socket, "set server l/s state drain\n");
    let client = setup.send(1);
    assert_eq!(setup.server.next(), 1);
    setup.server.answer();
    assert_eq!(status(client), "200");
    setup.end();
}
