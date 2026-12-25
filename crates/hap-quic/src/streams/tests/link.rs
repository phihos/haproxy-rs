//! A client and a server mux over a link which loses, repeats and reorders
//! packets: requests and answers arrive whole, or are reset.

use std::collections::{BTreeMap, VecDeque};

use super::*;

struct Random(u64);

impl Random {
    fn below(&mut self, limit: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % limit.max(1)
    }
}

/// What a byte of a stream is.
fn byte(id: u64, to_server: bool, at: usize) -> u8 {
    (at as u64 * 31 + id * 7 + u64::from(to_server)) as u8
}

struct Exchange {
    /// Bytes to send and sent.
    out: usize,
    written: usize,
    /// Bytes to get and got.
    expected: usize,
    read: usize,
    /// Waiting for a `Writable` event.
    waiting: bool,
    ended: bool,
}

struct End {
    mux: Mux,
    server: bool,
    streams: BTreeMap<u64, Exchange>,
    done: usize,
    reset: usize,
}

/// The lengths of the request and the answer of the stream `id`.
fn lengths(id: u64) -> (usize, usize) {
    let seed = id / 4 * 2_654_435_761;
    ((seed % 3000) as usize, (seed / 3000 % 7000) as usize)
}

impl End {
    fn run(&mut self, random: &mut Random) {
        while let Some(event) = self.mux.poll_event() {
            match event {
                Event::Opened(id) if self.server => {
                    self.mux.attach(id);
                    let (request, answer) = lengths(id);
                    self.streams.insert(
                        id,
                        Exchange {
                            out: answer,
                            written: 0,
                            expected: request,
                            read: 0,
                            waiting: false,
                            ended: false,
                        },
                    );
                }
                Event::Writable(id) => {
                    if let Some(x) = self.streams.get_mut(&id) {
                        x.waiting = false;
                    }
                }
                // The peer gave up: so do we.
                Event::Reset { id, .. } | Event::StopSending { id, .. } => {
                    if self.streams.remove(&id).is_some() {
                        self.mux.reset(id, 1);
                        self.mux.stop_sending(id, 1);
                        self.mux.detach(id);
                        self.reset += 1;
                    }
                }
                Event::Opened(_) | Event::Readable(_) => {}
            }
        }
        let ids: Vec<u64> = self.streams.keys().copied().collect();
        for id in ids {
            self.work(id, random);
        }
        self.mux.process();
    }

    fn work(&mut self, id: u64, random: &mut Random) {
        let server = self.server;
        let Some(x) = self.streams.get_mut(&id) else {
            return;
        };
        while let Some((data, fin)) = self.mux.read(id) {
            let take = (data.len() as u64).min(1 + random.below(2000)) as usize;
            for (i, &b) in data[..take].iter().enumerate() {
                assert_eq!(b, byte(id, server, x.read + i), "stream {id}");
            }
            if take == 0 {
                if fin && !x.ended {
                    x.ended = true;
                    assert_eq!(x.read, x.expected, "stream {id}");
                }
                break;
            }
            x.read += take;
            self.mux.consume(id, take);
        }
        // A server answers once it has the request.
        if (!server || x.ended) && !x.waiting && x.written <= x.out {
            let left = x.out - x.written;
            let chunk = (left as u64).min(1 + random.below(3000)) as usize;
            let data: Vec<u8> = (x.written..x.written + chunk)
                .map(|at| byte(id, !server, at))
                .collect();
            let fin = chunk == left;
            let taken = self.mux.write(id, &data, fin);
            x.written += taken;
            x.waiting = taken < chunk;
            if fin && taken == chunk {
                // Nothing more to write.
                x.written = x.out + 1;
            }
        }
        if x.ended && x.written > x.out {
            self.streams.remove(&id);
            self.mux.detach(id);
            self.done += 1;
        }
    }
}

enum Arrival {
    Packet(bool, Vec<u8>, Vec<Record>),
    Acked(bool, Vec<Record>),
    Lost(bool, Vec<Record>),
}

/// How a link treats packets.
#[derive(Clone, Copy)]
struct Link {
    bufsize: u32,
    /// Of 100 packets lost, and as many repeated.
    lose: u64,
    /// The longest way of a packet; 1 keeps the order.
    delay: u64,
}

/// Every exchange fits one receive buffer, and packets overtake each other.
const BAD: Link = Link {
    bufsize: 16384,
    lose: 10,
    delay: 30,
};

/// Exchanges over many buffers and windows, in order.
const SMALL: Link = Link {
    bufsize: BUFSIZE,
    lose: 0,
    delay: 1,
};

/// Runs `requests` exchanges; returns how many ran to the end and how many
/// were reset. `None` for a run which is not checked to its end, as the
/// receiver had refused frames.
fn run(seed: u64, requests: usize, link: Link, resets: u64) -> Option<(usize, usize)> {
    let mut random = Random(seed * 2 + 1);
    let windows = [600, 2000, 20_000];
    let stream = windows[random.below(3) as usize];
    let data = stream * (1 + random.below(4));
    let limits = parameters(data, stream, 1 + random.below(8));
    let mut ends = [Side::Server, Side::Client].map(|side| End {
        mux: mux(
            side,
            &limits,
            &limits,
            Settings {
                small: 0,
                bufsize: link.bufsize,
                ..settings()
            },
        ),
        server: side == Side::Server,
        streams: BTreeMap::new(),
        done: 0,
        reset: 0,
    });
    for end in &mut ends {
        end.mux
            .set_window(u64::from(link.bufsize) * (1 + random.below(20)));
    }
    let mut wire: BTreeMap<(u64, u64), Arrival> = BTreeMap::new();
    let mut count = 0;
    let mut opened = 0;
    let mut lost: VecDeque<u64> = VecDeque::new();
    for now in 0..400_000_u64 {
        let [server, client] = &mut ends;
        if opened < requests
            && let Ok(id) = client.mux.open(true)
        {
            opened += 1;
            client.mux.attach(id);
            let (request, answer) = lengths(id);
            client.streams.insert(
                id,
                Exchange {
                    out: request,
                    written: 0,
                    expected: answer,
                    read: 0,
                    waiting: false,
                    ended: false,
                },
            );
        }
        if resets != 0 && random.below(1000) < resets {
            let end = if random.below(2) == 0 {
                &mut *server
            } else {
                &mut *client
            };
            let ids: Vec<u64> = end.streams.keys().copied().collect();
            if !ids.is_empty() {
                let id = ids[random.below(ids.len() as u64) as usize];
                if end.streams.remove(&id).is_some() {
                    end.mux.reset(id, 2);
                    end.mux.stop_sending(id, 2);
                    end.mux.detach(id);
                    end.reset += 1;
                }
            }
        }
        for end in &mut ends {
            end.run(&mut random);
        }
        // One packet of each end.
        for (to_server, end) in [(false, 0), (true, 1)] {
            let mux = &mut ends[end].mux;
            let room = 40 + random.below(1200) as usize;
            let mut bytes = Vec::new();
            let mut records = Vec::new();
            if mux.has_lost() {
                mux.fill_lost(room, &mut bytes, &mut records);
            }
            if mux.wants_to_send() {
                mux.fill(room - bytes.len(), &mut bytes, &mut records);
            }
            assert!(bytes.len() <= room);
            if records.is_empty() {
                continue;
            }
            count += 1;
            let delay = 1 + random.below(link.delay);
            if random.below(100) < link.lose {
                wire.insert((now + 40, count), Arrival::Lost(!to_server, records));
                lost.push_back(count);
                continue;
            }
            if random.below(100) < link.lose {
                // Twice.
                count += 1;
                let again = now + delay + random.below(link.delay + 10);
                let copy = Arrival::Packet(to_server, bytes.clone(), Vec::new());
                wire.insert((again, count), copy);
            }
            wire.insert(
                (now + delay, count),
                Arrival::Packet(to_server, bytes, records),
            );
        }
        while wire
            .first_key_value()
            .is_some_and(|(&(at, _), _)| at <= now)
        {
            let Some((_, arrival)) = wire.pop_first() else {
                break;
            };
            match arrival {
                Arrival::Packet(to_server, bytes, records) => {
                    let mux = &mut ends[usize::from(!to_server)].mux;
                    let mut taken = true;
                    for frame in frames(&bytes) {
                        match mux.receive(&frame) {
                            Ok(()) => {}
                            // Each frame by itself; the connection's own tests
                            // cover whole packets.
                            Err(Refused::NotAcknowledged) => taken = false,
                            Err(Refused::Close(error)) => {
                                panic!("seed {seed}: {error:?} {frame:?}")
                            }
                        }
                    }
                    if !records.is_empty() {
                        let back = if taken {
                            Arrival::Acked(!to_server, records)
                        } else {
                            Arrival::Lost(!to_server, records)
                        };
                        count += 1;
                        wire.insert((now + 1 + random.below(link.delay), count), back);
                    }
                }
                Arrival::Acked(to_server, records) => {
                    let mux = &mut ends[usize::from(!to_server)].mux;
                    for record in records {
                        mux.acked(record);
                    }
                }
                Arrival::Lost(to_server, records) => {
                    let refused = ends[usize::from(to_server)].mux.gap_limit();
                    let mux = &mut ends[usize::from(!to_server)].mux;
                    for record in records {
                        if !mux.lost(record) {
                            assert!(refused > 0, "seed {seed}: lost too often");
                            return None;
                        }
                    }
                }
            }
        }
        let [server, client] = &ends;
        if opened == requests
            && wire.is_empty()
            && ends
                .iter()
                .all(|e| !e.mux.has_lost() && !e.mux.wants_to_send())
            && ends.iter().all(|e| e.streams.is_empty())
            && server.mux.open_streams() == 0
            && client.mux.open_streams() == 0
        {
            // Nothing is left behind.
            for end in &ends {
                assert!(end.mux.tx.is_empty(), "seed {seed}");
                assert_eq!(end.mux.in_flight, 0, "seed {seed}");
            }
            return Some((client.done, client.reset));
        }
    }
    let state: Vec<_> = ends
        .iter()
        .map(|e| (e.done, e.reset, e.streams.len(), e.mux.open_streams()))
        .collect();
    panic!("seed {seed}: not done, {opened} opened, {state:?}");
}

#[test]
fn whole_transfers() {
    for seed in 0..40 {
        assert_eq!(run(seed, 30, SMALL, 0), Some((30, 0)), "seed {seed}");
    }
}

#[test]
fn loss_reordering_and_duplicates() {
    for seed in 0..40 {
        assert_eq!(run(seed, 20, BAD, 0), Some((20, 0)), "seed {seed}");
    }
}

#[test]
fn streams_reset_midway() {
    for seed in 0..40 {
        let link = if seed % 2 == 0 { SMALL } else { BAD };
        let (done, reset) = run(seed, 30, link, 20).expect("an end");
        assert!(done + reset <= 30, "seed {seed}");
    }
}

/// Many more seeds, for `--ignored`.
#[test]
#[ignore]
fn long_run() {
    let number = |name, default| {
        std::env::var(name)
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(default)
    };
    let (seconds, base) = (number("LINK_SECONDS", 10), number("LINK_SEED", 1000));
    let start = std::time::Instant::now();
    let (mut runs, mut unchecked) = (0, 0);
    while start.elapsed().as_secs() < seconds {
        let seed = base + runs;
        let link = if seed % 2 == 0 { SMALL } else { BAD };
        let end = run(seed, 50, link, (seed % 5).saturating_sub(2) * 10);
        unchecked += u64::from(end.is_none());
        runs += 1;
    }
    println!("{runs} runs, {unchecked} unchecked");
}
