//! Sequences of frames and of the application's calls, and the state after
//! each, as recorded from C's `mux_quic.c` by `testdata/record.py`.

use std::collections::{BTreeSet, HashSet};
use std::fmt::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use super::super::*;
use crate::frame::{self, Frames};
use crate::packet::PacketType;

fn hash(data: &[u8]) -> u32 {
    data.iter().fold(2_166_136_261, |h, &b| {
        (h ^ u32::from(b)).wrapping_mul(16_777_619)
    })
}

struct Peer {
    mux: Mux,
    committed: Arc<AtomicU32>,
    /// How much the application takes of what it is given, and from how much
    /// on it takes anything.
    take: usize,
    need: usize,
    outstanding: Vec<Record>,
    attached: HashSet<u64>,
    out: String,
}

fn setup(bufsize: u32, words: &[u64]) -> Peer {
    let [back, cwnd, total, elast, actconn, hard] = words[..6] else {
        panic!("setup");
    };
    let params = |v: &[u64]| TransportParameters {
        initial_max_data: v[0],
        initial_max_stream_data_bidi_local: v[1],
        initial_max_stream_data_bidi_remote: v[2],
        initial_max_stream_data_uni: v[3],
        initial_max_streams_bidi: v[4],
        initial_max_streams_uni: v[5],
        ..TransportParameters::default()
    };
    let committed = Arc::new(AtomicU32::new(0));
    let load = Load {
        hard_max_connections: hard as u32,
        connections: actconn as u32,
    };
    let elasticity = (elast != 0).then(|| Elasticity {
        percent: elast as u32,
        thread_groups: 1,
        committed: committed.clone(),
        load: Arc::new(move || load),
    });
    let side = if back != 0 {
        Side::Client
    } else {
        Side::Server
    };
    let settings = Settings {
        small: 0,
        bufsize,
        max_frame_loss: 1000,
        max_total_streams: total,
        elasticity,
    };
    let mut mux = Mux::new(side, &params(&words[6..12]), settings);
    mux.peer_parameters(&params(&words[12..18]));
    mux.set_window(cwnd);
    let mut attached = HashSet::new();
    // C's connection to a server starts with the stream it was opened for.
    if back != 0 {
        let id = mux.open(true).expect("a stream");
        mux.attach(id);
        attached.insert(id);
    }
    Peer {
        mux,
        committed,
        take: words[18] as usize,
        need: words[19] as usize,
        outstanding: Vec::new(),
        attached,
        out: String::new(),
    }
}

impl Peer {
    /// The application, as C calls `rcv_buf`, for each stream it is told of.
    fn react(&mut self) {
        while let Some(event) = self.mux.poll_event() {
            if let Event::Readable(id) = event {
                self.read(id);
            }
        }
    }

    fn read(&mut self, id: u64) {
        loop {
            let Some(stream) = self.mux.streams.get(&id) else {
                return;
            };
            let ready = stream.ready().len();
            if stream.flags.read_aborted || ready == 0 {
                return;
            }
            let take = if ready < self.need {
                0
            } else {
                ready.min(self.take)
            };
            if take != 0 {
                self.mux.consume(id, take);
            } else if !self.mux.need_more(id) {
                return;
            }
        }
    }

    fn result(&mut self, result: Result<(), Refused>) {
        let _ = writeln!(self.out, "r {}", u8::from(result.is_err()));
    }

    fn frames(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        for frame in Frames::new(bytes, PacketType::OneRtt, Side::Client, 0) {
            let _ = match frame.expect("a frame") {
                Frame::Stream(s) => writeln!(
                    self.out,
                    "F stream {} {} {} {} {}",
                    s.id,
                    s.offset,
                    s.data.len(),
                    u8::from(s.fin),
                    hash(s.data)
                ),
                Frame::MaxData { max } => writeln!(self.out, "F maxdata {max}"),
                Frame::MaxStreamData { id, max } => {
                    writeln!(self.out, "F maxstreamdata {id} {max}")
                }
                Frame::MaxStreams { max, .. } => writeln!(self.out, "F maxstreams {max}"),
                Frame::ResetStream {
                    id,
                    code,
                    final_size,
                } => writeln!(self.out, "F reset {id} {code} {final_size}"),
                Frame::StopSending { id, code } => writeln!(self.out, "F stop {id} {code}"),
                other => writeln!(self.out, "F other {other:?}"),
            };
        }
    }

    /// What C does when the mux's tasklet runs, with a transport which takes
    /// `budget` bytes of STREAM frames and any other frame.
    fn send(&mut self, budget: usize) {
        if self.mux.error.is_some() {
            return;
        }
        let mut bytes = Vec::new();
        let records = &mut self.outstanding;
        while self.mux.send_control(1 << 20, &mut bytes, records) {}
        while self.mux.send_ends(1 << 20, &mut bytes, records) {}
        self.mux.send_data(budget, &mut bytes, records, false);
        self.frames(&bytes);
        self.mux.process();
    }

    fn op(&mut self, op: char, a: [u64; 5]) {
        let [a, b, c, d, e] = a;
        match op {
            'S' => {
                let mut data: Vec<u8> = (0..c).map(|i| ((b + i) * 7 + a) as u8).collect();
                if e != 0 && c != 0 {
                    data[((e - 1) % c) as usize] ^= 1;
                }
                let result = self.mux.receive(&Frame::Stream(frame::Stream {
                    id: a,
                    offset: b,
                    fin: d != 0,
                    with_length: true,
                    data: &data,
                }));
                self.react();
                self.result(result);
            }
            'R' => {
                let r = self.mux.receive(&Frame::ResetStream {
                    id: a,
                    code: b,
                    final_size: c,
                });
                self.result(r);
            }
            'P' => {
                let r = self.mux.receive(&Frame::StopSending { id: a, code: b });
                self.result(r);
            }
            'M' => {
                let r = self.mux.receive(&Frame::MaxData { max: a });
                self.result(r);
            }
            'N' => {
                let r = self.mux.receive(&Frame::MaxStreamData { id: a, max: b });
                self.result(r);
            }
            'X' => {
                let r = self.mux.receive(&Frame::MaxStreams {
                    bidirectional: a != 0,
                    max: b,
                });
                self.result(r);
            }
            'V' => (self.take, self.need) = (a as usize, b as usize),
            'O' => {
                let _ = match self.mux.open(a != 0) {
                    Ok(id) => writeln!(self.out, "o {id}"),
                    Err(_) => writeln!(self.out, "o -"),
                };
            }
            'H' => {
                let open = self.mux.state(a).is_some_and(|s| s != State::Closed);
                if open && self.attached.insert(a) {
                    self.mux.attach(a);
                }
            }
            'D' => {
                if self.mux.streams.get(&a).is_some_and(|s| s.attached) {
                    self.mux.detach(a);
                }
            }
            'W' => {
                let data: Vec<u8> = (0..b).map(|i| ((d + i) * 11) as u8).collect();
                let taken = self.mux.write(a, &data, c != 0);
                let _ = writeln!(self.out, "w {taken}");
            }
            'K' => self.mux.reset(a, b),
            'T' => self.mux.stop_sending(a, b),
            'G' => self.send(a as usize),
            'L' => {
                let mut bytes = Vec::new();
                self.mux
                    .send_lost(a as usize, &mut bytes, &mut self.outstanding);
                self.frames(&bytes);
            }
            'A' | 'Z' => {
                if !self.outstanding.is_empty() {
                    let at = a as usize % self.outstanding.len();
                    let record = self.outstanding.remove(at);
                    if op == 'A' {
                        self.mux.acked(record);
                    } else {
                        assert!(self.mux.declare_lost(record));
                    }
                }
            }
            'Q' => self.mux.set_window(a),
            _ => panic!("unknown operation {op}"),
        }
        self.react();
    }

    fn dump(&mut self) {
        let mux = &self.mux;
        let out = &mut self.out;
        let local = &mux.local;
        let _ = writeln!(
            out,
            "C {} {} {} | {} {} {} {} {} {} | {} | {}",
            mux.credit.limit,
            mux.credit.real,
            mux.credit.soft,
            local.streams_bidi,
            local.streams_bidi_window,
            local.closed_bidi,
            local.max_data,
            local.received,
            local.consumed,
            mux.remote.streams_bidi,
            mux.in_flight,
        );
        for (&id, s) in &mux.streams {
            let f = s.flags;
            let flags = u32::from(f.size_known)
                | u32::from(f.fin) << 1
                | u32::from(f.blocked_room) << 2
                | u32::from(f.detached) << 3
                | u32::from(f.read_aborted) << 6
                | u32::from(f.to_reset) << 7
                | u32::from(f.to_stop_sending) << 9
                | u32::from(f.received_reset) << 11;
            let _ = write!(
                out,
                "s {id} {} {flags:x} {} {} {} {} {} | {} {} {} |",
                s.state as u8,
                s.offset,
                s.offset_max,
                s.max_data,
                s.max_data_base,
                u8::from(s.attached),
                s.credit.limit,
                s.credit.real,
                s.credit.soft,
            );
            for buffer in s.buffers.iter() {
                let _ = write!(out, " [{} {}", buffer.base, buffer.end);
                for (start, data) in buffer.pieces() {
                    let _ = write!(out, " {start}+{}:{}", data.len(), hash(data));
                }
                out.push(']');
            }
            out.push('\n');
        }
        for (&id, desc) in &mux.tx {
            desc.dump(id, out);
        }
        out.push('q');
        for id in mux.sending.items.values() {
            let _ = write!(out, " {id}");
        }
        out.push('\n');
    }
}

/// Runs one recorded case: what C printed, from our side.
pub fn run(bufsize: u32, case: &str) -> String {
    let mut ops = case.split(';').map(|op| {
        let mut words = op.split_whitespace();
        let name = words.next().and_then(|w| w.chars().next()).unwrap_or(' ');
        let numbers: Vec<u64> = words.map(|w| w.parse().expect("a number")).collect();
        (name, numbers)
    });
    let (_, words) = ops.next().expect("a setup");
    let mut peer = setup(bufsize, &words);
    // The recorded figures are without it: `tests/released.rs` covers it.
    peer.mux.released.off = true;
    // Where a frame is cut is the sender's choice: `tests.rs` covers ours.
    peer.mux.cuts_anywhere = true;
    peer.dump();
    for (name, numbers) in ops {
        let mut a = [0; 5];
        a[..numbers.len()].copy_from_slice(&numbers);
        peer.op(name, a);
        if let Some(error) = peer.mux.error {
            let _ = writeln!(peer.out, "E {} {}", error.code, u8::from(error.application));
            break;
        }
        peer.dump();
    }
    peer.out.push_str(".\n");
    drop(peer.mux);
    assert_eq!(peer.committed.load(Ordering::Relaxed), 0, "{case}");
    peer.out
}

/// Cases with C's answer: `B <bufsize>`, the case, the lines C printed up to
/// a single dot.
fn check(recorded: &str) -> usize {
    let mut lines = recorded.lines();
    let mut failed = BTreeSet::new();
    let mut count = 0;
    let mut bufsize = 16384;
    while let Some(line) = lines.next() {
        if let Some(size) = line.strip_prefix("B ") {
            bufsize = size.parse().expect("a size");
            continue;
        }
        let mut expected = String::new();
        for line in lines.by_ref() {
            expected.push_str(line);
            expected.push('\n');
            if line == "." {
                break;
            }
        }
        count += 1;
        let ours = run(bufsize, line);
        if ours != expected {
            let at = ours
                .lines()
                .zip(expected.lines())
                .position(|(a, b)| a != b)
                .unwrap_or_else(|| ours.lines().count().min(expected.lines().count()));
            eprintln!(
                "case {count} differs at line {at}: ours {:?}, C {:?}\n  B {bufsize}\n  {line}",
                ours.lines().nth(at),
                expected.lines().nth(at)
            );
            failed.insert(count);
            if failed.len() > 5 {
                break;
            }
        }
    }
    assert!(
        failed.is_empty(),
        "{} of {count} cases differ",
        failed.len()
    );
    count
}

#[test]
fn like_c() {
    check(include_str!("../testdata/c_streams.txt"));
}

/// For `testdata/record.py --compare`: the file named by `STREAMS_CASES`.
#[test]
#[ignore]
fn compare_with_c() {
    let path = std::env::var("STREAMS_CASES").expect("STREAMS_CASES");
    let text = std::fs::read_to_string(path).expect("the cases");
    println!("{} cases agree", check(&text));
}
