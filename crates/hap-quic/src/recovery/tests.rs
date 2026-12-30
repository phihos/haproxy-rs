//! The answers of C's own functions to sequences of operations on one path,
//! and tests of the interface. `testdata/record.py` made
//! `testdata/c_results.txt` and describes its lines; `HAP_QUIC_RECOVERY=<file>`
//! replays another file of that form.

use std::cell::Cell;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::Arc;

use hap_core::freq::tick;

use super::controller::Controller;
use super::*;

thread_local! {
    static RANDOM: Cell<u32> = const { Cell::new(0) };
}

/// The same sequence as the recorder's `__wrap_ha_random64`.
fn random() -> u32 {
    let n = RANDOM.get().wrapping_add(1);
    RANDOM.set(n);
    n.wrapping_mul(2_654_435_761).wrapping_add(12_345)
}

/// Frames are numbers, with their count of losses.
type Frames = Vec<(u64, u32)>;

#[derive(Default)]
struct Queue {
    max_loss: u32,
    requeued: Vec<(usize, u64)>,
}

impl Owner<Frames> for Queue {
    fn acked(&mut self, _: Space, _: &mut SentPacket<Frames>) -> bool {
        true
    }

    fn lost(&mut self, space: Space, packet: SentPacket<Frames>) -> bool {
        let mut open = true;
        for (id, losses) in packet.frames {
            open &= losses + 1 < self.max_loss;
            self.requeued.push((space as usize, id));
        }
        open
    }
}

struct Case {
    initial_discarded: bool,
    now: u32,
    recovery: Recovery<Frames>,
    memory: Rc<TxMemory>,
    queue: Queue,
}

struct Words<'a>(std::str::SplitAsciiWhitespace<'a>);

impl Words<'_> {
    fn num(&mut self) -> u64 {
        self.0.next().unwrap().parse().unwrap()
    }

    fn signed(&mut self) -> i64 {
        self.0.next().unwrap().parse().unwrap()
    }
}

fn space(n: u64) -> Space {
    Space::ALL[n as usize]
}

fn start(words: &mut Words) -> Case {
    let back = words.num() != 0;
    let algorithm = [
        Algorithm::NewReno,
        Algorithm::Cubic,
        Algorithm::Bbr,
        Algorithm::Nocc,
    ][words.num() as usize];
    let mtu = if words.num() != 0 { MTU_IPV4 } else { MTU_IPV6 };
    let max_window = words.num();
    let initial_rtt = words.num() as u32;
    let reorder_ratio = words.num() as u32;
    let cubic_min_losses = words.num() as u32;
    let hystart = words.num() != 0;
    let memory = Rc::new(TxMemory::new(Arc::default(), words.num()));
    let max_loss = words.num() as u32;
    let pacing = words.num() != 0;
    let now = Time {
        ms: words.num() as u32,
        ns: words.num(),
    };
    RANDOM.set(0);
    let settings = Settings {
        algorithm,
        max_window,
        initial_rtt,
        reorder_ratio,
        cubic_min_losses,
        hystart,
        pacing,
        random,
    };
    let side = if back { Side::Client } else { Side::Server };
    Case {
        initial_discarded: false,
        now: now.ms,
        recovery: Recovery::new(&settings, side, mtu, memory.clone(), now),
        memory,
        queue: Queue {
            max_loss,
            requeued: Vec::new(),
        },
    }
}

impl Case {
    fn dump(&self, out: &mut String) {
        let r = &self.recovery;
        let w = &r.window;
        writeln!(
            out,
            "path {} {} {} {} {} {} {} {}",
            w.cwnd,
            w.cwnd_last_max,
            w.prepared,
            w.in_flight,
            w.eliciting_in_flight,
            w.delivery_rate,
            w.send_quantum,
            w.recovery_start
        )
        .unwrap();
        writeln!(
            out,
            "loss {} {} {} {} {} {} {} timer {} flags {} mem {}",
            r.rtt.smoothed,
            r.rtt.variation,
            r.rtt.min,
            r.rtt.latest,
            r.pto_count,
            r.lost_packets,
            r.reordered_packets,
            if r.woken.is_some() || tick::is_expired(r.armed, self.now) {
                "now".into()
            } else {
                r.armed.to_string()
            },
            u8::from(r.path.amplification_reached),
            self.memory.total()
        )
        .unwrap();
        for (i, s) in r.spaces.iter().enumerate() {
            write!(
                out,
                "s{i} {} {} {} {} {} {}:",
                s.in_flight,
                s.loss_time,
                s.last_eliciting,
                s.probes,
                s.largest_acked.map_or(-1, |n| n as i64),
                s.next_pn
            )
            .unwrap();
            for pn in s.sent.values().map(|p| p.pn) {
                write!(out, " {pn}").unwrap();
            }
            out.push('\n');
        }
        match &r.controller {
            Controller::NewReno(c) => c.dump(out),
            Controller::Cubic(c) => c.dump(out),
            Controller::Bbr(c) => c.dump(out),
            Controller::Nocc => {}
        }
        out.push_str(&r.cli_line());
    }

    fn requeued(&mut self, out: &mut String) {
        out.push_str("lost");
        // As the recorder lists them: by space.
        self.queue.requeued.sort_by_key(|&(space, _)| space);
        for (space, id) in self.queue.requeued.drain(..) {
            write!(out, " {space}:{id}").unwrap();
        }
        out.push('\n');
    }

    /// One operation. False ends the case: the connection is closed.
    fn run(&mut self, op: &str, words: &mut Words, out: &mut String) -> bool {
        let now = Time {
            ms: words.num() as u32,
            ns: words.num(),
        };
        self.now = now.ms;
        let r = &mut self.recovery;
        match op {
            "F" => {
                let validated = words.num() != 0;
                r.path.validated = validated || r.side == Side::Client;
                r.path.amplification_reached = words.num() != 0;
                let state = words.num();
                r.path.complete = state >= 1;
                r.path.confirmed = state == 2;
                r.path.max_ack_delay = words.num() as u32;
                r.set_timer(now.ms);
            }
            "S" => {
                let count = words.num();
                let mut packets = Vec::new();
                for i in 0..count {
                    let s = space(words.num());
                    let len = words.num() as u32;
                    let flags = words.num();
                    let frames: Frames = (0..words.num())
                        .map(|_| (words.num(), words.num() as u32))
                        .collect();
                    let pn = r.next_packet_number(s);
                    let mut packet = SentPacket::new(pn, len, frames);
                    packet.ack_eliciting = flags & 1 != 0;
                    packet.in_flight = flags & 3 != 0;
                    packet.coalesced = i != 0;
                    r.on_packet_built(s, len, packet.in_flight, packet.ack_eliciting);
                    packets.push((s, packet));
                }
                for i in 1..packets.len() {
                    if packets[i].0 == Space::Handshake {
                        let pn = packets[i].1.pn;
                        packets[i - 1].1.followed_by = Some(pn);
                    }
                }
                for (s, packet) in packets {
                    r.on_packet_sent(s, packet, now);
                    // A client is done with Initial packets once it has sent
                    // a Handshake one.
                    if s == Space::Handshake && r.side == Side::Client && !self.initial_discarded {
                        self.initial_discarded = true;
                        r.discard(Space::Initial, now);
                    }
                }
            }
            "A" => {
                let s = space(words.num());
                let count = words.num();
                let delay = words.num();
                let ranges: Vec<_> = (0..count).map(|_| words.num()..=words.num()).collect();
                let delay_ms = ((delay << 3) / 1000) as u32;
                if r.on_ack(s, ranges, delay_ms, now, &mut self.queue).is_err() {
                    out.push_str("ackerr\n");
                    return false;
                }
                self.requeued(out);
            }
            "T" => {
                let may = words.num();
                let probing = Probing {
                    initial_allowed: r.path.validated || may >= 1200,
                    initial_keys: words.num() != 0,
                    handshake_keys: words.num() != 0,
                };
                let result = r.on_timeout(now, probing, &mut self.queue);
                let bits = match result {
                    Ok(Timeout::Probe {
                        initial,
                        handshake,
                        application,
                    }) => u8::from(initial) | u8::from(handshake) << 1 | u8::from(application) << 2,
                    _ => 0,
                };
                writeln!(out, "probe {bits} close {}", u8::from(result.is_err())).unwrap();
                if result.is_err() {
                    return false;
                }
                self.requeued(out);
            }
            "D" => {
                let s = space(words.num());
                self.initial_discarded |= s == Space::Initial;
                r.discard(s, now);
            }
            "P" => {
                let s = space(words.num());
                let count = words.num() as usize;
                let may = u64::try_from(words.signed()).ok();
                let may = may.filter(|_| r.side == Side::Server);
                let picked = r.probe_packets(s, count, may, |f| !f.is_empty());
                out.push_str("pick");
                for (i, packet) in picked.iter().enumerate() {
                    for (id, _) in &packet.frames {
                        write!(out, " {i}:{id}").unwrap();
                    }
                }
                out.push('\n');
            }
            "H" => {
                let may = u64::try_from(words.signed()).ok();
                let may = may.filter(|_| r.side == Side::Server);
                let picked = r.handshake_probe_packets(may, |f| !f.is_empty());
                out.push_str("pick");
                if let Some((first, second)) = picked {
                    for (i, packet) in [Some(first), second].into_iter().flatten().enumerate() {
                        for (id, _) in &packet.frames {
                            write!(out, " {i}:{id}").unwrap();
                        }
                    }
                }
                out.push('\n');
            }
            "C" => {
                let loop_us = words.num() as u32;
                let want = words.num() as u32;
                let credit = r.pace(now, loop_us);
                r.paced(want.min(credit));
                writeln!(out, "pace {credit} {}", r.pacing_interval()).unwrap();
            }
            _ => panic!("unknown operation {op}"),
        }
        self.dump(out);
        true
    }
}

/// The file is operations, each followed by C's answer and a line ".". A line
/// `N` starts a new path.
#[test]
fn the_answers_of_c() {
    let file = std::env::var("HAP_QUIC_RECOVERY").ok();
    let data = match &file {
        Some(file) => std::fs::read_to_string(file).unwrap(),
        None => include_str!("testdata/c_results.txt").into(),
    };
    let mut lines = data.lines();
    let mut case: Option<Case> = None;
    let mut history: Vec<&str> = Vec::new();
    let mut operations = 0;
    // The lines of the state by their first word: the file leaves out those
    // which did not change.
    let mut last: HashMap<String, String> = HashMap::new();
    while let Some(op_line) = lines.next() {
        let expected: Vec<&str> = lines.by_ref().take_while(|l| *l != ".").collect();
        let mut words = Words(op_line.split_ascii_whitespace());
        let op = words.0.next().unwrap();
        let mut out = String::new();
        if op == "N" {
            history.clear();
            last.clear();
            let new = start(&mut words);
            new.dump(&mut out);
            case = Some(new);
        } else {
            let Some(current) = &mut case else { continue };
            if !current.run(op, &mut words, &mut out) {
                case = None;
            }
        }
        history.push(op_line);
        operations += 1;
        let got: Vec<&str> = out
            .lines()
            .filter(|line| {
                let key = line.split_ascii_whitespace().next().unwrap_or_default();
                matches!(key, "lost" | "pick" | "pace" | "probe" | "ackerr")
                    || last.insert(key.into(), (*line).into()).as_deref() != Some(line)
            })
            .collect();
        // After an error only what led to it is compared.
        let known = if case.is_none() {
            &expected[..got.len().min(expected.len())]
        } else {
            &expected[..]
        };
        assert_eq!(
            got,
            known,
            "operation {operations} after\n{}",
            history.join("\n")
        );
    }
    assert!(operations > 100);
}

#[test]
fn algorithms_by_their_names() {
    for name in ["newreno", "cubic", "bbr", "nocc"] {
        assert!(Algorithm::from_name(name).is_some(), "{name}");
    }
    assert!(Algorithm::from_name("reno").is_none());
}
