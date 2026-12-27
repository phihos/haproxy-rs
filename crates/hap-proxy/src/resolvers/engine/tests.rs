//! Timers, holds and retries, with servers and name servers which only note
//! what is asked of them.

use std::collections::HashMap;

use super::*;

const SERVER: ServerId = (0, 0);

#[derive(Default)]
struct Seen {
    targets: HashMap<ServerId, Target>,
    /// Those under maintenance for what the resolver said, with the last why.
    down: HashMap<ServerId, Cause>,
    drawn: u16,
}

impl World for Seen {
    fn current(&mut self, server: ServerId) -> Current {
        let none = Target {
            address: None,
            port: 80,
            mapped: false,
        };
        Current {
            target: self.targets.get(&server).copied().unwrap_or(none),
            foreign: false,
            down: self.down.contains_key(&server),
        }
    }
    fn name(&mut self, server: ServerId) -> String {
        format!("b/s{}", server.1)
    }
    fn renamed(&mut self, _: ServerId) {}
    fn set_down(&mut self, server: ServerId, cause: Cause) {
        self.down.insert(server, cause);
    }
    fn set_target(&mut self, server: ServerId, target: Target, _: Updater) {
        self.targets.insert(server, target);
    }
    fn set_weight(&mut self, _: ServerId, _: u16) {}
    fn notice(&mut self, _: ServerId, _: Vec<u8>) {}
    fn log(&mut self, message: String) {
        panic!("{message}");
    }
    fn stopped(&mut self, _: usize) -> bool {
        false
    }
    fn stopping(&mut self) -> bool {
        false
    }
    fn random(&mut self) -> u16 {
        self.drawn += 1;
        self.drawn
    }
}

/// The queries which were sent.
#[derive(Default)]
struct Sent(Vec<Vec<u8>>);

impl Transmit for Sent {
    fn send(&mut self, _: usize, _: bool, query: &[u8]) -> bool {
        self.0.push(query.to_vec());
        true
    }
}

impl Sent {
    /// The types asked for, each query once.
    fn types(&mut self) -> Vec<u16> {
        let kind = |q: &Vec<u8>| {
            let after_name = 13 + q[12..].iter().position(|&b| b == 0).expect("a name") - 1;
            u16::from_be_bytes([q[after_name + 1], q[after_name + 2]])
        };
        self.0.drain(..).map(|q| kind(&q)).collect()
    }
}

struct Run {
    engine: Engine,
    seen: Seen,
    sent: Sent,
}

/// An engine with one server which has `name` to resolve.
fn run(families: (bool, bool), hold: Hold) -> Run {
    let config = Config {
        name: b"dns".to_vec(),
        hold,
        timeout_resolve: 1000,
        timeout_retry: 500,
        retries: 3,
        payload: 512,
        bufsize: 16384,
        families: Families {
            ipv4: families.0,
            ipv6: families.1,
        },
    };
    let nameserver = Nameserver {
        name: b"ns".to_vec(),
        datagram: true,
        stream: false,
        counters: Arc::default(),
    };
    let mut engine = Engine::new(config, vec![nameserver]);
    let member = Member {
        hostname: Some(b"a.test".to_vec()),
        ..Member::default()
    };
    engine.members.insert(SERVER, member);
    engine.link_server(SERVER, 0);
    Run {
        engine,
        seen: Seen::default(),
        sent: Sent::default(),
    }
}

impl Run {
    fn process(&mut self, now: u64) -> Vec<u16> {
        self.engine.process(&mut self.seen, &mut self.sent, now);
        self.sent.types()
    }

    /// The answer of the name server to the last query, with these addresses.
    fn answer(&mut self, addresses: &[[u8; 4]], code: u8, now: u64) {
        let id = *self.engine.ids.keys().next().expect("a query is out");
        let mut out = id.to_be_bytes().to_vec();
        out.extend_from_slice(&[
            0x81,
            0x80 | code,
            0,
            1,
            0,
            addresses.len() as u8,
            0,
            0,
            0,
            0,
        ]);
        out.extend_from_slice(b"\x01a\x04test\0\0\x01\0\x01");
        for address in addresses {
            out.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4]);
            out.extend_from_slice(address);
        }
        let from = (0, false);
        self.engine
            .response(&mut self.seen, &mut self.sent, from, &out, now);
        // An answer only moves the timer of the task.
        self.engine.update_expire(now);
    }

    fn address(&self) -> Option<IpAddr> {
        self.seen.targets.get(&SERVER)?.address
    }
}

fn holds() -> Hold {
    Hold {
        valid: 100,
        timeout: 4000,
        nx: 2000,
        obsolete: 1500,
        ..Hold::default()
    }
}

#[test]
fn a_query_is_retried_and_the_server_goes_down_once_the_hold_is_over() {
    let mut run = run((true, false), holds());
    // Never run, it is due at once.
    assert_eq!(run.process(0), [wire::TYPE_A]);
    assert_eq!(run.engine.expire, Some(500));
    assert_eq!(run.process(499), Vec::<u16>::new());
    // Three attempts in all.
    assert_eq!(run.process(500), [wire::TYPE_A]);
    assert_eq!(run.process(1000), [wire::TYPE_A]);
    assert_eq!(run.process(1500), Vec::<u16>::new());
    // Not held up for long enough since the start.
    assert!(run.seen.down.is_empty());
    let counters = &run.engine.nameservers[0].counters;
    assert_eq!(counters.timeout.load(Ordering::Relaxed), 3);
    // `timeout resolve` after the failure it starts over.
    assert_eq!(run.engine.expire, Some(2500));
    assert_eq!(run.process(2499), Vec::<u16>::new());
    assert_eq!(run.process(2500), [wire::TYPE_A]);
    run.process(3000);
    run.process(3500);
    run.process(4000);
    assert_eq!(run.seen.down.get(&SERVER), Some(&Cause::Timeout));
}

#[test]
fn the_other_family_is_asked_before_an_attempt_is_spent() {
    let mut run = run((true, true), holds());
    let first = run.process(0);
    assert_eq!(first, [wire::TYPE_AAAA]);
    // An error answer asks the other family at once.
    run.answer(&[], 3, 10);
    assert_eq!(run.sent.types(), [wire::TYPE_A]);
    // No answer at all goes back to the preferred one.
    assert_eq!(run.process(510), [wire::TYPE_AAAA]);
}

#[test]
fn an_address_stays_until_its_record_is_obsolete() {
    let mut run = run((true, false), holds());
    run.process(0);
    run.answer(&[[10, 0, 0, 1]], 0, 10);
    assert_eq!(run.address(), Some([10, 0, 0, 1].into()));
    // The next resolution is `timeout resolve` after this one.
    assert_eq!(run.engine.expire, Some(1010));
    // Another address: the record of the first is not obsolete yet.
    run.process(1010);
    run.answer(&[[10, 0, 0, 2]], 0, 1020);
    assert_eq!(run.address(), Some([10, 0, 0, 1].into()));
    run.process(2020);
    run.answer(&[[10, 0, 0, 2]], 0, 2030);
    assert_eq!(run.address(), Some([10, 0, 0, 2].into()));
}

#[test]
fn a_name_which_does_not_exist_is_held_for_its_own_time() {
    let mut run = run((true, false), holds());
    let mut now = 0;
    while run.seen.down.is_empty() {
        assert!(now <= 5000, "still up");
        if !run.process(now).is_empty() {
            run.answer(&[], 3, now + 10);
        }
        now += 10;
    }
    assert_eq!(run.seen.down.get(&SERVER), Some(&Cause::NxDomain));
    assert!(now > 2000, "down after {now} ms");
    assert_eq!(run.address(), None);
}

/// An answer to the `SRV` question of `_x.test` with a record for each target,
/// which an additional record gives an address.
fn services(id: u16, targets: &[u8]) -> Vec<u8> {
    let mut out = id.to_be_bytes().to_vec();
    let count = targets.len() as u8;
    out.extend_from_slice(&[0x81, 0x80, 0, 1, 0, count, 0, 0, 0, count]);
    out.extend_from_slice(b"\x02_x\x04test\0\0\x21\0\x01");
    for &target in targets {
        out.extend_from_slice(&[0xc0, 0x0c, 0, 33, 0, 1, 0, 0, 0, 30, 0, 14]);
        out.extend_from_slice(&[0, 0, 0, 1, 0, 81]);
        out.extend_from_slice(&[2, b't', b'0' + target, 4, b't', b'e', b's', b't', 0]);
    }
    for &target in targets {
        out.extend_from_slice(&[2, b't', b'0' + target, 4, b't', b'e', b's', b't', 0]);
        out.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 10, 0, 0, target]);
    }
    out
}

#[test]
fn srv_records_take_free_servers_and_give_them_up() {
    let mut run = run((true, false), holds());
    // Instead of the name of the server.
    run.engine.members.clear();
    run.engine.requests.clear();
    run.engine.resolutions.clear();
    run.engine.waiting.clear();
    run.engine.names.clear();
    let srvrq = run.engine.add_srvrq(0, b"_x.test", 0);
    for at in 0..2 {
        run.engine.members.insert((0, at), Member::default());
        run.engine.offer(srvrq, (0, at));
    }
    let answer = |run: &mut Run, targets: &[u8], now| {
        assert_eq!(run.process(now), [wire::TYPE_SRV]);
        let id = *run.engine.ids.keys().next().expect("a query is out");
        let message = services(id, targets);
        run.engine
            .response(&mut run.seen, &mut run.sent, (0, false), &message, now);
        run.engine.update_expire(now);
    };
    let addresses = |run: &Run| -> Vec<Option<IpAddr>> {
        let of = |at| run.seen.targets.get(&(0, at)).and_then(|t| t.address);
        vec![of(0), of(1)]
    };
    let given = |target| Some(IpAddr::from([10, 0, 0, target]));
    // More records than servers.
    answer(&mut run, &[1, 2, 3], 0);
    let taken = addresses(&run);
    assert!(taken.iter().all(Option::is_some) && taken[0] != taken[1]);
    assert_eq!(run.seen.targets[&(0, 0)].port, 81);
    // A record which is gone stays for `hold obsolete`.
    answer(&mut run, &[4], 1000);
    assert_eq!(addresses(&run), taken);
    assert!(run.seen.down.is_empty());
    answer(&mut run, &[4], 2000);
    assert_eq!(run.seen.down.len(), 2);
    assert_eq!(run.seen.down.get(&(0, 0)), Some(&Cause::NoEntry));
    assert_eq!(addresses(&run), [None, None]);
    // The next answer gives the record one of them again.
    answer(&mut run, &[4], 3000);
    assert_eq!(
        addresses(&run).iter().filter(|&&a| a == given(4)).count(),
        1
    );
}
