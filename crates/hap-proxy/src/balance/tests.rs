//! The balancer of a backend, as the parser leaves it.

use std::borrow::Cow;
use std::net::IpAddr;

use hap_config::cond::Facts;
use hap_config::diag::Diagnostics;
use hap_config::env::Environment;
use hap_config::load::ConfigFile;
use hap_config::parse::Parser;
use hap_config::read;
use hap_sample::SmpType;
use hap_sample::expr::Expr;

use super::*;
use crate::tests::TestSystem;

/// The backend `b` of a configuration with `lines` in it.
fn backend(lines: &str) -> Proxy {
    let config = format!("defaults\n mode http\nbackend b\n{lines}\n");
    let mut parser = Parser::new(
        Facts::of_this_build(Default::default()),
        Box::new(TestSystem),
    );
    let mut env = Environment::new(std::iter::empty());
    let (mut diag, _, errors) = Diagnostics::captured();
    let files = [ConfigFile {
        name: b"t.cfg".to_vec(),
        content: config.into_bytes(),
    }];
    let read = read::read(&files, &mut parser, &mut env, &mut diag, false);
    assert!(read.is_ok(), "{}", errors.text());
    parser.check_validity(&mut diag);
    assert!(parser.resolve_servers(&mut diag), "{}", errors.text());
    parser.proxies.list.pop().expect("the backend")
}

/// A balancer of `balance` with a server for each of `servers`.
fn balancer(balance: &str, servers: &[&str]) -> Balancer {
    let mut lines = balance.to_string();
    for (at, words) in servers.iter().enumerate() {
        lines += &format!("\n server s{at} 127.0.0.1:{} {words}", at + 1);
    }
    Balancer::new(&backend(&lines), 1)
}

#[derive(Default)]
struct Asked {
    uri: Vec<u8>,
    random: u32,
    sampled: Vec<u8>,
}

impl Request for Asked {
    fn source(&self) -> Option<IpAddr> {
        Some([10, 0, 0, 1].into())
    }
    fn target(&self) -> Option<(&[u8], bool)> {
        Some((&self.uri, false))
    }
    fn header(&self, _: &[u8]) -> Option<&[u8]> {
        None
    }
    fn body(&self) -> Cow<'_, [u8]> {
        Cow::Borrowed(b"")
    }
    fn rdp_cookie(&mut self, _: &[u8]) -> Option<Vec<u8>> {
        None
    }
    fn sample(&mut self, _: &Expr, _: SmpType) -> Option<Vec<u8>> {
        (!self.sampled.is_empty()).then(|| self.sampled.clone())
    }
    fn session_rate(&self, _: usize) -> u64 {
        0
    }
    fn random(&mut self) -> u32 {
        self.random = self.random.wrapping_add(0x9e37_79b9);
        self.random
    }
}

fn picks(balancer: &Balancer, n: usize) -> Vec<usize> {
    let mut asked = Asked::default();
    (0..n)
        .filter_map(|_| balancer.pick(0, &mut asked))
        .collect()
}

fn of(balancer: &Balancer, uri: &str) -> Option<usize> {
    let mut asked = Asked {
        uri: uri.into(),
        ..Asked::default()
    };
    balancer.pick(0, &mut asked)
}

#[test]
fn requests_of_the_balance_uri_test_reach_its_servers() {
    let lb = balancer(" balance uri", &[""; 4]);
    assert_eq!(of(&lb, "/url1"), Some(1));
    assert_eq!(of(&lb, "/url1?ignore=this-arg"), Some(1));
    assert_eq!(of(&lb, "/url2"), Some(2));
    assert_eq!(of(&lb, "/url3"), Some(3));
    assert_eq!(of(&lb, "/url4"), Some(0));
}

#[test]
fn backups_serve_alone_or_all_together() {
    let servers = ["", "backup", "backup"];
    let lb = balancer(" balance roundrobin", &servers);
    assert_eq!(picks(&lb, 2), [0, 0]);
    lb.update(0, None);
    assert_eq!(picks(&lb, 2), [1, 1]);
    assert_eq!(lb.usable(), 1);
    assert!(lb.is_spare(2) && !lb.is_spare(1));
    let lb = balancer(" balance roundrobin\n option allbackups", &servers);
    lb.update(0, None);
    assert_eq!(picks(&lb, 3), [1, 2, 1]);
    assert_eq!(lb.usable(), 2);
    lb.update(1, None);
    lb.update(2, None);
    assert_eq!(picks(&lb, 1), [0usize; 0]);
}

#[test]
fn first_goes_by_id_and_sticky_stays_until_its_server_goes() {
    let lb = balancer(" balance first", &["id 7", "id 3", "id 5"]);
    assert_eq!(picks(&lb, 2), [1, 1]);
    lb.update(1, None);
    assert_eq!(picks(&lb, 1), [2]);
    lb.update(1, Some(1));
    assert_eq!(picks(&lb, 1), [1]);
    let lb = balancer(" balance sticky", &["weight 0", ""]);
    // All servers have weight 1 at the start.
    assert_eq!(picks(&lb, 2), [0, 0]);
    assert_eq!(lb.weight(0, 0), 1);
    lb.update(0, None);
    assert_eq!(picks(&lb, 1), [1]);
    lb.update(0, Some(1));
    assert_eq!(picks(&lb, 1), [1]);
}

#[test]
fn static_rr_spreads_by_weight_and_takes_no_other_weight() {
    let lb = balancer(" balance static-rr", &["weight 20", "weight 10"]);
    assert_eq!(picks(&lb, 6), [0, 0, 1, 0, 0, 1]);
    assert!(!lb.takes_any_weight());
    assert!(balancer(" balance first", &[""]).takes_any_weight());
}

#[test]
fn leastconn_counts_the_streams_it_is_told_of() {
    let lb = balancer(" balance leastconn", &["", "", ""]);
    let first = lb.serve(0);
    let second = lb.serve(1);
    for _ in 0..8 {
        assert_eq!(picks(&lb, 1), [2]);
    }
    drop(first);
    let third = lb.serve(2);
    assert_eq!(picks(&lb, 1), [0]);
    drop((second, third));
}

#[test]
fn a_consistent_hash_keeps_most_requests_when_a_server_goes() {
    let lb = balancer(" balance uri\n hash-type consistent", &[""; 4]);
    let uris: Vec<String> = (0..200).map(|i| format!("/{i}")).collect();
    let before: Vec<_> = uris.iter().map(|u| of(&lb, u)).collect();
    lb.update(2, None);
    for (uri, &was) in uris.iter().zip(&before) {
        let now = of(&lb, uri);
        assert_ne!(now, Some(2));
        if was != Some(2) {
            assert_eq!(now, was, "{uri}");
        }
    }
    lb.update(2, Some(1));
    assert_eq!(uris.iter().map(|u| of(&lb, u)).collect::<Vec<_>>(), before);
}

#[test]
fn a_balance_factor_spills_over_a_busy_server() {
    let lines = " balance uri\n hash-type consistent\n hash-balance-factor 101";
    let lb = balancer(lines, &[""; 4]);
    let home = of(&lb, "/x").expect("a server");
    let _busy = [lb.serve(home), lb.serve(home)];
    assert_ne!(of(&lb, "/x"), Some(home));
}

#[test]
fn without_balance_one_server_is_drawn() {
    let lb = balancer("", &["", "", "weight 0"]);
    let _held = lb.serve(0);
    let got = picks(&lb, 64);
    assert!(got.contains(&0) && got.contains(&1) && !got.contains(&2));
    // Two draws take the less loaded.
    let lb = balancer(" balance random(16)", &["", ""]);
    let _held = lb.serve(0);
    assert!(picks(&lb, 32).iter().all(|&s| s == 1));
}

#[test]
fn the_sums_of_sticky_drift_as_those_of_c_do() {
    let lb = balancer(" balance sticky", &["", ""]);
    let weight = |lb: &Balancer| lb.sticky_totals().expect("sticky").weight;
    assert_eq!(weight(&lb), 2);
    // A new weight of a server that serves is not added.
    lb.update(1, Some(5));
    assert_eq!(weight(&lb), 2);
    lb.update(1, None);
    assert_eq!(weight(&lb) as i32, -3);
}

/// What is added up as weights change is what a look at every server gives.
#[test]
fn sums_kept_over_changes_are_those_of_all_servers() {
    let servers = ["weight 3", "", "backup", "backup weight 7", "weight 2"];
    for balance in ["balance roundrobin", "balance static-rr", "balance first"] {
        for all_backups in ["", "\n option allbackups"] {
            let balancer = balancer(&format!("{balance}{all_backups}"), &servers);
            let mut seed = 1u32;
            for _ in 0..500 {
                seed = seed.wrapping_mul(0x0019_660d).wrapping_add(0x3c6e_f35f);
                let weight = ((seed >> 8) % 4) as u16;
                let server = (seed >> 16) as usize % servers.len();
                balancer.update(server, (weight != 0).then_some(weight));
                let members = balancer.members.read();
                let mut usable = [(0, 0); 2];
                for member in members.all.iter().filter(|m| m.weight != 0) {
                    let class = &mut usable[usize::from(member.backup)];
                    *class = (class.0 + 1, class.1 + member.weight);
                }
                assert_eq!(members.usable, usable);
                let backups = members.all.iter().enumerate();
                let backups = backups.filter(|(_, m)| m.backup && m.weight != 0);
                assert!(
                    members
                        .usable_backups
                        .iter()
                        .copied()
                        .eq(backups.map(|(at, _)| at))
                );
            }
        }
    }
}

/// A stream of a `listen` in `mode log` has no message: what the expression
/// makes of `str(dummy)` chooses, so all of them go to one server.
#[test]
fn streams_of_log_hash_go_by_the_expression() {
    let lines = " mode log\n balance log-hash lower";
    let lb = balancer(lines, &[""; 3]);
    let mut asked = Asked {
        sampled: b"dummy".to_vec(),
        ..Asked::default()
    };
    let first = lb.pick(0, &mut asked);
    assert!(first.is_some());
    assert!((0..5).all(|_| lb.pick(0, &mut asked) == first));
}

/// `sticky` adds the weight a server comes with and takes the one it has: a
/// new weight in between leaves the sum at nothing with a server in use, which
/// a log backend still sends to and streams are refused by.
#[test]
fn a_sticky_log_backend_sends_when_its_sum_is_nothing() {
    let lb = balancer(" mode log\n balance sticky", &["", ""]);
    lb.update(1, Some(2));
    lb.update(1, None);
    assert_eq!(lb.sticky_totals().expect("sticky").weight, 0);
    assert_eq!(lb.counts(), (1, 0));
    assert_eq!(lb.pick_log(0, None), Some(0));
    assert_eq!(of(&lb, "/"), None);
}

#[test]
fn a_server_added_to_sticky_shows_its_own_weight() {
    let lb = balancer(" balance sticky", &["weight 5"]);
    assert_eq!(lb.weight(0, 5), 1);
    let more = backend(" server a 127.0.0.1:1 weight 7");
    lb.add(&more.servers[0]);
    assert_eq!(lb.weight(1, 7), 7);
}
