//! The keywords of multiplexers, Lua and the smaller subsystems.

use super::run;
use crate::global::*;

#[test]
fn h2_values() {
    let run = run("tune.h2.header-table-size 65536\n\
         tune.h2.be.initial-window-size 32768\n\
         tune.h2.fe.max-concurrent-streams 50 rq-load auto min 5\n\
         tune.h2.fe.max-rst-at-once 3\n\
         tune.h2.be.rxbuf 1m");
    assert_eq!(run.messages, Vec::<String>::new());
    let h2 = run.global.h2;
    assert_eq!(h2.header_table_size, 65536);
    assert_eq!(h2.be.initial_window_size, 32768);
    assert_eq!(h2.fe.max_concurrent_streams, 50);
    assert_eq!(h2.fe_rq_load, RqLoad::Auto);
    assert_eq!(h2.fe_min_concurrent_streams, 5);
    assert_eq!(h2.fe_max_rst_at_once, 3);
    assert_eq!(h2.be.rxbuf, 1 << 20);
}

#[test]
fn h2_messages() {
    let run = run("tune.h2.fe.max-concurrent-streams 4 min 5\n\
         tune.h2.fe.rxbuf\n\
         tune.h2.max-frame-size 1");
    assert_eq!(
        run.messages,
        [
            "'tune.h2.fe.max-concurrent-streams' minimum number of streams (5) cannot be \
             higher than the maximum (4)'.",
            "'tune.h2.fe.rxbuf': unexpected character '",
            "'tune.h2.max-frame-size' expects a numeric value between 16384 and 16777215.",
        ]
    );
}

#[test]
fn quic_values_and_windows() {
    let run = run("tune.quic.fe.cc.max-win-size \" 10k\"\n\
         tune.quic.be.cc.cubic-min-losses 3\n\
         tune.quic.fe.sec.retry-threshold -1\n\
         tune.quic.fe.tx.udp-gso off\n\
         tune.quic.fe.cc.max-win-size 0x5000\n\
         tune.quic.be.cc.max-win-size 99999999999999999999\n\
         tune.quic.be.cc.max-win-size 10kb");
    assert_eq!(
        run.messages,
        [
            "'tune.quic.fe.cc.max-win-size' expects a positive integer.",
            "'tune.quic.be.cc.max-win-size' : could not parse congestion window value",
            "'tune.quic.be.cc.max-win-size' : expects an integer value with an optional \
             suffix 'k', 'm' or 'g'",
        ]
    );
    let quic = run.global.quic;
    assert_eq!(quic.fe.max_window, 10240);
    assert_eq!(quic.be.cubic_min_losses, 2);
    assert_eq!(quic.retry_threshold, u32::MAX);
    assert!(!quic.fe.udp_gso && quic.be.udp_gso);
}

#[test]
fn lua_libraries() {
    let run = run("tune.lua.openlibs table,,string\n\
         tune.lua.openlibs none,all\n\
         tune.lua.forced-yield 1 2");
    assert_eq!(
        run.messages,
        ["'tune.lua.openlibs': 'none' cannot be combined with other libraries."]
    );
    assert_eq!(run.global.lua.libraries, 0b1001);
    assert_eq!(run.global.lua.forced_yield, 1);
}

#[test]
fn dns_families_show_the_first_item() {
    let run = run("dns-accept-family ipv6,\n\
         dns-accept-family ipv4,,ipv6");
    assert_eq!(
        run.messages,
        ["'dns-accept-family' expects a comma-delimited list of 'ipv4' and 'ipv6' but got 'ipv4'."]
    );
    assert_eq!(
        run.global.dns_families,
        DnsFamilies {
            ipv4: false,
            ipv6: true,
            auto: false
        }
    );
}

#[test]
fn suggestions_come_from_the_list_of_c() {
    let run = run("ocsp-update.disabl x\nhttp-reuse safe");
    assert_eq!(
        run.messages,
        [
            "unknown keyword 'ocsp-update.disabl' in 'global' section; did you mean 'ocsp-update.disable' maybe ?",
            // The word itself is of C and not suggested.
            "unknown keyword 'http-reuse' in 'global' section; did you mean 'http-errors' maybe ?",
        ]
    );
}

#[test]
fn every_keyword_is_one_of_c() {
    for keyword in KEYWORDS {
        assert!(
            super::super::suggestions::KEYWORDS.contains(&keyword.name),
            "{}",
            keyword.name
        );
    }
}
