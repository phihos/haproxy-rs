//! The messages are those of the reference for the same lines.

use super::*;
use crate::proxy::tests::{accepted, messages};

const HEAD: &str = "listen l\n mode http\n timeout client 1s\n timeout server 1s\n \
                    timeout connect 1s\n bind :8000\n server s 127.0.0.1:1\n ";

/// What the reference says about line 8, without the lines that end a run.
fn said(lines: &str) -> Vec<String> {
    messages(&format!("{HEAD}{lines}\n"))
        .into_iter()
        .filter(|m| !m.starts_with("Error(s) found") && !m.starts_with("Fatal errors found"))
        .collect()
}

const CASES: &[(&str, &[&str])] = &[
    (
        "stick-table type ip size 5000000000",
        &["parsing [t.cfg:8] : stick-table: unexpected character '0' in argument of 'size'."],
    ),
    (
        "stick-table type ip size 1k expire 100d",
        &[
            "parsing [t.cfg:8]: stick-table: timer overflow in argument <100d> to <expire>, maximum value is 2147483647 ms (~24.8 days).",
        ],
    ),
    (
        "stick-table type ip size 1k store conn_rate(10s),conn_rate",
        &["parsing [t.cfg:8]: stick-table: store option 'conn_rate' already enabled, ignored."],
    ),
    (
        "stick-table type ip size 1k store gpc_rate(100,10s),gpc_rate(1)",
        &["parsing [t.cfg:8]: stick-table: store option 'gpc_rate' already enabled, ignored."],
    ),
    ("stick-table type string len 20000 size 1k", &[]),
    (
        "stick-table type binary len 20000 size 1k",
        &[
            "parsing [t.cfg:8] : stick-table: too large key+data (20015 bytes on wire) for bufsize (16384). Reduce key len, reduce stored data, or increase tune.bufsize.",
        ],
    ),
    (
        "stick on res.len",
        &[
            "parsing [t.cfg:8] : 'stick': fetch method 'res.len' extracts information from 'response buffer', none of which is available during request.",
        ],
    ),
    (
        "stick match src",
        &["Proxy 'l': unable to find stick-table 'l'."],
    ),
    (
        "stick-table type ip size 1k\n stick on src,ipmask(24) table l",
        &[],
    ),
    (
        "use-server t if TRUE",
        &["proxy 'l' : unable to find server 't' referenced in a 'use-server' rule."],
    ),
    (
        "use-server s",
        &[
            "parsing [t.cfg:8] : 'use-server' requires either 'if' or 'unless' followed by a condition.",
        ],
    ),
    (
        "tcp-request content track-sc0 src",
        &["Proxy 'l': unable to find table 'l' referenced by track-sc0."],
    ),
    (
        "http-request sc-inc-gpc0(3)",
        &[
            "parsing [t.cfg:8] : error detected in proxy 'l' while parsing 'http-request sc-inc-gpc0(3)' rule : invalid stick table track ID. The max allowed ID is 2 (tune.stick-counters).",
        ],
    ),
    (
        "http-request sc-add-gpc(1,x) 1",
        &[
            "parsing [t.cfg:8] : error detected in proxy 'l' while parsing 'http-request sc-add-gpc(1,x)' rule : invalid stick table track ID 'x)'. Expects sc-add-gpc(1,x)(<GPC ID>,<Track ID>).",
        ],
    ),
    ("stick-table type ip size 1k write-to l", &[]),
    (
        "stick-table type ip size 1k write-to nothere",
        &["Proxy 'l': failed to initialize stick-table: write-to: table 'nothere' doesn't exist."],
    ),
];

#[test]
fn lines_say_what_the_reference_says() {
    for (line, expected) in CASES {
        assert_eq!(said(line), *expected, "{line}");
    }
}

#[test]
fn tables_and_their_data_are_kept() {
    let proxies = accepted(
        "backend b\n mode tcp\n timeout server 1s\n timeout connect 1s\n \
         stick-table type string len 8 size 2k expire 1m store gpc(2),conn_rate(10s) srvkey addr\n \
         stick on src\n",
    );
    let Some(table) = proxies.list.first().and_then(|p| p.table.as_ref()) else {
        panic!("a table");
    };
    assert_eq!(
        (table.key_type, table.key_size, table.size, table.expire),
        (KeyType::Str, 9, 2048, 60_000)
    );
    assert_eq!(table.server_key, ServerKeyType::Address);
    let stored: Vec<(DataType, u32, u32)> = table
        .stores
        .iter()
        .map(|s| (s.data, s.elements, s.period))
        .collect();
    assert_eq!(
        stored,
        [
            (DataType::Gpc, 2, 0),
            (DataType::ConnRate, 1, 10_000),
            // Added for the `stick` line.
            (DataType::ServerId, 1, 0),
            (DataType::ServerKey, 1, 0),
        ]
    );
}
