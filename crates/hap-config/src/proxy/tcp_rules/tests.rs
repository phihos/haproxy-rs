//! The messages are those of the reference for the same lines.

use super::*;
use crate::proxy::tests::{accepted, messages};

const HEAD: &str = "listen l\n mode http\n timeout client 1s\n timeout server 1s\n \
                    timeout connect 1s\n bind :8000\n ";

const CASES: &[(&str, &[&str])] = &[
    (
        "tcp-request connection set-src src if { req.len gt 0 }",
        &[
            "parsing [t.cfg:7] : anonymous acl will never match in 'tcp-request connection' because it uses keyword 'req.len' which is incompatible with 'frontend tcp-request connection rule'",
            "Proxy 'l': L6 sample fetches ignored on HTTP proxies (declared at t.cfg:7).",
        ],
    ),
    (
        "tcp-request session accept x",
        &[
            "parsing [t.cfg:7] : 'tcp-request session accept' only accepts 'if' or 'unless', in proxy 'l' (got 'x')",
        ],
    ),
    (
        "tcp-request content expect-proxy layer4",
        &[
            "parsing [t.cfg:7] : 'expect-proxy layer4' is not allowed in 'tcp-request content' rules in proxy 'l'",
        ],
    ),
    (
        "tcp-request content capture req.len",
        &[
            "parsing [t.cfg:7] : 'tcp-request content capture' : a positive 'len' argument is mandatory",
        ],
    ),
    (
        "tcp-request content capture req.len len 5",
        &[
            "proxy 'l' : a 'tcp-request capture' rule explicitly depending on request contents without any 'tcp-request inspect-delay' setting. This means that this rule will randomly find its contents. This can be fixed by setting the tcp-request inspect-delay.",
        ],
    ),
    (
        "tcp-request content switch-mode http proto fcgi",
        &["Proxy 'l': MUX protocol 'fcgi' is not compatible with the selected mode."],
    ),
    (
        "tcp-request content set-priority-class res.hdr(a)",
        &[
            "parsing [t.cfg:7] : fetch method 'tcp-request' extracts information from 'HTTP response headers', none of which is available here",
        ],
    ),
    (
        "tcp-response content silent-drop rst-ttl 0",
        &["parsing [t.cfg:7] : valid rst-ttl values are [1-255]"],
    ),
    // Some variable names are refused without a word.
    ("tcp-request connection set-var(txn) int(1)", &[]),
    (
        "http-request use-service foo",
        &[
            "parsing [t.cfg:7] : error detected in proxy 'l' while parsing 'http-request use-service' rule : 'foo' unknown service name..",
        ],
    ),
    (
        "tcp-request inspect-delay 30d",
        &[
            "parsing [t.cfg:7] : 'tcp-request inspect-delay' expects a positive delay in milliseconds, in proxy 'l' (timer overflow in '30d', maximum value is 2147483647 ms or ~24.8 days)",
        ],
    ),
    (
        "tcp-request content accept\n http-request deny\n tcp-request connection reject",
        &[
            "parsing [t.cfg:9] : a 'tcp-request connection' rule placed after a 'tcp-request content' rule will still be processed before.",
        ],
    ),
    (
        "quic-initial acept",
        &[
            "parsing [t.cfg:7] : 'quic-initial' expects 'accept', 'dgram-drop', 'do-log', 'reject', 'send-retry', but got 'acept'. Did you mean 'accept' maybe ?",
        ],
    ),
];

#[test]
fn rules_say_what_the_reference_says() {
    for (line, expected) in CASES {
        let said = messages(&format!("{HEAD}{line}\n"));
        let said: Vec<&str> = said
            .iter()
            .map(String::as_str)
            .filter(|m| !m.starts_with("Error(s) found") && !m.starts_with("Fatal errors found"))
            .collect();
        assert_eq!(said, *expected, "{line}");
    }
}

#[test]
fn unknown_actions_list_those_of_the_rule_set() {
    let said = messages(&format!("{HEAD}tcp-response content acept\n"));
    assert_eq!(
        said.first().map(String::as_str),
        Some(
            "parsing [t.cfg:7] : 'tcp-response content' expects 'accept', 'close', 'reject', 'send-spoe-group', 'set-log-level', 'set-nice', 'sc-add-gpc(*)', 'sc-inc-gpc(*)', 'sc-inc-gpc0(*)', 'sc-inc-gpc1(*)', 'sc-set-gpt(*)', 'sc-set-gpt0(*)', 'set-var-fmt(*)', 'set-var(*)', 'unset-var(*)', 'set-vars-from-map(*)', 'do-log', 'set-fc-mark', 'set-fc-tos', 'set-mark', 'set-tos', 'silent-drop', 'set-bandwidth-limit' in proxy 'l' (got 'acept'). Did you mean 'accept' maybe ?"
        )
    );
}

#[test]
fn rules_are_kept_and_delays_inherited() {
    let proxies = accepted(
        "defaults d\n mode tcp\n tcp-request inspect-delay 5s\n timeout client 1s\n \
         frontend f from d\n bind :1\n tcp-request connection expect-proxy layer4\n \
         tcp-request content capture src len 7\n tcp-request content set-nice -2000 if TRUE\n",
    );
    let Some(frontend) = proxies.list.first() else {
        panic!("a frontend");
    };
    assert_eq!(frontend.tcp.request_inspect_delay, 5000);
    let actions: Vec<&Action> = frontend
        .tcp
        .connection
        .iter()
        .chain(&frontend.tcp.content)
        .map(|r| &r.action)
        .collect();
    assert!(matches!(
        actions.as_slice(),
        [
            Action::ExpectProxy,
            Action::Capture {
                slot: CaptureSlot::New {
                    index: 0,
                    length: 7
                },
                ..
            },
            Action::SetNice(-1024)
        ]
    ));
}
