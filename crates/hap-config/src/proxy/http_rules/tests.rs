//! The messages are those of the reference for the same lines.

use super::*;
use crate::proxy::tests::{accepted, messages};

const HEAD: &str = "listen l\n mode http\n timeout client 1s\n timeout server 1s\n \
                    timeout connect 1s\n bind :8000\n ";

const CASES: &[(&str, &[&str])] = &[
    (
        "http-request do-ocsp-request reason-var txn.r",
        &[
            "parsing [t.cfg:7] : error detected in proxy 'l' while parsing 'http-request do-ocsp-request' rule : Can't parse ''. Expects 'status-var <varname> [reason-var <varname>]'..",
        ],
    ),
    (
        "http-request do-ocsp-request txn.s",
        &[
            "parsing [t.cfg:7] : error detected in proxy 'l' while parsing 'http-request do-ocsp-request' rule : Can't parse 'txn.s'. Expects 'status-var <varname> [reason-var <varname>]'..",
        ],
    ),
    (
        "http-request set-timeout server 0",
        &[
            "parsing [t.cfg:7] : error detected in proxy 'l' while parsing 'http-request set-timeout' rule : null value is not valid for a 'set-timeout server' rule.",
        ],
    ),
    (
        "http-request set-timeout sever 1s",
        &[
            "parsing [t.cfg:7] : error detected in proxy 'l' while parsing 'http-request set-timeout' rule : 'set-timeout' rule supports 'client'/'connect'/'queue'/'server'/'tarpit'/'tunnel' (got 'sever').",
        ],
    ),
    (
        "http-request pause 1x",
        &[
            "parsing [t.cfg:7] : error detected in proxy 'l' while parsing 'http-request pause' rule : unexpected character 'x' in rule 'pause'.",
        ],
    ),
    (
        "http-request wait-for-body at-least 1k",
        &[
            "parsing [t.cfg:7] : error detected in proxy 'l' while parsing 'http-request wait-for-body' rule : expects time <time> [ at-least <bytes> ] [use-large-buffer] [no-fail].",
        ],
    ),
    (
        "http-response set-status 2000",
        &[
            "parsing [t.cfg:7] : error detected in proxy 'l' while parsing 'http-response set-status' rule : expects an integer status code between 100 and 999.",
        ],
    ),
    (
        "http-request normalize-uri fragment-strip",
        &[
            "parsing [t.cfg:7] : 'normalize-uri' action is experimental, must be allowed via a global 'expose-experimental-directives'",
        ],
    ),
    (
        "http-request capture path len 0",
        &[
            "parsing [t.cfg:7] : error detected in proxy 'l' while parsing 'http-request capture' rule : length must be > 0.",
        ],
    ),
    (
        "http-request capture path id 3",
        &["Proxy 'l': unable to find capture id '3' referenced by http-request capture rule."],
    ),
    (
        "http-response redirect prefix /a",
        &[
            "parsing [t.cfg:7] : error detected in proxy 'l' while parsing 'http-response redirect' rule : response only supports redirect type 'location'.",
        ],
    ),
    (
        "http-request redirect location /a code 304",
        &[
            "parsing [t.cfg:7] : error detected in proxy 'l' while parsing 'http-request redirect' rule : 'code': unsupported HTTP code '304' (must be one of 301, 302, 303, 307 or 308).",
        ],
    ),
    (
        "http-request set-src hdr(x) extra",
        &[
            "parsing [t.cfg:7]: 'http-request set-src' expects either 'if' or 'unless' followed by a condition but found 'extra'.",
        ],
    ),
    (
        "http-request silent-drop rst-ttl 300",
        &[
            "parsing [t.cfg:7] : error detected in proxy 'l' while parsing 'http-request silent-drop' rule : valid rst-ttl values are [1-255]\n.",
        ],
    ),
    (
        "http-request set-var(req.a) res.hdr(x)",
        &[
            "parsing [t.cfg:7] : error detected in proxy 'l' while parsing 'http-request set-var(req.a)' rule : fetch method 'set-var(req.a)' extracts information from 'HTTP response headers', none of which is available here.",
        ],
    ),
    (
        "http-request do-log profile p",
        &["Proxy 'l': do-log action: profile 'p' is invalid."],
    ),
    (
        "http-request return errorfiles e",
        &["Proxy 'l': unknown http-errors section 'e' referenced by an http reply ."],
    ),
    (
        "http-request deny errorfile /nonexistent",
        &[
            "parsing [t.cfg:7] : error detected in proxy 'l' while parsing 'http-request deny' rule : error opening file '/nonexistent'..",
        ],
    ),
    (
        "http-request wait-for-body time 1s use-large-buffer",
        &[
            "Proxy 'l': unable to use large buffers at t.cfg:7, 'tune.bufsize.large' global parameter must be set.",
        ],
    ),
    (
        "redirect location",
        &[
            "parsing [t.cfg:7] : error detected in proxy 'l' while parsing redirect rule : missing argument for 'location'.",
        ],
    ),
    (
        "http-request allow\n http-request redirect location /\n http-request allow",
        &[
            "parsing [t.cfg:8]: previous 'http-request' action is final and has no condition attached, further entries are NOOP.",
            "parsing [t.cfg:9]: previous 'http-request' action is final and has no condition attached, further entries are NOOP.",
        ],
    ),
    (
        "redirect location /\n http-request allow",
        &[
            "parsing [t.cfg:8] : a 'http-request' rule placed after a 'redirect' rule will still be processed before.",
        ],
    ),
    (
        "use_backend l2 if TRUE\n redirect location /\nbackend l2\n mode http\n timeout server 1s\n timeout connect 1s",
        &[
            "parsing [t.cfg:8] : a 'redirect' rule placed after a 'use_backend' rule will still be processed before.",
        ],
    ),
    (
        "http-after-response strict-mode maybe",
        &[
            "parsing [t.cfg:7] : error detected in proxy 'l' while parsing 'http-after-response strict-mode' rule : Unexpected value 'maybe'. Only 'on' and 'off' are supported.",
        ],
    ),
    (
        "http-request replace-path (",
        &[
            "parsing [t.cfg:7] : error detected in proxy 'l' while parsing 'http-request replace-path' rule : expects exactly 2 arguments <match-regex> and <replace-format>.",
        ],
    ),
    (
        "http-request tarpit deny_status 299 if TRUE",
        &[
            "parsing [t.cfg:7] : error detected in proxy 'l' while parsing 'http-request tarpit' rule : status code '299' not handled by default with 'default-errorfiles' argument..",
        ],
    ),
];

#[test]
fn messages_of_actions() {
    for (lines, expected) in CASES {
        let ours = messages(&format!("{HEAD}{lines}\n"));
        let ours: Vec<&str> = ours
            .iter()
            .map(|m| m.strip_prefix("config : ").unwrap_or(m))
            .filter(|m| !m.starts_with("Error(s)") && !m.starts_with("Fatal"))
            .collect();
        assert_eq!(ours, *expected, "{lines}");
    }
}

#[test]
fn actions_keep_their_arguments() {
    let proxies = accepted(&format!(
        "{HEAD}http-request set-timeout server 3s\n \
         http-request wait-for-body time 1s at-least 2k\n \
         http-request capture path len 10\n \
         http-request capture path id 0\n \
         http-response redirect location /a code 303 set-cookie c=1\n \
         http-after-response set-status 201 reason Made\n \
         redirect scheme https if FALSE\n"
    ));
    let proxy = &proxies.list[0];
    let actions: Vec<&Action> = proxy.http_request.iter().map(|r| &r.action).collect();
    assert!(matches!(
        actions.as_slice(),
        [
            Action::SetTimeout {
                kind: TimeoutKind::Server,
                value: Delay::Millis(3000)
            },
            Action::WaitForBody {
                time: 1000,
                at_least: 2048,
                ..
            },
            Action::Capture {
                slot: CaptureSlot::New {
                    index: 0,
                    length: 10
                },
                ..
            },
            Action::Capture {
                slot: CaptureSlot::Id(0),
                ..
            },
        ]
    ));
    assert_eq!(proxy.request_captures, 1);
    let Action::Redirect(redirect) = &proxy.http_response[0].action else {
        panic!("redirect");
    };
    assert_eq!(redirect.status, 303);
    assert!(matches!(
        &redirect.cookie,
        Some(RedirectText::Plain(c)) if c == b"c=1; path=/;"
    ));
    assert!(matches!(
        proxy.http_after_response[0].action,
        Action::SetStatus { status: 201, .. }
    ));
    assert_eq!(proxy.redirects.len(), 1);
}
