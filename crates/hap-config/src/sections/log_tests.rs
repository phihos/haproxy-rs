//! The log sections: what they keep for the runtime and what C says only on
//! the way to a start.

use super::log_forward::HostOption;
use super::loggers;
use crate::cond::{Facts, Switches};
use crate::diag::{Diagnostics, ErrorCode};
use crate::env::Environment;
use crate::global::FakeSystem;
use crate::parse::Parser;
use crate::proxy::logging::{LogTarget, WireFormat};
use crate::proxy::options::Flags;

/// A configuration that `-c` takes, and what a start says of its `log` lines.
fn started(config: &str) -> (Parser, bool, String) {
    let (mut diag, _, err) = Diagnostics::captured();
    let facts = Facts::of_this_build(Switches::default());
    let mut parser = Parser::new(facts, Box::new(FakeSystem::default()));
    let mut env = Environment::default();
    let status = parser
        .parse(b"t.cfg", config.as_bytes(), &mut env, &mut diag, false)
        .unwrap_or(ErrorCode::ABORT);
    let checked = status | parser.check_validity(&mut diag);
    assert!(!checked.contains(ErrorCode::FATAL), "{}", err.text());
    let before = err.text().len();
    let fine = loggers::resolve(&parser.proxies, &parser.sections, &parser.global, &mut diag);
    let said = err.text()[before..].to_string();
    (parser, fine, said)
}

#[test]
fn what_the_runtime_takes_over() {
    let (parser, fine, said) = started(
        "ring r\n format rfc3164\n size 32k\n maxlen 100\n timeout connect 2s\n \
         server s 127.0.0.1:1\n\
         log-forward lf\n bind 127.0.0.1:5\n dgram-bind 127.0.0.1:6\n log ring@r local0\n \
         option dont-parse-log\n no option host keep\n timeout client 9s\n\
         log-profile p\n log-tag t\n on close drop\n on http-req format \"%ci\"\n\
         frontend f\n bind :1\n log 127.0.0.1 profile p local0\n",
    );
    assert!(fine, "{said}");
    let ring = &parser.sections.rings.list[0];
    assert_eq!(
        (ring.format, ring.size, ring.max_len),
        (WireFormat::Rfc3164, 32768 - 192, 100)
    );
    assert_eq!(ring.proxy.timeouts.connect, 2000);
    assert_eq!(ring.proxy.servers.len(), 1);
    let forward = &parser.sections.log_forwards.list[0];
    assert_eq!((forward.proxy.binds.len(), forward.proxy.max_conn), (2, 10));
    assert_eq!(forward.host, None);
    assert!(forward.proxy.options.on.contains(Flags::DONT_PARSE_LOG));
    assert_eq!(forward.proxy.timeouts.client, 9000);
    assert!(matches!(
        forward.proxy.logging.loggers[0].target,
        LogTarget::Ring(_)
    ));
    assert_eq!(forward.host.unwrap_or(HostOption::Fill), HostOption::Fill);
    let profile = parser.sections.log_profiles.find(b"p").unwrap();
    assert!(profile.step("close").unwrap().drop);
    assert!(profile.step("http-req").unwrap().format.is_some());
    assert!(profile.step("accept").is_none());
}

#[test]
fn targets_are_resolved_for_a_start() {
    let (_, fine, said) = started(
        "global\n log ring@nope local0\n log backend@nob local0\n\
         log-forward a\n dgram-bind 127.0.0.1:5\n log ring@stdout local0\n\
         log-forward b\n dgram-bind 127.0.0.1:6\n log 1.1.1.1 profile no local0\n\
         loggers l\n log backend@f local0\n\
         frontend f\n bind :1\n",
    );
    assert!(!fine);
    let lines: Vec<&str> = said
        .lines()
        .filter_map(|l| l.split_once(") : "))
        .map(|(_, l)| l)
        .collect();
    let unknown = "global log directive declared in file t.cfg at line '2' uses unknown ring \
                   named 'nope'.";
    assert_eq!(lines[0], unknown);
    // Then those of the internal proxies, the `log-forward` sections from the
    // last one, and the `loggers` sections.
    assert!(lines[2].contains("proxy section '<CLT-OCSP-CHK>' in file 't.cfg' at line 2 "));
    assert!(lines[8].contains("log-forward section 'b'") && lines[8].contains("log-profile 'no'"));
    assert!(lines[9].contains("log-forward section 'a'") && lines[9].contains("incompatible"));
    assert!(lines[10].contains("loggers section 'l'") && lines[10].contains("backend 'f'"));
}

#[test]
fn an_address_of_the_server_side_is_too_late() {
    let (_, fine, said) = started(
        "log-profile p\n on accept format %bi\n\
         frontend f\n bind :1\n log 127.0.0.1 profile p local0\n",
    );
    assert!(!fine);
    assert!(
        said.contains(
            "uses incompatible log-profile 'p': 'on accept format' in file '(null)' at line 0: \
             error while configuring format alias 'bi'."
        ),
        "{said}"
    );
}
