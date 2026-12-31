//! Messages as the reference prints them, and the values that come out.

use super::*;
use crate::cond::{Facts, Switches};
use crate::diag::{Diagnostics, ErrorCode};
use crate::env::Environment;
use crate::global::FakeSystem;
use crate::parse::Parser;

/// Reads and checks a configuration; the messages come without labels and
/// process ids.
pub(crate) fn load(config: &str) -> (Parser, ErrorCode, Vec<String>) {
    let (mut diag, _, err) = Diagnostics::captured();
    let facts = Facts::of_this_build(Switches::default());
    let mut parser = Parser::new(facts, Box::new(FakeSystem::default()));
    let mut env = Environment::default();
    let mut status = parser
        .parse(b"t.cfg", config.as_bytes(), &mut env, &mut diag, false)
        .unwrap_or(ErrorCode::ABORT);
    if !status.intersects(ErrorCode::ABORT | ErrorCode::FATAL) {
        status |= parser.check_validity(&mut diag);
    }
    let messages = err
        .text()
        .split("\n[")
        .filter(|m| !m.contains("haproxy version"))
        .filter_map(|m| m.split_once(") : "))
        .map(|(_, m)| m.trim_end().to_string())
        .collect();
    (parser, status, messages)
}

pub(crate) fn accepted(config: &str) -> Proxies {
    let (parser, status, messages) = load(config);
    assert!(!status.contains(ErrorCode::FATAL), "{messages:?}");
    parser.proxies
}

pub(crate) fn messages(config: &str) -> Vec<String> {
    load(config).2
}

const HEAD: &str = "defaults\n mode http\n timeout client 1s\n timeout server 2s\n \
                    timeout connect 3s\n";

#[test]
fn sections_and_inheritance() {
    let proxies = accepted(
        "defaults base\n mode http\n timeout client 5s\n timeout connect 1s\n \
         timeout server 1m\n default-server weight 7\n maxconn 9\n\
         defaults\n mode tcp\n\
         frontend f from base\n bind :80\n default_backend b\n\
         backend b from base\n balance roundrobin\n server s 127.0.0.1:81\n \
         server t localhost backup id 1\n",
    );
    let [frontend, backend] = proxies.list.as_slice() else {
        panic!("two proxies");
    };
    assert_eq!((frontend.mode, frontend.max_conn), (Mode::Http, 9));
    assert_eq!(frontend.timeouts.client, 5000);
    assert_eq!(frontend.timeouts.server, 0);
    assert!(matches!(frontend.default_backend, Some(Target::Proxy(1))));
    assert_eq!((frontend.uuid, backend.uuid), (2, 3));
    assert_eq!(backend.balance, Balance::RoundRobin);
    assert_eq!(backend.max_conn, 0);
    assert_eq!(backend.timeouts.queue, 1000);
    let servers: Vec<_> = backend.servers.iter().collect();
    let [s, t] = servers.as_slice() else {
        panic!("two servers");
    };
    assert_eq!((s.settings.weight, s.id, s.address.port), (7, 2, 81));
    assert_eq!((t.id, t.settings.backup, t.map_ports), (1, true, true));
}

#[test]
fn rules_of_named_defaults_are_shared() {
    let proxies = accepted(
        "defaults d\n mode http\n timeout client 1s\n http-request set-header a b\n\
         frontend f from d\n bind :1\n",
    );
    let shared = proxies.list[0].rules_from.as_ref().unwrap();
    assert_eq!(shared.http_request.len(), 1);
    assert!(proxies.list[0].http_request.is_empty());
}

#[test]
fn rules() {
    let config = format!(
        "{HEAD}frontend f\n bind :1\n acl a path /x\n \
         http-request deny deny_status 429 unless a\n \
         http-request return status 200 content-type text/plain lf-string \"%[path]\" hdr x y\n \
         http-request set-var(txn.v,ifempty) int(1)\n http-request del-header x- -m beg\n \
         http-request set-method HEAD\n http-response set-header a %[res.hdr(b)]\n \
         use_backend %[path] if a\n"
    );
    let proxies = accepted(&config);
    let f = &proxies.list[0];
    assert_eq!((f.http_request.len(), f.http_response.len()), (5, 1));
    let http_rules::Action::Deny(reply) = &f.http_request[0].action else {
        panic!("deny");
    };
    assert_eq!(reply.status, 429);
    assert!(f.http_request[0].condition.as_ref().unwrap().unless);
    assert!(matches!(f.switching_rules[0].target, Target::Dynamic(_)));
}

#[test]
fn messages_of_rules() {
    let config = format!(
        "{HEAD}frontend f\n bind :1\n http-request deny\n http-request deny xyz\n \
         http-request set-headr a b\n http-request set-var(txn) int(1)\n"
    );
    assert_eq!(
        messages(&config)[..3],
        [
            "config : parsing [t.cfg:9]: previous 'http-request' action is final and has no \
             condition attached, further entries are NOOP.",
            "config : parsing [t.cfg:9] : error detected in frontend 'f' while parsing \
             'http-request deny' rule : unknown keyword 'xyz' in 'deny'.\n.",
            "config : parsing [t.cfg:10]: previous 'http-request' action is final and has no \
             condition attached, further entries are NOOP.",
        ]
        .map(|m| m.replace("config : ", ""))
    );
    let text = messages(&config).join("\n");
    assert!(text.contains("but got 'set-headr'. Did you mean 'set-header' maybe ?"));
    assert!(text.contains("while parsing 'http-request set-var(txn)' rule : (null)."));
}

#[test]
fn references_and_timeouts() {
    let text = messages("frontend f\n bind :1\n mode http\n use_backend nope\n");
    assert_eq!(
        text[0],
        "Proxy 'f': unable to find required use_backend: 'nope'."
    );
    assert!(text[1].starts_with("missing timeouts for frontend 'f'.\n"));
    assert_eq!(
        messages(&format!("{HEAD}frontend f\n bind :1\n timeout client 5\n")),
        [
            "parsing [t.cfg:8] : 'timeout client 5' in frontend 'f' is suspiciously small for a \
             value in milliseconds. Please use an explicit unit ('5ms') if that was the intent."
        ]
    );
}

#[test]
fn server_and_bind_lines() {
    let text = messages(
        "backend b\n server s 1.1.1.1 weight 300\n server t\n\
         frontend f\n bind :1 nam x\n server u 1.1.1.1\n",
    );
    assert_eq!(
        text,
        [
            "[t.cfg:2] : 'server b/s' : weight of server s is not within 0 and 256 (300)..",
            "[t.cfg:3] : 'server' expects <name> and <addr>[:<port>] as arguments.",
            "parsing [t.cfg:5] : 'bind :1' in section 'frontend': unknown keyword 'nam'; did you \
             mean 'name' maybe ?",
            "[t.cfg:6] : parsing [t.cfg:6] : 'server' not allowed because frontend 'f' has no \
             backend capability.",
        ]
    );
}

#[test]
fn host_names_are_looked_up_afterwards() {
    let (mut parser, status, _) =
        load("backend b\n server s nowhere.invalid:1\n server t localhost:1\n");
    assert!(!status.contains(ErrorCode::FATAL));
    let (mut diag, _, err) = Diagnostics::captured();
    assert!(!parser.resolve_servers(&mut diag));
    assert!(
        err.text()
            .contains("[t.cfg:2] : 'server b/s' : could not resolve address 'nowhere.invalid'.")
    );
    assert!(parser.proxies.list[0].servers[1].resolved.is_some());
}

#[test]
fn a_backend_added_at_run_time() {
    use crate::dynamic::{Backend, Failure, Runtime};
    let (parser, _, _) = load(
        "defaults web\n mode http\n timeout client 1s\n timeout server 1s\n timeout connect 1s\n\
         defaults nomode\n timeout client 1s\n\
         frontend f from web\n\
         defaults rules\n mode http\n http-request set-header a b\n\
         frontend g from rules\n\
         defaults filters\n mode http\n filter-config bwlim-in id b limit 1k\n\
         defaults hash\n mode http\n balance hash nofetch\n",
    );
    let facts = Facts::of_this_build(Switches::default());
    let system = Box::new(FakeSystem::default());
    let env = Environment::default();
    let profiles = parser.sections.hardening.clone();
    let mut runtime = Runtime::new(parser.proxies, parser.global, env, facts, system, profiles);
    let mut make = |name: &[u8], from: &[u8], guid| {
        let wanted = Backend {
            name,
            from,
            mode: None,
            guid,
            taken: None,
        };
        match runtime.backend(&wanted) {
            (Ok(proxy), said) => Ok((proxy.name, said.len())),
            (Err(Failure::Answer(text) | Failure::Creation(text)), _) => {
                Err(String::from_utf8_lossy(&text).into_owned())
            }
            (Err(Failure::Filters), _) => Err("filters".to_owned()),
            (Err(Failure::Checks), said) => Err(said
                .iter()
                .map(|(label, text)| format!("{label} {}", String::from_utf8_lossy(text)))
                .collect()),
        }
    };
    // Nothing is said of how the `defaults` section has been used before.
    assert_eq!(make(b"b", b"web", Some(&b"g"[..])), Ok((b"b".to_vec(), 0)));
    let refusals = [
        (
            make(b"c", b"none", None),
            "Cannot find default proxy 'none'.\n",
        ),
        (
            make(b"c", b"nomode", None),
            "Mode is required as 'nomode' default proxy does not explicitly defines it.\n",
        ),
        (
            make(b"web", b"web", None),
            "name is already used by other proxy 'defaults web'",
        ),
        (
            make(b"c", b"web", Some(&b"g"[..])),
            "GUID insertion : duplicate entry with backend b",
        ),
        (
            make(b"c", b"rules", None),
            "frontends and backends cannot inherit from the same defaults section if it \
             defines TCP/HTTP rules (defaults section at t.cfg:9)",
        ),
        (make(b"c", b"filters", None), "filters"),
        (
            make(b"c", b"hash", None),
            "ALERT backend 'c' [(null):0]: failed to parse 'balance hash' expression \
             'nofetch' in : unknown fetch method 'nofetch'.",
        ),
    ];
    for (made, why) in refusals {
        assert_eq!(made, Err(why.to_string()));
    }
}

#[test]
fn an_unnamed_default_server_without_an_option_is_dropped() {
    let (parser, _, _) = load(
        "defaults empty\n mode http\n default-server\n\
         backend a from empty\n\
         backend b\n default-server inter 1s\n default-server from none\n\
         backend c\n default-server weight 3\n default-server from be:a\n\
         backend d\n default-server from be:\n default-server weight 3\n",
    );
    let listed: Vec<usize> = parser
        .proxies
        .list
        .iter()
        .map(|p| p.default_servers().len())
        .collect();
    assert_eq!(listed, [0, 0, 0, 1]);
}

#[test]
fn purged_default_servers_are_neither_listed_nor_taken() {
    let kept = |purge: &str| {
        let (parser, _, _) = load(&format!(
            "global\n {purge}\n\
             defaults\n mode http\n default-server weight 7\n\
             backend b\n default-server name n weight 3\n server s 127.0.0.1:1 from srv:n\n"
        ));
        let backend = &parser.proxies.list[0];
        (
            backend.default_servers().len(),
            backend.has_default_server(b"n"),
        )
    };
    assert_eq!(kept(""), (2, true));
    assert_eq!(kept("tune.defaults.purge proxies"), (2, true));
    assert_eq!(kept("tune.defaults.purge servers"), (0, false));
}

#[test]
fn guids_of_servers() {
    let (parser, _, _) = load(
        "defaults\n mode http\n timeout client 1s\n timeout server 1s\n timeout connect 1s\n\
         backend b\n guid first\n guid second\n server a 127.0.0.1:1 guid g\n\
         server c 127.0.0.1:1 from srv:a\n server-template t 2 127.0.0.1:1 guid h\n",
    );
    let backend = &parser.proxies.list[0];
    assert_eq!(backend.guid.as_deref(), Some(&b"second"[..]));
    let guids: Vec<Option<&[u8]>> = backend
        .servers
        .iter()
        .map(|s| s.settings.guid.as_deref())
        .collect();
    // Copies of the settings have none, nor does the template's second.
    assert_eq!(guids, [Some(&b"g"[..]), None, Some(&b"h"[..]), None]);
    let taken = |guid: &[u8]| parser.proxies.guid_refusal(guid);
    assert_eq!(taken(b"g"), b"duplicate entry with server b/a");
    assert_eq!(taken(b"h"), b"duplicate entry with server b/t1");
    assert_eq!(taken(b"second"), b"duplicate entry with backend b");
}

/// C loads the certificate a `jwt_verify` converter names wherever the
/// expression is compiled, late ones included.
#[test]
fn keys_named_in_late_expressions() {
    let jwt = "str(a),jwt_verify_cert(RS256,/etc/ha/jwt.pub)";
    for body in [
        format!("backend b\n balance hash {jwt}\n server s 127.0.0.1:1\n"),
        format!("backend b\n option forwarded host-expr {jwt}\n server s 127.0.0.1:1\n"),
        "backend b\n mode log\n balance log-hash \
         jwt_verify_cert(RS256,/etc/ha/jwt.pub)\n server s udp@127.0.0.1:1\n"
            .to_owned(),
        format!(
            "fcgi-app a\n docroot /tmp\n set-param X \"%[{jwt}]\"\n\
             backend b\n use-fcgi-app a\n server s 127.0.0.1:1 proto fcgi\n"
        ),
    ] {
        let (parser, status, messages) = load(&format!("{HEAD}{body}"));
        assert!(!status.contains(ErrorCode::FATAL), "{messages:?}");
        let key = parser.global.tls.store.jwt_key(b"/etc/ha/jwt.pub");
        assert_eq!(key, hap_tls::store::JwtKey::Unavailable, "{body}");
    }
}

/// No crate computes with a private key on this curve, so a `jwt on`
/// certificate with one refuses the start, at the line which loads it.
#[test]
fn key_on_a_curve_without_a_crate() {
    let config = "crt-store\n load crt /etc/ha/p224.pem jwt on\n";
    let (parser, status, messages) = load(config);
    assert!(!status.contains(ErrorCode::FATAL), "{messages:?}");
    let refused: Vec<_> = parser
        .unserved
        .settings()
        .iter()
        .chain(parser.proxies.sample.unserved.settings())
        .map(|s| (String::from_utf8_lossy(&s.keyword).into_owned(), s.line))
        .collect();
    let what = "the elliptic curve of the JWT key of /etc/ha/p224.pem";
    assert_eq!(refused, [(what.to_owned(), 2)]);
}

#[test]
fn smart_accept_delays_acknowledgements() {
    // C: `check_config_validity`: always with the option, in HTTP mode unless refused.
    for (mode, option, delayed) in [
        ("http", "", true),
        ("http", "no option tcp-smart-accept", false),
        ("tcp", "", false),
        ("tcp", "option tcp-smart-accept", true),
    ] {
        let proxies = accepted(&format!(
            "frontend f\n mode {mode}\n {option}\n bind 127.0.0.1:1234\n timeout client 1s\n"
        ));
        assert_eq!(
            proxies.list[0].binds[0].delayed_ack, delayed,
            "{mode} {option}"
        );
    }
}
