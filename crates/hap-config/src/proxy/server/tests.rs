//! Lines of this module as whole configurations; messages and values as the
//! reference has them.

use super::*;
use crate::cond::{Facts, Switches};
use crate::diag::ErrorCode;
use crate::env::Environment;
use crate::global::FakeSystem;
use crate::parse::Parser;

const HEAD: &str = "defaults\n mode http\n timeout client 1s\n timeout server 1s\n \
                    timeout connect 1s\n";

/// Reads and checks `HEAD` and `lines`; messages come without labels.
fn load(lines: &str) -> (Parser, Vec<String>) {
    let (mut diag, _, err) = Diagnostics::captured();
    let facts = Facts::of_this_build(Switches::default());
    let mut parser = Parser::new(facts, Box::new(FakeSystem::default()));
    let mut env = Environment::default();
    let config = format!("{HEAD}{lines}");
    let status = parser
        .parse(b"t.cfg", config.as_bytes(), &mut env, &mut diag, false)
        .unwrap_or(ErrorCode::ABORT);
    if !status.intersects(ErrorCode::ABORT | ErrorCode::FATAL) {
        parser.check_validity(&mut diag);
    }
    let messages = err
        .text()
        .split("\n[")
        .filter(|m| !m.contains("haproxy version"))
        .filter_map(|m| m.split_once(") : "))
        .map(|(_, m)| m.trim_end().to_string())
        .collect();
    (parser, messages)
}

fn servers(lines: &str) -> Vec<Server> {
    let (mut parser, messages) = load(lines);
    assert_eq!(messages, [""; 0]);
    let servers = parser.proxies.list.remove(0).servers;
    servers.iter().cloned().collect()
}

fn messages(lines: &str) -> Vec<String> {
    load(lines).1
}

#[test]
fn options_and_their_inheritance() {
    let servers = servers(
        "listen l\n bind :1\n default-server inter 3s rise 4 maxconn 10 weight 7\n \
         server a 127.0.0.1:80 check fall 5 minconn 20\n server b 127.0.0.1 send-proxy-v2 \
         cookie b\n",
    );
    let [a, b] = servers.as_slice() else {
        panic!("two servers");
    };
    let check = &a.settings.check;
    assert_eq!(
        (check.enabled, check.inter, check.rise, check.fall),
        (true, 3000, 4, 5)
    );
    // `minconn` above `maxconn` raises it.
    assert_eq!((a.settings.max_conn, a.settings.min_conn), (20, 20));
    assert_eq!((b.settings.weight, b.settings.min_conn), (7, 10));
    assert_eq!(b.settings.proxy_protocol, ProxyProtocol::V2);
    assert!(b.map_ports);
}

#[test]
fn templates_and_from() {
    let servers = servers(
        "backend b\n default-server name d weight 3\n server-template s 2-3 127.0.0.1:80 \
         from be: backup id 9\n server x 127.0.0.1:81 from srv:s3\n server y 127.0.0.1:82 \
         from srv:d\n",
    );
    let shown: Vec<_> = servers
        .iter()
        .map(|s| {
            (
                String::from_utf8_lossy(&s.name).into_owned(),
                s.id,
                s.settings.backup,
                s.settings.weight,
            )
        })
        .collect();
    let expected = [
        ("s2", 9, true, 1),
        ("s3", 2, true, 1),
        ("x", 3, true, 1),
        ("y", 4, false, 3),
    ]
    .map(|(n, i, b, w)| (n.to_string(), i, b, w));
    assert_eq!(shown, expected);
}

#[test]
fn messages_of_lines() {
    assert_eq!(
        messages(
            "backend b\n server-template s 3 127.0.0.1 weight 500\n server-template s 0 \
             127.0.0.1\n server a 127.0.0.1 cookie\n server b 127.0.0.1 inter 100d\n \
             server c 127.0.0.1 slowstart\n server d 127.0.0.1 from be:zz\n"
        ),
        [
            "config : [t.cfg:7] : 'server-template b/s' : weight of server (null) is not \
             within 0 and 256 (500)..",
            "config : [t.cfg:8] : Wrong server-template number or range arg '0'.",
            "config : [t.cfg:9] : 'server b/a' : 'cookie' expects <value> as argument..",
            "config : [t.cfg:10] : 'server b/b' : timer overflow in argument <100d> to <inter> \
             of server b, maximum value is 2147483647 ms (~24.8 days)..",
            "config : [t.cfg:11] : 'server b/c' : unexpected character '.",
            "config : [t.cfg:12] : 'server b/d' : from: unknown backend or defaults instance \
             'zz'.",
        ]
        .map(|m| m.replace("config : ", ""))
    );
}

#[test]
fn messages_of_the_checks() {
    assert_eq!(
        messages(
            "listen l\n mode tcp\n bind :1\n server a 127.0.0.1:80 track a\n \
             server b 127.0.0.1:80 ssl ssl-min-ver TLSv1.3 ssl-max-ver TLSv1.0 verify none\n \
             server c 127.0.0.1:80 redir /x resolvers nope proto h2\n"
        ),
        [
            "[t.cfg:9] : 'server l/a' : unable to track l/a as it belongs to a tracking chain \
             looping back to l/a.",
            "[t.cfg:10] : 'server l/b' : proxy 'l': all SSL/TLS versions are disabled for \
             server 'b'.",
            "proxy 'l' : server cannot have cookie or redirect prefix in non-HTTP mode.",
            "proxy 'l' : MUX protocol 'h2' is not usable for server 'c' at [t.cfg:11].",
        ]
    );
    assert_eq!(
        messages("backend b\n server a 127.0.0.1 check\n"),
        [
            "config: backend 'b': server 'a' has neither service port nor check port.",
            "Fatal errors found in configuration.",
        ]
    );
}

#[test]
fn settings_nobody_serves() {
    let (parser, messages) = load(
        "backend b\n retry-on all-retryable-errors\n default-server namespace *\n \
         server a 127.0.0.1:80 weight 2 check-ssl verify none\n",
    );
    assert_eq!(messages, [""; 0]);
    let names: Vec<_> = parser
        .unserved
        .settings()
        .iter()
        .map(|s| String::from_utf8_lossy(&s.keyword).into_owned())
        .collect();
    assert_eq!(names, [""; 0]);
}

#[test]
fn idle_ping_of_a_server_that_may_speak_h2() {
    let unserved = |server: &str| {
        let config = format!("defaults\n mode http\nbackend b\n server a 127.0.0.1:80 {server}\n");
        !load(&config).0.unserved.settings().is_empty()
    };
    for server in [
        "proto h2",
        "ssl verify none alpn h2,http/1.1",
        "ssl verify none ws h2 alpn http/1.1",
    ] {
        assert!(unserved(&format!("{server} idle-ping 1s")), "{server}");
    }
    for server in [
        "",
        "ssl verify none",
        "ssl verify none alpn http/1.1",
        "alpn h2",
        "proto h2 idle-ping 0",
    ] {
        assert!(
            !unserved(&format!("{server} idle-ping 1s").replace("ping 0 idle-ping 1s", "ping 0")),
            "{server}"
        );
    }
}

#[test]
fn init_addr_methods() {
    let (mut parser, _) = load(
        "backend b\n server a nowhere.invalid:1 init-addr libc,10.0.0.1\n \
         server b nowhere.invalid:1 init-addr none\n server c nowhere.invalid:1 init-addr last\n",
    );
    let (mut diag, _, err) = Diagnostics::captured();
    assert!(!parser.resolve_servers(&mut diag));
    let text = err.text();
    for expected in [
        "'server b/a' : could not resolve address 'nowhere.invalid', falling back to configured",
        "'server b/c' : no method found to resolve address 'nowhere.invalid'.",
    ] {
        assert!(text.contains(expected), "{text}");
    }
    let servers = &parser.proxies.list[0].servers;
    assert!(servers[0].resolved.is_some() && servers[1].unresolved);
}

#[test]
fn a_missing_healthcheck_leaves_the_checks_running() {
    let messages = messages(
        "listen a\n bind :1\n server s 127.0.0.1:80 healthcheck x\nbackend b\n \
         server-template t 2 127.0.0.1:80 track zz\nlisten c\n",
    );
    assert!(messages[0].starts_with("[t.cfg:8] : 'server a/s' : parsing"));
    // What the server of `b` would have said goes in front of the next
    // message, and its `track` is never looked at.
    assert_eq!(
        messages[1],
        "[t.cfg:10] : 'server-template b/t' : proxy 'c' has no 'bind' directive. Please declare \
         it as a backend if this was intended."
    );
    assert_eq!(messages.len(), 2);
}

#[test]
fn tls_defaults_and_lists() {
    let servers = servers(
        "global\n ssl-default-server-ciphers HIGH\n ssl-default-server-options ssl-max-ver \
         TLSv1.3 no-tls-tickets\nbackend b\n mode http\n default-server ssl verify none\n \
         server s 127.0.0.1:80\n server t 127.0.0.1:80 ciphers AES128-SHA no-ssl\n",
    );
    assert_eq!(
        servers[0].settings.ssl.ciphers.as_deref(),
        Some(&b"HIGH"[..])
    );
    assert!(servers[0].settings.ssl.no_tickets);
    assert!(servers[1].settings.ssl.inherited);
    let found = messages(
        "backend b\n server s 127.0.0.1:80 ssl verify none ciphers x curves x sigalgs x\n",
    );
    assert_eq!(found.len(), 3, "{found:?}");
    assert!(found[0].ends_with("unable to set SSL cipher list to 'x'."));
    assert!(found[2].ends_with("unable to set SSL curves list to 'x' for server 's'."));
}

#[test]
fn a_server_with_tls_takes_its_name_from_the_host_header() {
    let (parser, messages) = load(
        "defaults\n mode http\nbackend b\n server a 127.0.0.1:80 ssl verify none\n \
         server b 127.0.0.1:80 ssl verify none no-sni-auto\n server c 127.0.0.1:80\n \
         server d 127.0.0.1:80 ssl verify none pool-conn-name str(x)\n\
         backend t\n mode tcp\n server a 127.0.0.1:80 ssl verify none\n",
    );
    // Only the timeouts are missed.
    assert_eq!(messages.len(), 2);
    let named = |name: &[u8]| -> Vec<(bool, bool)> {
        let proxy = parser.proxies.list.iter().find(|p| p.name == name);
        let servers = &proxy.expect("proxy").servers;
        servers
            .iter()
            .map(|s| (s.sni.is_some(), s.pool_conn_name.is_some()))
            .collect()
    };
    // What a pooled connection is found by follows the name.
    let (yes, no) = ((true, true), (false, false));
    assert_eq!(named(b"b"), [yes, no, no, yes]);
    assert_eq!(named(b"t"), [no]);
}

#[test]
fn servers_over_quic() {
    let config = "global\n expose-experimental-directives\nbackend b\n \
                  server a quic4@127.0.0.1:443 verify none\n \
                  server c 127.0.0.1:443 from srv:a verify none\n";
    let (parser, messages) = load(config);
    assert_eq!(
        messages,
        [
            "[t.cfg:9] : 'server b/a' : QUIC protocol detected, enabling ssl. Use 'ssl' to shut \
          this warning."
        ]
    );
    let unserved: Vec<_> = parser
        .unserved
        .settings()
        .iter()
        .map(|s| String::from_utf8_lossy(&s.keyword).into_owned())
        .collect();
    assert!(unserved.is_empty(), "{unserved:?}");
}

#[test]
fn checks_and_muxes_of_quic_servers() {
    let config = "global\n expose-experimental-directives\nbackend b\n option httpchk\n \
                  server a quic4@127.0.0.1:443 check send-proxy verify none\n \
                  server c 127.0.0.1:80 check addr quic4@127.0.0.1:1 no-check-ssl\n \
                  server d quic4@127.0.0.1:443 proto h1 verify none\n";
    let messages = messages(config);
    assert!(
        messages[2].ends_with("MUX protocol 'h1' is not usable for server 'd' at [t.cfg:12]."),
        "{messages:?}"
    );
}

/// What `global.last_checks` gets from a server line.
#[test]
fn privileges_servers_ask_for() {
    let needs = |option: &str| {
        let line = format!("backend b\n server a 127.0.0.1:80 {option}\n");
        let (parser, _) = load(&line);
        (
            parser.global.net_admin_needed,
            parser.global.sys_admin_needed,
        )
    };
    assert_eq!(needs("source 127.0.0.1"), (false, false));
    assert_eq!(needs("source 127.0.0.1 usesrc client"), (true, false));
    assert_eq!(needs("source 127.0.0.1 interface lo"), (true, false));
    assert_eq!(needs("namespace *"), (false, true));
}
