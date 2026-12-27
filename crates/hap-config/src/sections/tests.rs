//! Messages as the reference prints them, and the values that come out.

use hap_http::h1::Hardening;

use crate::cond::{Facts, Switches};
use crate::diag::{Diagnostics, ErrorCode};
use crate::env::Environment;
use crate::global::FakeSystem;
use crate::parse::Parser;

/// Reads and checks a configuration; the messages come without labels and
/// process ids.
fn load(config: &str) -> (Parser, ErrorCode, Vec<String>) {
    let (mut diag, _, err) = Diagnostics::captured();
    let facts = Facts::of_this_build(Switches::default());
    let mut parser = Parser::new(facts, Box::new(FakeSystem::default()));
    // What `-L` or the host name give.
    parser.global.local_peer = b"host".to_vec();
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

fn accepted(config: &str) -> Parser {
    let (parser, status, messages) = load(config);
    assert!(!status.contains(ErrorCode::FATAL), "{messages:?}");
    parser
}

/// Each line and what it says, one section header going before them.
fn says(header: &str, cases: &[(&str, &str)]) {
    for (line, expected) in cases {
        let messages = load(&format!("{header}\n{line}\n")).2;
        let found = messages.iter().any(|m| m.contains(expected));
        assert!(found, "{line}: {messages:?}");
    }
}

#[test]
fn hardening_profiles() {
    let parser = accepted(
        "http-hardening a\n reject-lowercase-method on\n all-delete on\n \
         delete-all-trailer-fields off\n\
         http-hardening b from a\n all off\n\
         http-hardening c from basic-web\nhttp-hardening basic-web\n\
         http-hardening untrusted\n",
    );
    let profiles = &parser.sections.hardening;
    let checks = |name: &[u8]| profiles.lookup(name).map(|p| p.get());
    let a = checks(b"a").unwrap();
    assert_eq!(
        a.0,
        Hardening::REJ_LCASE_METHOD.0 | (Hardening::ALL_DELETE.0 & !Hardening::DEL_ALL_TLR.0)
    );
    assert_eq!(checks(b"b"), Some(Hardening::NONE));
    assert_eq!(checks(b"c"), Some(Hardening::BASIC_WEB));
    // Declaring `basic-web` does not start from its preset.
    assert_eq!(checks(b"basic-web"), Some(Hardening::NONE));
    assert_eq!(checks(b"untrusted"), Some(Hardening::UNTRUSTED));
    assert_eq!(checks(b"trusted"), Some(Hardening::TRUSTED));
    assert_eq!(checks(b"nope"), None);
    assert!(parser.unserved.settings().is_empty());
}

#[test]
fn changed_presets_reach_the_runtime() {
    let mut parser = accepted("http-hardening trusted\n all on\n");
    parser.check_validity(&mut Diagnostics::captured().0);
    assert_eq!(parser.global.hardening_trusted.get(), Hardening::ALL);
    assert_eq!(
        parser.global.hardening_untrusted.get(),
        Hardening::UNTRUSTED
    );
}

#[test]
fn hardening_messages() {
    says(
        "http-hardening a",
        &[
            (
                "reject-lowercase-metho on",
                "unknown keyword 'reject-lowercase-metho' in http-hardening 'a'. Maybe you meant \
                 'reject-lowercase-method' ?",
            ),
            ("all maybe", "'all' expects 'on' or 'off'."),
            ("all on x", "'all' cannot handle unexpected argument 'x'."),
            (
                "no option",
                "negation or default is not supported for 'option' in http-hardening.",
            ),
            (
                "http-hardening a",
                "http-hardening 'a' has same name as another one (declared at t.cfg:1).",
            ),
        ],
    );
    for (line, expected) in [
        ("http-hardening", "missing name for http-hardening section."),
        (
            "http-hardening auto",
            "'http-hardening' name 'auto' is reserved.",
        ),
        (
            "http-hardening a b",
            "'http-hardening a' only supports an optional 'from <name>'.",
        ),
        (
            "http-hardening a from b c",
            "'http-hardening a from' cannot handle unexpected argument 'c'.",
        ),
        (
            "http-hardening a from a",
            "'http-hardening a' cannot inherit from 'a' (not found).",
        ),
        (
            "http-hardening trusted from trusted",
            "http-hardening 'trusted' cannot inherit from itself.",
        ),
    ] {
        let (_, status, messages) = load(&format!("{line}\n"));
        assert!(status.contains(ErrorCode::ABORT), "{line}");
        assert!(messages[0].contains(expected), "{line}: {messages:?}");
    }
}

#[test]
fn users_and_groups() {
    let parser = accepted(
        "userlist l\n group admins users a,,b\n group ops\n user a password ab groups ops\n \
         user b insecure-password x\nuserlist m\nuserlist l\n user c\n",
    );
    let lists = &parser.sections.userlists;
    let list = lists.find(b"l").unwrap();
    let [a, b] = list.users.as_slice() else {
        panic!("two users");
    };
    // The group's `users` come on top of the user's `groups`.
    assert_eq!(
        (a.groups.as_slice(), a.insecure),
        ([1, 0].as_slice(), false)
    );
    assert_eq!((b.groups.as_slice(), b.insecure), ([0].as_slice(), true));
    // The lines of the repeated section went to the last list made.
    assert_eq!(lists.find(b"m").unwrap().users[0].name, b"c");
}

#[test]
fn userlist_messages() {
    says(
        "userlist l\n group g\n user u",
        &[
            ("userlist", "'userlist' expects <name> as arguments."),
            (
                "userlist a b",
                "'userlist' cannot handle unexpected argument 'b'.",
            ),
            (
                "userlist a/",
                "character '/' is not permitted in 'userlist' name 'a/'.",
            ),
            ("userlist l", "ignoring duplicated userlist 'l'."),
            ("group g", "ignoring duplicated group 'g' in userlist 'l'."),
            (
                "group h users u users u",
                "'users' option already defined in 'group' name 'h'.",
            ),
            ("group h x", "'group' only supports 'users' option."),
            (
                "group h users v",
                "userlist 'l': no such user 'v' specified in group 'h'",
            ),
            ("user u", "ignoring duplicated user 'u' in userlist 'l'."),
            (
                "user v groups x",
                "userlist 'l': no such group 'x' specified in user 'v'",
            ),
            (
                "user v password x",
                "the encrypted password used for user 'v' is not supported by crypt(3).",
            ),
            (
                "user v password $2y$12$abcdefghijklmnopqrstuu",
                "milliseconds to verify",
            ),
            (
                "user v x",
                "'user' only supports 'password', 'insecure-password' and 'groups' options.",
            ),
            ("foo", "unknown keyword 'foo' in 'userlist' section"),
        ],
    );
}

#[test]
fn groups_of_acls() {
    let messages = load(
        "userlist l\n group g\nfrontend f\n bind :1\n mode http\n \
         acl a http_auth_group(l) g G\n acl b http_auth_group(l)\n",
    )
    .2;
    let errors: Vec<&String> = messages
        .iter()
        .filter(|m| m.starts_with("proxy "))
        .collect();
    assert_eq!(
        errors,
        [
            "proxy f: acl a http_auth_group(): invalid group 'G'.",
            "proxy f: acl b http_auth_group(): no groups specified.",
        ]
    );
}

#[test]
fn mailers() {
    let (parser, status, messages) =
        load("mailers m\n mailer a 127.0.0.1:25\n timeout mail 5s\nmailers n\n");
    assert!(!status.contains(ErrorCode::FATAL));
    assert_eq!(
        messages,
        [
            "config : Removing incomplete section 'mailers n'.",
            "config : Removing incomplete section 'mailers m'.",
        ]
        .map(|m| m.trim_start_matches("config : "))
    );
    assert!(parser.sections.mailers.sections.is_empty());
    says(
        "mailers m",
        &[
            (
                "mailer a",
                "'mailer' expects <name> and <addr>[:<port>] as arguments.",
            ),
            (
                "mailer a/ 127.0.0.1:25",
                "character '/' is not permitted in server name 'a/'.",
            ),
            (
                "mailer a unix@/tmp/x",
                "'mailer a' : TCP not supported for this address family.",
            ),
            (
                "timeout",
                "'timeout' expects 'mail' and <time> as arguments.",
            ),
            (
                "timeout x",
                "expects 'mail' and <time> as arguments got 'x'.",
            ),
            ("timeout mail", "'timeout mail' expects <time> as argument."),
            (
                "timeout mail 1x",
                "unexpected character 'x' in argument to <timeout mail>.",
            ),
            ("timeout mail 100d", "timer overflow in argument <100d>"),
            (
                "mailers m",
                "has the same name as another mailers section declared at t.cfg:1.",
            ),
            ("nope", "unknown keyword 'nope' in 'mailers' section"),
        ],
    );
}

#[test]
fn namespaces() {
    says(
        "namespace_list",
        &[
            (
                "namespace a/b",
                "character '/' is not permitted in 'namespace' name 'a/b'.",
            ),
            (
                "namespace no-such-namespace",
                "Cannot open namespace 'no-such-namespace'.",
            ),
        ],
    );
    assert!(
        accepted("namespace_list\n anything\n")
            .sections
            .namespaces
            .entries
            .is_empty()
    );
}

#[test]
fn trace_statements() {
    let parser = accepted(
        "traces\n trace all sink mine\n trace h1 level data verbosity quiet lock h1s\n \
         trace qmux event -any\n trace h2 start rx_data\n",
    );
    let traces = &parser.sections.traces;
    let mine = traces.settings[0].sink.expect("a sink");
    let sink = &parser.proxies.sample.sinks.list()[mine];
    assert_eq!(sink.description, b"parsing [t.cfg:2] : traces");
    let [setting] = parser.unserved.settings() else {
        panic!("one setting");
    };
    assert_eq!(
        (setting.keyword.as_slice(), setting.line),
        (&b"trace"[..], 5)
    );
    for served in [
        "trace h1 start now\n trace 0",
        "trace session start now",
        "trace h1 follow session\n trace session start now",
    ] {
        let parser = accepted(&format!("traces\n {served}\n"));
        assert!(parser.unserved.settings().is_empty(), "{served}");
    }
    // What follows a source which locks writes too.
    let parser =
        accepted("traces\n trace session lock session start now\n trace h1 follow session\n");
    assert_eq!(parser.unserved.settings().len(), 1);
    says(
        "traces",
        &[
            (
                "traces x",
                "'traces' cannot handle unexpected argument 'x'.",
            ),
            (
                "trce",
                "unknown keyword 'trce' in 'traces' section; did you mean 'trace' maybe ?",
            ),
            ("nope", "unknown keyword 'nope' in 'global' section"),
            ("trace x", "No such trace source 'x'"),
            ("trace all foo", "'foo' not applicable to meta-source 'all'"),
            ("trace h1 foo", "Unknown trace keyword 'foo'"),
            (
                "trace h1 lock check",
                "Unsupported lock-on criterion 'check'",
            ),
            ("trace h1 event nope", "No such trace event 'nope'"),
            (
                "trace h1 level x",
                "No such trace level 'x'. Supported trace levels for source h1:",
            ),
            (
                "trace session verbosity x",
                "No such verbosity level 'x'. Supported trace verbosities for source session:\n    \
                 quiet      : only report basic information with no decoding\n  * default",
            ),
            (
                "trace peers lock appctx lock",
                "* applet     : lock on the applet that started the trace",
            ),
            (
                "trace h1 sink x sink",
                "  * x          : parsing [t.cfg:2] : traces",
            ),
            ("trace 0", "'trace': All traces now stopped"),
        ],
    );
}

#[test]
fn unknown_sinks_end_a_start_only() {
    let mut parser =
        accepted("traces\n trace h1 sink stderr\n trace h2 sink no sink none\n trace all sink b\n");
    let (mut diag, _, err) = Diagnostics::captured();
    assert!(!parser.post_check(&mut diag));
    let text = err.text();
    assert!(
        text.contains("parsing [t.cfg:3] : traces: sink 'no' doesn't exist."),
        "{text}"
    );
    assert!(!text.contains("'b'"), "{text}");
}

#[test]
fn ssl_f_use_lines() {
    says(
        "frontend fe\nbind :80 ssl",
        &[
            (
                "ssl-f-use",
                "Trying to load a certificate but no 'crt' keyword specified.",
            ),
            (
                "ssl-f-use crt a crt b",
                "'crt' already specified, aborting.",
            ),
            ("ssl-f-use crt a bogus", "unknown crt keyword 'bogus'"),
            (
                "ssl-f-use crt nofile",
                "unable to stat SSL certificate from file 'nofile' : No such file or directory.",
            ),
            (
                "ssl-f-use crt a jwt x",
                "cannot parse 'jwt' value 'x', 'on' or 'off' is expected.",
            ),
        ],
    );
}

#[test]
fn resolvers_values_and_the_addresses_of_nameservers() {
    let parser = accepted(
        "resolvers r\n nameserver a 127.0.0.1:53\n nameserver b udp@127.0.0.1:54\n \
         nameserver c tcp@127.0.0.1:55\n hold nx 2s\n timeout resolve 3s\n \
         accepted_payload_size 1024\n resolve_retries 5\n",
    );
    let section = parser.sections.resolvers.find(b"r").unwrap();
    let ways: Vec<_> = section
        .nameservers
        .iter()
        .map(|n| (n.datagram.is_some(), n.stream.is_some(), n.tcp_fallback))
        .collect();
    assert_eq!(
        ways,
        [
            (true, false, true),
            (true, false, false),
            (false, true, false)
        ]
    );
    assert_eq!((section.hold.nx, section.hold.valid), (2000, 10_000));
    assert_eq!(
        (section.timeout_resolve, section.timeout_retry),
        (3000, 1000)
    );
    assert_eq!((section.accepted_payload_size, section.retries), (1024, 5));
    // There is no `/etc/resolv.conf` to make a `default` section from.
    assert!(parser.sections.resolvers.find(b"default").is_none());
}

#[test]
fn what_a_nameserver_line_asks_of_its_connections() {
    let line = |words: &str| {
        let text = format!("resolvers r\n nameserver n tcp@127.0.0.1:55 {words}\n");
        let parser = accepted(&text);
        parser.unserved.settings().to_vec()
    };
    assert!(line("ssl verify none sni str(a) proto none").is_empty());
    assert!(line("send-proxy-v2 set-proxy-v2-tlv-fmt(0xe1) %[srv_name]-%ci").is_empty());
    for (words, refused) in [
        ("proto h2", "server proto h2 on a nameserver"),
        (
            "ssl verify none sni fc_pp_unique_id",
            "sni fc_pp_unique_id on a nameserver",
        ),
        (
            "send-proxy-v2 set-proxy-v2-tlv-fmt(0xe1) %[uuid]",
            "set-proxy-v2-tlv-fmt uuid on a nameserver",
        ),
    ] {
        let settings = line(words);
        let [setting] = &settings[..] else {
            panic!("{words}: {settings:?}");
        };
        assert_eq!(setting.keyword, refused.as_bytes());
    }
    let (_, status, messages) = load("resolvers r\n nameserver n tcp@127.0.0.1:55 proto fcgi\n");
    assert!(status.contains(ErrorCode::FATAL));
    assert!(
        messages
            .iter()
            .any(|m| m == "proxy '(null)': FCGI server 'n' has no FCGI app configured."),
        "{messages:?}"
    );
}

#[test]
fn servers_and_rules_name_sections_that_must_exist() {
    let (_, status, messages) =
        load("defaults\n mode http\nbackend b\n server s 127.0.0.1:1 resolvers no\n");
    assert!(status.contains(ErrorCode::FATAL));
    assert!(
        messages
            .iter()
            .any(|m| m == "backend 'b', server 's': unable to find required resolvers 'no'"),
        "{messages:?}"
    );
    let (_, _, messages) =
        load("defaults\n mode http\nfrontend f\n http-request do-resolve(txn.a,no) hdr(host)\n");
    assert!(
        messages
            .iter()
            .any(|m| m == "Proxy 'f': Can't find resolvers section 'no' for do-resolve action."),
        "{messages:?}"
    );
}

#[test]
fn do_resolve_arguments() {
    for (action, accepted) in [
        ("do-resolve(a,r)", true),
        ("do-resolvex(a,r)ignored", true),
        ("do-resolve(a,r,ipv4)", true),
        ("do-resolve(a,r,ip,)", true),
        ("do-resolve(a,r,ipv4x)", false),
        ("do-resolve(a)", false),
        ("do-resolve(a,r", false),
        ("do-resolve", false),
    ] {
        let config = format!(
            "resolvers r\n nameserver n 127.0.0.1:53\ndefaults\n mode http\nfrontend f\n \
             http-request {action} hdr(host)\n"
        );
        let (_, status, messages) = load(&config);
        assert_eq!(
            !status.contains(ErrorCode::FATAL),
            accepted,
            "{action}: {messages:?}"
        );
    }
}

/// `peers` sections are read by the host `host`, the default local peer.
#[test]
fn peers_sections_are_kept_for_the_local_peer_only() {
    let parser = accepted(
        "peers mine\n bind 127.0.0.1:1000\n server host\n server o 127.0.0.1:1001\n \
         table t type ip size 1k\n\
         peers theirs\n peer o 127.0.0.1:1001\n table t type ip size 1k\n",
    );
    let peers = &parser.sections.peers;
    let kept: Vec<_> = peers.list.iter().map(|p| p.name.clone()).collect();
    assert_eq!(kept, [b"mine".to_vec()]);
    // The tables of a removed section stay.
    let tables: Vec<_> = peers.tables.iter().map(|t| t.name.clone()).collect();
    assert_eq!(tables, [b"mine/t".to_vec(), b"theirs/t".to_vec()]);
    // The local `server` line has the address of the `bind` line.
    let local = peers.list[0].local.map(|at| &peers.list[0].peers[at]);
    let port = local.and_then(|p| p.address.as_ref()).map(|a| a.port);
    assert_eq!(port, Some(1000));
}

#[test]
fn one_listener_per_peers_section() {
    for (lines, expected) in [
        (
            " bind 127.0.0.1:1-2\n",
            "Only one listener per \"peers\" section is authorized.",
        ),
        // What was read before a bad address stays.
        (
            " bind 127.0.0.1:1,bad\n bind 127.0.0.1:2\n",
            "another is already configured at [t.cfg:3].",
        ),
        (
            " peer host 127.0.0.1:1\n bind 127.0.0.1:2\n",
            "mixing \"peer\" and \"bind\" line is forbidden",
        ),
    ] {
        let messages = load(&format!("global\npeers p\n{lines}")).2;
        assert!(
            messages.iter().any(|m| m.contains(expected)),
            "{lines}: {messages:?}"
        );
    }
}
