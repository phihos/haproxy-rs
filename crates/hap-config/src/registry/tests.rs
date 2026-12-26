//! What `-dK` lists and what the parsers take: every keyword listed is parsed and served, and every one left out
//! for being unserved is so.

use super::*;
use crate::diag::ErrorCode;
use crate::proxy::tests::load;

/// The arguments with which a rule of the action `name` is accepted.
fn rule(name: &str) -> &'static str {
    match name {
        "add-acl" => "add-acl(f) %[src]",
        "del-acl" => "del-acl(f) %[src]",
        "del-map" => "del-map(f) %[src]",
        "set-map" => "set-map(f) %[src] x",
        "add-header" | "set-header" => "X-A b",
        "early-hint" => "Link </a>",
        "add-headers-bin" | "set-headers-bin" => "str(x)",
        "attach-srv" => "b/s",
        "auth" | "allow" | "deny" | "reject" | "tarpit" | "silent-drop" | "return" => "",
        "capture" => "src id 0",
        "del-header" => "X-A",
        "del-headers-bin" => "str(x)",
        "cache-store" | "cache-use" => "c",
        "disable-l7-retry" | "do-log" | "wait-for-handshake" => "",
        "do-ocsp-request" => "status-var txn.a",
        "do-resolve" => "do-resolve(txn.ip,r) str(x)",
        "normalize-uri" => "path-merge-slashes",
        "pause" | "set-timeout" if name == "pause" => "1s",
        "set-timeout" => "server 1s",
        "redirect" => "location /x",
        "replace-header" | "replace-value" => "X-A a b",
        "replace-path" | "replace-pathq" | "replace-uri" => "a b",
        "sc-add-gpc" => "sc-add-gpc(0,0) 1",
        "sc-inc-gpc" => "sc-inc-gpc(0,0)",
        "sc-inc-gpc0" => "sc-inc-gpc0(0)",
        "sc-inc-gpc1" => "sc-inc-gpc1(0)",
        "sc-set-gpt" => "sc-set-gpt(0,0) 1",
        "sc-set-gpt0" => "sc-set-gpt0(0) 1",
        "send-spoe-group" => "e g",
        "set-bandwidth-limit" => "l",
        "set-bc-mark" | "set-fc-mark" | "set-mark" => "1",
        "set-bc-tos" | "set-fc-tos" | "set-tos" => "1",
        "set-dst" | "set-src" => "str(127.0.0.1)",
        "set-dst-port" | "set-src-port" => "int(1)",
        "set-log-level" => "silent",
        "set-method" | "set-path" | "set-pathq" | "set-query" | "set-uri" => "x",
        "set-nice" => "1",
        "set-priority-class" | "set-priority-offset" => "int(1)",
        "set-retries" => "int(1)",
        "set-status" => "200",
        "set-var" => "set-var(txn.a) str(x)",
        "set-var-fmt" => "set-var-fmt(txn.a) x",
        "unset-var" => "unset-var(txn.a)",
        // The one file of the test's system.
        "set-vars-from-map" => "set-vars-from-map(txn,/etc/ha/page)",
        "strict-mode" => "on",
        "switch-mode" => "http",
        "track-sc" => "track-sc0 src table t",
        "wait-for-body" => "time 1s",
        _ => "",
    }
}

/// The rule line of `name`: actions with arguments in their own word write them there.
fn line(prefix: &str, name: &str) -> String {
    let args = rule(name);
    if args.starts_with(name) && args[name.len()..].starts_with(['(', '0'].as_slice()) {
        format!("{prefix} {args}")
    } else {
        format!("{prefix} {name} {args}")
    }
}

/// Whether the rule is noted as not served.
fn unserved(prefix: &str, name: &str) -> bool {
    let rule = line(prefix, name);
    let config = format!(
        "global\n expose-experimental-directives\n\
         defaults\n mode http\n timeout client 1s\n timeout server 1s\n timeout connect 1s\n\
         cache c\n total-max-size 1\n\
         resolvers r\n nameserver n 127.0.0.1:53\n\
         backend t\n stick-table type ip size 1\n\
         backend b\n server s 127.0.0.1:1\n\
         listen l\n bind :80\n filter bwlim-out l default-limit 1m default-period 1s\n\
         declare capture request len 8\n declare capture response len 8\n\
         {rule}\n"
    );
    let (parser, status, messages) = load(&config);
    let noted = parser.unserved.settings();
    let noted = noted
        .iter()
        .any(|s| s.keyword.starts_with(prefix.as_bytes()));
    // A rule which is refused says nothing about who serves it. An SPOE engine would need a file.
    let engine = messages
        .iter()
        .any(|m| m.contains("unable to find SPOE engine"));
    assert!(
        noted || engine || !status.contains(ErrorCode::FATAL),
        "{rule}: {messages:?}"
    );
    noted
}

#[test]
fn listed_actions_are_served() {
    let mut wrong = Vec::new();
    for set in ACTION_SETS {
        for &entry in set.all {
            let name = entry.strip_suffix('*').unwrap_or(entry);
            // The services of scripts are served, which take a script to load.
            if name == "use-service" {
                continue;
            }
            let listed = !set.unserved.contains(&name);
            if listed == unserved(set.prefix, name) {
                wrong.push((set.prefix, name));
            }
        }
    }
    assert!(wrong.is_empty(), "listed or left out wrongly: {wrong:?}");
}

/// What a parse noted as not served, with the messages.
fn noted(config: &str) -> (Vec<String>, Vec<String>) {
    let (parser, _, messages) = load(config);
    let settings = parser.unserved.settings().iter();
    let noted = settings.map(|s| String::from_utf8_lossy(&s.keyword).into_owned());
    (noted.collect(), messages)
}

fn lines(heading: &str) -> Vec<String> {
    let lists = configuration_keywords(None);
    let list = lists.into_iter().find(|l| l.heading == heading);
    list.map(|l| l.names).unwrap_or_default()
}

/// The keywords of `global` which no table holds apart from the one asked are those the parser knows.
#[test]
fn listed_keywords_are_known() {
    for (section, names) in [("global", lines("global")), ("listen", lines("listen"))] {
        let opening = if section == "global" {
            "global"
        } else {
            "listen l"
        };
        for line in names.iter().filter(|l| !l.contains(' ')) {
            let config = format!("{opening}\n {line} x x x\n");
            let messages = noted(&config).1;
            let unknown = messages
                .iter()
                .any(|m| m.contains(&format!("unknown keyword '{line}'")));
            assert!(!unknown, "{section} {line}: {messages:?}");
        }
    }
}

#[test]
fn crt_list_and_bind_keywords_are_known() {
    for (name, _) in bind::listed(true)
        .chain(bind::listed(false))
        .chain(bind::listed_brackets())
    {
        assert!(bind::find_option(name.as_bytes()).is_ok(), "{name}");
    }
}

#[test]
fn keywords_left_out_are_noted() {
    let proxy =
        "defaults\n mode http\n timeout client 1s\n timeout server 1s\n timeout connect 1s\n";
    for line in [
        "server-state-file f",
        "stats-file f",
        "shm-stats-file f",
        "setcap cap_net_raw",
        "tune.quic.interop fe",
    ] {
        let config = format!("global\n expose-experimental-directives\n {line}\n");
        let noted = noted(&config).0;
        assert!(!noted.is_empty(), "{line}");
        let name = line.split(' ').next().unwrap_or_default();
        assert!(!lines("global").iter().any(|l| l == name), "{name}");
    }
    let server = |option: &str| format!("{proxy}backend b\n server s 127.0.0.1:1 {option}\n");
    for option in [
        "source 127.0.0.1",
        "tfo",
        "cc reno",
        "tcp-md5sig x",
        "tcp-ut 1s",
    ] {
        assert!(!noted(&server(option)).0.is_empty(), "{option}");
    }
    let bind = |option: &str| format!("{proxy}frontend f\n bind :80 {option}\n");
    for option in [
        "cc reno",
        "nice 1",
        "tcp-md5sig x",
        "tcp-ss 1",
        "idle-ping 1s",
    ] {
        assert!(!noted(&bind(option)).0.is_empty(), "{option}");
    }
    for &name in proxy::keywords::UNSERVED {
        let line = match name {
            "source" => "source 127.0.0.1",
            "quic-initial" => "quic-initial reject",
            _ => panic!("a line for {name}"),
        };
        let config = format!("{proxy}listen l\n bind quic4@:443 ssl\n bind :80\n {line}\n");
        let (noted, messages) = noted(&config);
        assert!(
            noted.iter().any(|n| n.starts_with(name)),
            "{name}: {messages:?}"
        );
    }
    let option = |name: &str| format!("{proxy}listen l\n bind :80\n option {name}\n");
    let listed = lines("listen");
    for (table, name) in proxy::options::all_names().enumerate() {
        let shown = listed
            .iter()
            .any(|l| l.starts_with(&format!("option {name} [")));
        let (noted, messages) = noted(&option(name));
        assert_eq!(shown, noted.is_empty(), "{table} {name}: {messages:?}");
    }
}
