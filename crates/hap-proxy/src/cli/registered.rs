//! Where C registers its commands, which a dump names of a thread caught in
//! one (`ctx registered at file:line`). C: the `INITCALL1` of each
//! `cli_kw_list`.

/// The file and line of a list, and the words of its commands.
pub(crate) const REGISTERED: &[(&str, &[&str])] = &[
    (
        "acme.c:3764",
        &["acme renew", "acme status", "acme challenge_ready"],
    ),
    (
        "activity.c:1878",
        &[
            "set profiling",
            "show activity",
            "show profiling",
            "show tasks",
        ],
    ),
    ("cache.c:4006", &["show cache"]),
    (
        "cli.c:4722",
        &[
            "help",
            "echo",
            "prompt",
            "quit",
            "_getsocks",
            "expert-mode",
            "experimental-mode",
            "mcli-debug-mode",
            "set anon on",
            "set anon off",
            "set anon global-key",
            "set maxconn global",
            "set rate-limit",
            "set severity-output",
            "set timeout",
            "show anon",
            "show env",
            "show cli sockets",
            "show cli level",
            "show fd",
            "show version",
            "operator",
            "user",
            "wait",
            "kill",
            "_send_status",
        ],
    ),
    (
        "debug.c:3316",
        &[
            "debug counters",
            "debug dev abort",
            "debug dev bug",
            "debug dev check",
            "debug dev close",
            "debug dev deadlock",
            "debug dev delay",
            "debug dev delay-inj",
            "debug dev exec",
            "debug dev fd",
            "debug dev exit",
            "debug dev hash",
            "debug dev hex",
            "debug dev log",
            "debug dev loop",
            "debug dev memstats",
            "debug dev panic",
            "debug dev sched",
            "debug dev stream",
            "debug dev sym",
            "debug dev task",
            "debug dev tkill",
            "debug dev trace",
            "debug dev warn",
            "debug dev write",
        ],
    ),
    (
        "ech.c:631",
        &["show ssl ech", "add ssl ech", "set ssl ech", "del ssl ech"],
    ),
    ("errors.c:453", &["show startup-logs"]),
    (
        "filters.c:3906",
        &[
            "show filter classes",
            "show filter instance",
            "show filter instances",
        ],
    ),
    (
        "http.c:2253",
        &["show http-hardening", "set http-hardening"],
    ),
    ("httpclient_cli.c:272", &["httpclient"]),
    (
        "map.c:1232",
        &[
            "add acl",
            "clear acl",
            "commit acl",
            "del acl",
            "get acl",
            "prepare acl",
            "show acl",
            "add map",
            "clear map",
            "commit map",
            "del map",
            "get map",
            "prepare map",
            "set map",
            "show map",
        ],
    ),
    (
        "mworker.c:1437",
        &[
            "@<relative pid>",
            "@!<pid>",
            "@master",
            "show proc",
            "reload",
            "hard-reload",
            "_loadstatus",
        ],
    ),
    ("peers.c:4607", &["show peers"]),
    ("pool.c:1719", &["show pools"]),
    (
        "proxy.c:5982",
        &[
            "add backend",
            "del backend",
            "disable frontend",
            "enable frontend",
            "publish backend",
            "purge backend",
            "set maxconn frontend",
            "show default-server",
            "show defaults",
            "show servers conn",
            "show servers state",
            "show backend",
            "shutdown frontend",
            "set dynamic-cookie-key backend",
            "unpublish backend",
            "enable dynamic-cookie backend",
            "disable dynamic-cookie backend",
            "show errors",
        ],
    ),
    ("quic_cli.c:596", &["show quic"]),
    ("resolvers.c:3311", &["show resolvers"]),
    (
        "server.c:7511",
        &[
            "disable agent",
            "disable health",
            "disable server",
            "enable agent",
            "enable health",
            "enable server",
            "set maxconn server",
            "set server",
            "get weight",
            "set weight",
            "add server",
            "del server",
            "purge server",
            "purge all servers",
        ],
    ),
    ("sink.c:1527", &["show events"]),
    (
        "ssl_ckch.c:5014",
        &[
            "show ssl sni",
            "new ssl cert",
            "set ssl cert",
            "commit ssl cert",
            "abort ssl cert",
            "del ssl cert",
            "show ssl cert",
            "dump ssl cert",
            "add ssl jwt",
            "del ssl jwt",
            "show ssl jwt",
            "new ssl ca-file",
            "add ssl ca-file",
            "set ssl ca-file",
            "commit ssl ca-file",
            "abort ssl ca-file",
            "del ssl ca-file",
            "show ssl ca-file",
            "new ssl crl-file",
            "set ssl crl-file",
            "commit ssl crl-file",
            "abort ssl crl-file",
            "del ssl crl-file",
            "show ssl crl-file",
        ],
    ),
    (
        "ssl_crtlist.c:1664",
        &["add ssl crt-list", "del ssl crt-list", "show ssl crt-list"],
    ),
    (
        "ssl_ocsp.c:2825",
        &[
            "set ssl ocsp-response",
            "show ssl ocsp-response",
            "show ssl ocsp-updates",
            "update ssl ocsp-response",
        ],
    ),
    (
        "ssl_sock.c:8967",
        &["show tls-keys", "set ssl tls-key", "show ssl providers"],
    ),
    (
        "stats.c:1390",
        &[
            "clear counters",
            "show info",
            "show stat",
            "show schema json",
            "dump stats-file",
        ],
    ),
    (
        "stick_table.c:6084",
        &["clear table", "set table", "show table"],
    ),
    (
        "stream.c:4635",
        &["show sess", "shutdown session", "shutdown sessions server"],
    ),
    ("trace.c:1357", &["trace", "show trace"]),
    ("vars.c:2129", &["get var", "set var"]),
];

/// The place in [`REGISTERED`] of the list which has the command of `words`.
pub(crate) fn list_of(words: &[&str]) -> Option<usize> {
    let name = words.join(" ");
    REGISTERED
        .iter()
        .position(|(_, commands)| commands.contains(&name.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_of_other_files() {
        let place = |words: &[&str]| list_of(words).map(|at| REGISTERED[at].0);
        assert_eq!(place(&["show", "activity"]), Some("activity.c:1878"));
        assert_eq!(place(&["debug", "dev", "loop"]), Some("debug.c:3316"));
    }
}
