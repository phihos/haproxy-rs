//! The order in which C registers its commands (`cli_keywords`). Of commands
//! which look equally like an unknown one, the earlier registered are proposed.

#[rustfmt::skip]
const REGISTERED: &[&str] = &[
    "show tls-keys", "set ssl tls-key", "show ssl providers", "show ssl sni", "new ssl cert",
    "set ssl cert", "commit ssl cert", "abort ssl cert", "del ssl cert", "show ssl cert",
    "dump ssl cert", "add ssl jwt", "del ssl jwt", "show ssl jwt", "new ssl ca-file",
    "add ssl ca-file", "set ssl ca-file", "commit ssl ca-file", "abort ssl ca-file",
    "del ssl ca-file", "show ssl ca-file", "new ssl crl-file", "set ssl crl-file",
    "commit ssl crl-file", "abort ssl crl-file", "del ssl crl-file", "show ssl crl-file",
    "set ssl ocsp-response", "show ssl ocsp-response", "show ssl ocsp-updates",
    "update ssl ocsp-response", "add ssl crt-list", "del ssl crt-list", "show ssl crt-list",
    "acme renew", "acme status", "acme challenge_ready", "show quic", "disable agent",
    "disable health", "disable server", "enable agent", "enable health", "enable server",
    "set maxconn server", "set server", "get weight", "set weight", "add server", "del server",
    "purge server", "purge all servers", "show sess", "shutdown session",
    "shutdown sessions server", "clear table", "set table", "show table", "set profiling",
    "show activity", "show profiling", "show tasks", "show peers", "help", "echo", "prompt",
    "quit", "_getsocks", "expert-mode", "experimental-mode", "mcli-debug-mode", "set anon on",
    "set anon off", "set anon global-key", "set maxconn global", "set rate-limit",
    "set severity-output", "set timeout", "show anon", "show env", "show cli sockets",
    "show cli level", "show fd", "show version", "operator", "user", "wait", "kill",
    "_send_status", "show resolvers", "add backend", "del backend", "disable frontend",
    "enable frontend", "publish backend", "purge backend", "set maxconn frontend",
    "show default-server", "show defaults", "show servers conn", "show servers state",
    "show backend", "shutdown frontend", "set dynamic-cookie-key backend", "unpublish backend",
    "enable dynamic-cookie backend", "disable dynamic-cookie backend", "show errors", "show cache",
    "debug counters", "debug dev abort", "debug dev bug", "debug dev check", "debug dev close",
    "debug dev deadlock", "debug dev delay", "debug dev fd", "debug dev exit", "debug dev hash",
    "debug dev hex", "debug dev log", "debug dev loop", "debug dev panic", "debug dev sched",
    "debug dev stream", "debug dev sym", "debug dev task", "debug dev tkill", "debug dev warn",
    "debug dev write", "show dev", "show libs", "show threads", "get var", "set var", "show pools",
    "clear counters", "show info", "show stat", "show schema json", "dump stats-file",
    "show filter classes", "show filter instance", "show filter instances", "show events",
    "add acl", "clear acl", "commit acl", "del acl", "get acl", "prepare acl", "show acl",
    "add map", "clear map", "commit map", "del map", "get map", "prepare map", "set map",
    "show map", "@<relative pid>", "@!<pid>", "@master", "show proc", "reload", "hard-reload",
    "_loadstatus", "show http-hardening", "set http-hardening", "show startup-logs", "httpclient",
    "trace", "show trace",
];

/// The place of the command named by `words` in C's list; those of scripts,
/// which are not in it, come after all.
pub(super) fn rank(words: &[&[u8]]) -> usize {
    let name = words.join(&b' ');
    let found = REGISTERED.iter().position(|r| r.as_bytes() == name);
    found.unwrap_or(REGISTERED.len())
}
