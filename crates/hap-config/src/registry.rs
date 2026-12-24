//! The keyword tables. Each module declares its own; they are collected here.

use crate::global;
use crate::parse::Section;
use crate::proxy;

/// Sections a configuration may contain, in C's registration order.
pub fn sections() -> &'static [Section] {
    const SECTIONS: &[Section] = &[
        proxy::LISTEN,
        proxy::FRONTEND,
        proxy::BACKEND,
        proxy::DEFAULTS,
        global::SECTION,
    ];
    SECTIONS
}

/// The names of all sections of the reference, which it also suggests.
pub const SECTION_NAMES: &[&str] = &[
    "listen",
    "frontend",
    "backend",
    "defaults",
    "global",
    "userlist",
    "mailers",
    "namespace_list",
    "traces",
    "cache",
    "fcgi-app",
    "spoe-agent",
    "spoe-group",
    "spoe-message",
    "log-forward",
    "log-profile",
    "loggers",
    "resolvers",
    "http-hardening",
    "http-errors",
    "ring",
    "healthcheck",
    "crt-store",
    "acme",
    "peers",
];

/// A section of the `-dKcfg` output.
pub struct KeywordList {
    pub heading: &'static str,
    pub names: Vec<&'static str>,
}

/// Configuration keywords as `-dK` lists them.
pub fn configuration_keywords() -> Vec<KeywordList> {
    [
        "global",
        "listen",
        "userlist",
        "peers",
        "crt-list",
        "crt-store",
        "traces",
        "acme",
        "http-hardening",
    ]
    .into_iter()
    .map(|heading| {
        let mut names: Vec<&str> = match heading {
            "global" => global::KEYWORDS.iter().map(|k| k.name).collect(),
            "listen" => proxy::keyword_names().collect(),
            _ => Vec::new(),
        };
        names.sort_unstable();
        KeywordList { heading, names }
    })
    .collect()
}
