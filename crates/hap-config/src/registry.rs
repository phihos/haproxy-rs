//! The keyword tables. Each module declares its own; they are collected here.

use crate::global;
use crate::parse::Section;
use crate::proxy;
use crate::sections;

/// Sections a configuration may contain, in C's registration order.
pub fn sections() -> &'static [Section] {
    const SECTIONS: &[Section] = &[
        proxy::LISTEN,
        proxy::FRONTEND,
        proxy::BACKEND,
        proxy::DEFAULTS,
        global::SECTION,
        sections::userlist::SECTION,
        sections::mailers::SECTION,
        sections::namespaces::SECTION,
        sections::traces::SECTION,
        sections::hardening::SECTION,
    ];
    SECTIONS
}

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
            "userlist" => sections::userlist::KEYWORDS.to_vec(),
            "traces" => sections::traces::KEYWORDS.to_vec(),
            "http-hardening" => sections::hardening::keyword_names().collect(),
            _ => Vec::new(),
        };
        names.sort_unstable();
        KeywordList { heading, names }
    })
    .collect()
}
