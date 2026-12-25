//! The keyword tables. Each module declares its own; they are collected here.

use std::borrow::Cow;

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
        sections::resolvers::SECTION,
        sections::peers::SECTION,
        sections::namespaces::SECTION,
        sections::traces::SECTION,
        sections::hardening::SECTION,
        sections::http_errors::SECTION,
        sections::healthcheck::SECTION,
        sections::cache::SECTION,
        sections::acme::SECTION,
        sections::fcgi_app::SECTION,
        sections::log_forward::SECTION,
        sections::log_profile::SECTION,
        sections::loggers::SECTION,
        sections::ring::SECTION,
        sections::crt_store::SECTION,
    ];
    SECTIONS
}

/// A section of the `-dKcfg` output.
pub struct KeywordList {
    pub heading: &'static str,
    pub names: Vec<Cow<'static, str>>,
}

fn borrowed(names: impl Iterator<Item = &'static str>) -> Vec<Cow<'static, str>> {
    names.map(Cow::Borrowed).collect()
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
        let mut names: Vec<Cow<'static, str>> = match heading {
            "global" => borrowed(global::KEYWORDS.iter().map(|k| k.name)),
            "listen" => borrowed(proxy::keyword_names()),
            "userlist" => borrowed(sections::userlist::KEYWORDS.iter().copied()),
            "traces" => borrowed(sections::traces::KEYWORDS.iter().copied()),
            "http-hardening" => sections::hardening::keyword_names()
                .map(Cow::Owned)
                .collect(),
            "crt-store" => borrowed(sections::crt_store::KEYWORDS.iter().copied()),
            _ => Vec::new(),
        };
        // C prints the hardening table as it is.
        if heading != "http-hardening" {
            names.sort_unstable();
        }
        KeywordList { heading, names }
    })
    .collect()
}
