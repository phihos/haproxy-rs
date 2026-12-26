//! The keyword tables. Each module declares its own; they are collected here.

use crate::bind;
use crate::filters;
use crate::global;
use crate::parse::Section;
use crate::proxy::http_rules::names::{self as http, Names};
use crate::proxy::tcp_rules::names as tcp;
use crate::proxy::{self, Caps};
use crate::sections;
use hap_lua::api::{RuleKind, States};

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
    pub names: Vec<String>,
}

/// The actions of one rule keyword, as `-dK` lists them.
struct ActionSet {
    prefix: &'static str,
    all: Names,
    /// Read as C reads them, but nothing starts with them.
    unserved: &'static [&'static str],
    lua: Option<RuleKind>,
}

const ACTION_SETS: &[ActionSet] = &[
    ActionSet {
        prefix: "tcp-request connection",
        all: tcp::CONNECTION,
        unserved: &[],
        lua: None,
    },
    ActionSet {
        prefix: "tcp-request session",
        all: tcp::SESSION,
        unserved: &[],
        lua: None,
    },
    ActionSet {
        prefix: "tcp-request content",
        all: tcp::CONTENT,
        unserved: &[],
        lua: Some(RuleKind::TcpRequest),
    },
    ActionSet {
        prefix: "tcp-response content",
        all: tcp::RESPONSE,
        unserved: &[],
        lua: Some(RuleKind::TcpResponse),
    },
    ActionSet {
        prefix: "http-request",
        all: http::REQUEST,
        unserved: &[],
        lua: Some(RuleKind::HttpRequest),
    },
    ActionSet {
        prefix: "http-response",
        all: http::RESPONSE,
        unserved: &[],
        lua: Some(RuleKind::HttpResponse),
    },
    ActionSet {
        prefix: "http-after-response",
        all: http::AFTER_RESPONSE,
        unserved: &[],
        lua: Some(RuleKind::HttpAfterResponse),
    },
];

fn sorted(mut names: Vec<String>) -> Vec<String> {
    names.sort_unstable();
    names.dedup();
    names
}

fn owned<'a>(names: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    sorted(names.into_iter().map(str::to_string).collect())
}

/// Each name after `prefix`, with the number of words it takes if it takes any, in the order of the names.
fn with_values(prefix: &str, names: impl Iterator<Item = (&'static str, isize)>) -> Vec<String> {
    let mut names: Vec<_> = names.collect();
    names.sort_unstable_by_key(|&(name, _)| name);
    let line = |(name, values)| match values {
        0 => format!("{prefix}{name}"),
        _ => format!("{prefix}{name} +{values}"),
    };
    names.into_iter().map(line).collect()
}

fn global() -> Vec<String> {
    owned(global::keywords().filter(|k| !k.unserved).map(|k| k.name))
}

/// What may follow `option`, with what can use it (`cfg_opts`, `cfg_opts2`).
fn options() -> Vec<String> {
    let mut options: Vec<_> = proxy::options::listed().collect();
    options.sort_unstable_by_key(|&(name, ..)| name);
    let line = |(name, caps, http): (&str, Caps, bool)| {
        let mut line = format!("option {name} [ ");
        for (has, what) in [
            (caps.contains(Caps::FE), "FE "),
            (caps.contains(Caps::BE), "BE "),
            (http, "HTTP "),
        ] {
            if has {
                line.push_str(what);
            }
        }
        line.push(']');
        line
    };
    options.into_iter().map(line).collect()
}

/// The actions of a rule keyword, those of the scripts among them (`dump_act_rules`).
fn actions(set: &ActionSet, lua: Option<&States>) -> Vec<String> {
    let mut names: Vec<(String, &str)> = set
        .all
        .iter()
        .map(|&entry| match entry.strip_suffix('*') {
            Some(name) => (name.to_string(), "*"),
            None => (entry.to_string(), ""),
        })
        .filter(|(name, _)| !set.unserved.contains(&name.as_str()))
        .collect();
    if let (Some(states), Some(kind)) = (lua, set.lua) {
        for name in states.action_names(kind) {
            names.push((format!("lua.{}", String::from_utf8_lossy(&name)), ""));
        }
    }
    names.sort_unstable();
    names
        .into_iter()
        .map(|(name, mark)| format!("{} {name}{mark}", set.prefix))
        .collect()
}

/// The `listen` section: its keywords, then what follows the ones which take options and actions.
fn listen(lua: Option<&States>) -> Vec<String> {
    let mut names = owned(proxy::keyword_names());
    names.extend(with_values("bind <addr> ", bind::listed(false)));
    // C does not say `ssl ssl`.
    let tls = bind::listed(true).filter(|&(name, _)| name != "ssl");
    names.extend(with_values("bind <addr> ssl ", tls));
    let servers = proxy::server::listed_options();
    names.extend(with_values("server <name> <addr> ", servers));
    names.extend(options());
    for set in ACTION_SETS {
        names.extend(actions(set, lua));
    }
    names
}

/// Configuration keywords as `-dK` lists them.
pub fn configuration_keywords(lua: Option<&States>) -> Vec<KeywordList> {
    let list = |heading, names| KeywordList { heading, names };
    vec![
        list("global", global()),
        list("listen", listen(lua)),
        list(
            "userlist",
            owned(sections::userlist::KEYWORDS.iter().copied()),
        ),
        list("peers", Vec::new()),
        list("crt-list", with_values("", bind::listed_brackets())),
        list("crt-store", owned(sections::crt_store::KEYWORDS)),
        list("traces", owned(sections::traces::KEYWORDS.iter().copied())),
        // Nothing starts with an `acme` section.
        list("acme", Vec::new()),
        // C prints this table as it is.
        list(
            "http-hardening",
            sections::hardening::keyword_names().collect(),
        ),
    ]
}

/// The names `filter` takes, with their scopes, as C orders them (`flt_dump_kws`).
pub fn filter_keywords(lua: Option<&States>) -> Vec<(&'static str, String)> {
    let built_in = filters::FILTERS
        .iter()
        .map(|&(scope, name)| (scope, name.to_string()));
    let scripts = lua.map(States::filter_names).unwrap_or_default();
    let scripts = scripts
        .into_iter()
        .map(|name| ("HLUA", format!("lua.{}", String::from_utf8_lossy(&name))));
    let mut filters: Vec<_> = built_in.chain(scripts).collect();
    filters.sort_unstable_by(|a, b| a.1.cmp(&b.1));
    filters
}

/// The names `use-service` takes (`list_services`).
pub fn service_names(lua: Option<&States>) -> Vec<String> {
    let scripts = lua.map(States::service_names).unwrap_or_default();
    let lua_name = |name: Vec<u8>| format!("lua.{}", String::from_utf8_lossy(&name));
    let built_in = std::iter::once("prometheus-exporter".to_string());
    sorted(built_in.chain(scripts.into_iter().map(lua_name)).collect())
}

#[cfg(test)]
mod tests;
