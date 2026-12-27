//! The `stats` keywords of proxy sections: the statistics page, who may see it
//! and who may change servers on it.
//! C: cfgparse-listen.c: proxy_parse_stats(), uri_auth.c

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::diag::Diagnostics;
use bitflags::bitflags;
use hap_core::msg;
use hap_core::units::{TimeError, TimeUnit, parse_time};
use hap_sample::acl::Condition;
use hap_sample::expr::ArgContext;
use hap_sample::place::val;

use super::Caps;
use super::keywords::{Failure, Line, Outcome, Table, alert};
use super::sample::with_env;
use super::switching::warn_conflicts;
use super::{HttpRule, http_rules};

pub(super) const KEYWORDS: Table = &[("stats", stats)];

/// The page without `stats uri` (`STATS_DEFAULT_URI`).
pub const DEFAULT_URI: &[u8] = b"/haproxy?stats";
/// The name under which rules of the proxy may name the accounts of `stats
/// auth`, before a `userlist` section of that name.
pub const STATS_USERLIST: &[u8] = b".internal-stats-userlist";

/// The realm of an `auth` which names none (`STATS_DEFAULT_REALM`).
pub const DEFAULT_REALM: &[u8] = b"HAProxy Statistics";

bitflags! {
    /// What the page shows beyond the counters.
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
    pub struct Show: u8 {
        const VERSION = 1;
        const NODE = 2;
        const DESCRIPTION = 4;
        const LEGENDS = 8;
        const MODULES = 16;
    }
}

/// The settings of a statistics page (`struct uri_auth`), which proxies of one
/// `defaults` section share.
#[derive(Debug)]
pub struct StatsPage {
    /// What the path, or the whole target, has to start with.
    pub uri: Vec<u8>,
    pub realm: Option<Vec<u8>>,
    /// The name of `show-node`, without which it is the process's.
    pub node: Option<Vec<u8>>,
    /// The text of `show-desc`, without which it is the process's.
    pub description: Option<Vec<u8>>,
    /// Seconds after which a browser asks again, 0 for never.
    pub refresh: u32,
    pub show: Show,
    /// The proxies which are shown, all if empty. `.` is the one with the page.
    pub scope: Vec<Vec<u8>>,
    /// The accounts of `stats auth`: user and password. With any of them the
    /// page asks for one of them.
    pub users: Vec<(Vec<u8>, Vec<u8>)>,
    /// `stats http-request`
    pub rules: Vec<HttpRule>,
    /// `stats admin`: one which holds lets servers be changed.
    pub admin: Vec<Condition>,
    /// The accounts have become the rule which asks for them. A backend
    /// added at run time may find the page in use and unconverted.
    converted: AtomicBool,
}

impl Default for StatsPage {
    fn default() -> StatsPage {
        StatsPage {
            uri: DEFAULT_URI.to_vec(),
            realm: None,
            node: None,
            description: None,
            refresh: 0,
            show: Show::empty(),
            scope: Vec::new(),
            users: Vec::new(),
            rules: Vec::new(),
            admin: Vec::new(),
            converted: AtomicBool::new(false),
        }
    }
}

impl StatsPage {
    /// What `stats auth` stands for once everything has been read. `Err` if
    /// there are `stats http-request` rules as well.
    pub(super) fn convert(&self) -> Result<(), ()> {
        if !self.converted.load(Ordering::Relaxed)
            && !self.rules.is_empty()
            && (!self.users.is_empty() || self.realm.is_some())
        {
            return Err(());
        }
        if !self.users.is_empty() {
            self.converted.store(true, Ordering::Relaxed);
        }
        Ok(())
    }
}

/// The page of the proxy, made if it has none.
fn page<'p>(line: &'p mut Line) -> &'p mut StatsPage {
    let pages = &mut line.context.proxies.stats_pages;
    let at = *line.proxy.stats_index.get_or_insert_with(|| {
        pages.push(Arc::default());
        pages.len() - 1
    });
    // Only a configuration file has `stats` lines, and what is read from one
    // has not been given to any proxy yet.
    Arc::get_mut(&mut pages[at]).expect("no proxy has the page yet")
}

fn stats(line: &mut Line) -> Outcome {
    let proxy = &mut *line.proxy;
    // A section's own line starts from nothing, not from what `defaults` set.
    if !proxy.caps.contains(Caps::DEF) && proxy.stats_index == proxy.inherited_stats {
        proxy.stats_index = None;
    }
    let (word, value) = (line.statement.arg(1), line.statement.arg(2));
    let needs = |what: &str| match value {
        [] => Err(alert(&[what.as_bytes()])),
        _ => Ok(value.to_vec()),
    };
    match word {
        b"admin" => admin(line)?,
        b"uri" => page(line).uri = needs("'uri' needs an URI prefix.")?,
        b"realm" => page(line).realm = Some(needs("'realm' needs an realm name.")?),
        b"refresh" => {
            let seconds = refresh(line.context.diag, value)?;
            page(line).refresh = seconds;
        }
        b"http-request" => http_request(line)?,
        b"auth" => auth(line, &needs("'auth' needs a user:password account.")?),
        b"scope" => {
            let name = needs("'scope' needs a proxy name.")?;
            let scope = &mut page(line).scope;
            if !scope.contains(&name) {
                scope.push(name);
            }
        }
        b"enable" => {
            page(line);
        }
        b"hide-version" => {
            if let Some(at) = line.proxy.stats_index {
                // As in `page()`.
                let page = Arc::get_mut(&mut line.context.proxies.stats_pages[at]);
                page.expect("no proxy has the page yet")
                    .show
                    .remove(Show::VERSION);
            }
        }
        b"show-version" => page(line).show |= Show::VERSION,
        b"show-legends" => page(line).show |= Show::LEGENDS,
        b"show-modules" => page(line).show |= Show::MODULES,
        b"show-node" => show_node(line)?,
        b"show-desc" => show_description(line),
        _ => {
            let (what, named) = match word {
                [] => ("missing keyword in", line.statement.arg(0)),
                _ => ("unknown stats parameter", word),
            };
            return Err(alert(&[
                what.as_bytes(),
                b" '",
                named,
                b"', expects 'admin', 'uri', 'realm', 'auth', 'scope', 'enable', \
                  'hide-version', 'show-node', 'show-desc' , 'show-legends' or 'show-version'.",
            ]));
        }
    }
    Ok(())
}

fn refresh(diag: &mut Diagnostics, value: &[u8]) -> Result<u32, Failure> {
    let parsed = parse_time(value, TimeUnit::Seconds);
    parsed.value(|w| diag.warning(w)).map_err(|error| {
        let argument = |head: &str, tail: &str| {
            alert(&[
                head.as_bytes(),
                value,
                b"> to stats refresh interval",
                tail.as_bytes(),
            ])
        };
        match error {
            TimeError::Overflow => argument(
                "timer overflow in argument <",
                ", maximum value is 2147483647 s (~68 years).",
            ),
            TimeError::Underflow => argument(
                "timer underflow in argument <",
                ", minimum non-null value is 1 s.",
            ),
            TimeError::Invalid(at) => match value.get(at) {
                Some(character) => alert(&[
                    b"unexpected character '",
                    std::slice::from_ref(character),
                    b"' in argument to stats refresh interval.",
                ]),
                // The message of C ends where the end of the text stands.
                None => alert(&[b"unexpected character '"]),
            },
        }
    })
}

/// `stats auth <user>[:<password>]`
fn auth(line: &mut Line, account: &[u8]) {
    let colon = account.iter().position(|&c| c == b':');
    let (user, password) = match colon {
        Some(at) => (&account[..at], &account[at + 1..]),
        None => (account, &b""[..]),
    };
    if page(line).users.iter().any(|(name, _)| name == user) {
        let message = [b"uri auth: ignoring duplicated user '", user, b"'."].concat();
        line.context.diag.warning(message);
    } else {
        page(line).users.push((user.to_vec(), password.to_vec()));
    }
}

/// Where the conditions of the page are asked.
fn places(caps: Caps) -> u32 {
    let mut places = 0;
    if caps.contains(Caps::FE) {
        places |= val::FE_HRQ_HDR;
    }
    if caps.contains(Caps::BE) {
        places |= val::BE_HRQ_HDR;
    }
    places
}

/// `stats admin {if | unless} <condition>`
fn admin(line: &mut Line) -> Outcome {
    let (first, second) = (line.statement.arg(0), line.statement.arg(1));
    if line.proxy.caps.contains(Caps::DEF) {
        return Err(alert(&[
            b"'",
            first,
            b" ",
            second,
            b"' not allowed in 'defaults' section.",
        ]));
    }
    page(line);
    if !matches!(line.statement.arg(2), b"if" | b"unless") {
        return Err(alert(&[
            b"'",
            first,
            b" ",
            second,
            b"' requires either 'if' or 'unless' followed by a condition.",
        ]));
    }
    let words: Vec<&[u8]> = line.statement.args_from(2).collect();
    let condition = with_env(line.context, line.proxy, ArgContext::Acl, |env| {
        Condition::build(&words, env)
    })
    .map_err(|error| {
        alert(&[
            b"error detected while parsing a '",
            first,
            b" ",
            second,
            b"' rule : ",
            error.as_slice(),
            b".",
        ])
    })?;
    warn_conflicts(line.context, &condition, places(line.proxy.caps));
    page(line).admin.push(condition);
    Ok(())
}

/// `stats http-request <action> [...]`
fn http_request(line: &mut Line) -> Outcome {
    let first = line.statement.arg(0);
    if line.proxy.caps.contains(Caps::DEF) {
        return Err(alert(&[
            b"'",
            first,
            b"' not allowed in 'defaults' section.",
        ]));
    }
    if page(line)
        .rules
        .last()
        .is_some_and(|r| r.condition.is_none())
    {
        let message = msg!(
            "parsing [{}:{}]: previous '{}' action has no condition attached, further entries \
             are NOOP.",
            line.context.file,
            line.context.line,
            first
        );
        line.context.diag.warning(message);
    }
    let rule = http_rules::stats_rule(line.context, line.proxy, line.statement, DEFAULT_REALM)?;
    if let Some(condition) = &rule.condition {
        warn_conflicts(line.context, condition, places(line.proxy.caps));
    }
    page(line).rules.push(rule);
    Ok(())
}

/// `stats show-node [<name>]`
fn show_node(line: &mut Line) -> Outcome {
    let name = line.statement.arg(2);
    let allowed = |&c: &u8| c.is_ascii_alphanumeric() || b"_-.".contains(&c);
    if !name.iter().all(allowed) {
        return Err(alert(&[
            b"'",
            line.arg(0),
            b" ",
            line.arg(1),
            b"' invalid node name - should be a stringwith digits(0-9), letters(A-Z, a-z), \
              hyphen(-) or underscode(_).",
        ]));
    }
    let name = (!name.is_empty()).then(|| name.to_vec());
    let page = page(line);
    page.show |= Show::NODE;
    if name.is_some() {
        page.node = name;
    }
    Ok(())
}

/// `stats show-desc [<words>...]`
fn show_description(line: &mut Line) {
    let words: Vec<&[u8]> = line.statement.args_from(2).collect();
    let text = (!words.is_empty()).then(|| words.join(&b' '));
    if text.is_none() && line.context.global.description.is_none() {
        let message = msg!(
            "parsing [{}:{}]: '{}' requires a parameter or 'desc' to be set in the global \
             section.",
            line.context.file,
            line.context.line,
            line.statement.arg(1)
        );
        line.context.diag.warning(message);
        return;
    }
    let page = page(line);
    page.show |= Show::DESCRIPTION;
    if text.is_some() {
        page.description = text;
    }
}

#[cfg(test)]
mod tests {
    use super::Show;
    use crate::proxy::tests::{accepted, messages};

    const BASE: &str = "defaults d\n mode http\n timeout connect 1s\n timeout client 1s\n \
                        timeout server 1s\n stats uri /a\n stats auth u:p\n";

    #[test]
    fn a_section_of_its_own_starts_from_nothing() {
        let proxies = accepted(&format!(
            "{BASE}listen kept\n bind :1\nlisten replaced\n bind :2\n stats show-legends\n"
        ));
        let kept = proxies.list[0].stats.as_ref().expect("inherited");
        assert_eq!(kept.uri, b"/a");
        assert_eq!(kept.users, [(b"u".to_vec(), b"p".to_vec())]);
        let replaced = proxies.list[1].stats.as_ref().expect("its own");
        assert_eq!(replaced.uri, b"/haproxy?stats");
        assert_eq!(replaced.show, Show::LEGENDS);
        assert!(replaced.users.is_empty());
    }

    #[test]
    fn defaults_which_follow_others_change_the_page_they_share() {
        let proxies = accepted(&format!(
            "{BASE}defaults e from d\n stats realm r\nlisten l from d\n bind :1\n"
        ));
        let page = proxies.list[0].stats.as_ref().expect("page");
        assert_eq!(page.realm.as_deref(), Some(&b"r"[..]));
    }

    #[test]
    fn accounts_and_rules_exclude_each_other() {
        let text = messages(&format!(
            "{BASE}listen l\n bind :1\n stats auth a:b\n stats http-request allow\n"
        ));
        assert_eq!(
            text,
            ["proxy 'l': stats 'auth'/'realm' and 'http-request' can't be used at the same time."]
        );
    }
}
