//! Keeping connections to servers for later requests, and requests to the
//! server they were on.
//! C: cfgparse-listen.c: proxy_parse_cookie(), proxy_parse_persist(),
//! proxy_parse_be_opts(), proxy.c: proxy_parse_force_be_switch()

use hap_core::msg;
use std::net::IpAddr;

use bitflags::bitflags;
use hap_core::addr::Address;
use hap_core::hash::xxh64;
use hap_core::units::{TimeError, TimeUnit, parse_time};
use hap_sample::acl::Condition;
use hap_sample::place::val;

use super::keywords::{Failure, Line, Outcome, Table, alert};
use super::switching::{condition, conflict_message, warn_conflicts};
use super::{Caps, Mode, Proxy, Server};
use crate::diag::Diagnostics;

pub(super) const KEYWORDS: Table = &[
    ("cookie", cookie),
    ("dynamic-cookie-key", dynamic_cookie_key),
    ("force-be-switch", force_be_switch),
    ("force-persist", force_persist),
    ("http-reuse", http_reuse),
    ("ignore-persist", force_persist),
    ("persist", persist),
];

/// `http-reuse`: which requests may go over a connection another one opened.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Reuse {
    Never,
    #[default]
    Safe,
    Aggressive,
    Always,
}

bitflags! {
    /// How `cookie` uses the cookie (`PR_CK_*`).
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
    pub struct CookieFlags: u16 {
        const REWRITE = 1;
        const INDIRECT = 1 << 1;
        const INSERT = 1 << 2;
        const PREFIX = 1 << 3;
        const POSTONLY = 1 << 4;
        const NOCACHE = 1 << 5;
        const PRESERVE = 1 << 6;
        const HTTPONLY = 1 << 7;
        const SECURE = 1 << 8;
        const DYNAMIC = 1 << 9;
    }
}

/// `cookie`
#[derive(Debug, Default, Clone)]
pub struct Cookie {
    /// Empty without a line.
    pub name: Vec<u8>,
    pub flags: CookieFlags,
    /// Each `domain`, joined as the header wants them.
    pub domain: Option<Vec<u8>>,
    /// Each `attr`, those of earlier lines included.
    pub attributes: Option<Vec<u8>>,
    /// Seconds.
    pub max_idle: u32,
    pub max_life: u32,
}

/// What a rule with a condition decides about persistence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersistAction {
    Force,
    Ignore,
    /// `force-be-switch`: use the backend although it is not published.
    BackendSwitch,
}

#[derive(Debug, Clone)]
pub struct PersistRule {
    pub action: PersistAction,
    pub condition: Condition,
}

/// The settings that tie requests to connections and servers.
#[derive(Debug, Default, Clone)]
pub struct Persistence {
    pub reuse: Reuse,
    pub cookie: Cookie,
    /// `dynamic-cookie-key`
    pub dynamic_cookie_key: Option<Vec<u8>>,
    /// `persist rdp-cookie`
    pub rdp: bool,
    /// Its cookie, which only backends take over from their defaults.
    pub rdp_cookie: Vec<u8>,
    /// `force-persist`, `ignore-persist` and `force-be-switch`, in order.
    pub rules: Vec<PersistRule>,
}

impl Persistence {
    pub(super) fn inherit(&mut self, from: &Persistence, caps: Caps) {
        self.reuse = from.reuse;
        self.rdp = from.rdp;
        if caps.contains(Caps::BE) {
            self.cookie.clone_from(&from.cookie);
            self.dynamic_cookie_key.clone_from(&from.dynamic_cookie_key);
            self.rdp_cookie.clone_from(&from.rdp_cookie);
        }
    }
}

/// C: cfgparse-listen.c: proxy_parse_be_opts()
fn http_reuse(line: &mut Line) -> Outcome {
    line.warn_without(Caps::BE, "");
    line.at_most(1)?;
    let reuse = match line.arg(1) {
        b"never" => Reuse::Never,
        b"safe" => Reuse::Safe,
        b"aggressive" => Reuse::Aggressive,
        b"always" => Reuse::Always,
        _ => {
            return Err(alert(&[
                b"'",
                line.arg(0),
                b"' only supports 'never', 'safe', 'aggressive', 'always'.",
            ]));
        }
    };
    line.proxy.persistence.reuse = reuse;
    Ok(())
}

fn dynamic_cookie_key(line: &mut Line) -> Outcome {
    line.warn_without(Caps::BE, "");
    let (keyword, key) = (line.statement.arg(0), line.statement.arg(1));
    if key.is_empty() {
        return Err(alert(&[
            b"'",
            keyword,
            b"' expects <secret_key> as argument.",
        ]));
    }
    line.proxy.persistence.dynamic_cookie_key = Some(key.to_vec());
    Ok(())
}

fn persist(line: &mut Line) -> Outcome {
    line.at_most(1)?;
    let method = line.statement.arg(1);
    if method.is_empty() {
        return Err(alert(&[b"missing persist method."]));
    }
    let Some(rest) = method.strip_prefix(b"rdp-cookie") else {
        return Err(alert(&[b"unknown persist method."]));
    };
    line.proxy.persistence.rdp = true;
    let name = match rest.strip_prefix(b"(") {
        Some(name) => name
            .iter()
            .position(|&c| c == b')')
            .filter(|&end| end > 0)
            .map(|end| &name[..end]),
        None => rest.is_empty().then_some(&b"msts"[..]),
    };
    let Some(name) = name else {
        return Err(alert(&[
            b"persist rdp-cookie(name)' requires an rdp cookie name.",
        ]));
    };
    line.proxy.persistence.rdp_cookie = name.to_vec();
    Ok(())
}

/// `'<keyword>' <tail>`
fn refuse(line: &Line, tail: &str) -> Failure {
    alert(&[b"'", line.arg(0), b"' ", tail.as_bytes()])
}

fn not_in_defaults(line: &Line) -> Outcome {
    if line.proxy.caps.contains(Caps::DEF) {
        return Err(refuse(line, "not allowed in 'defaults' section."));
    }
    Ok(())
}

/// The condition from the word `if` or `unless` at 1 on.
fn rule_condition(line: &mut Line) -> Result<Condition, Result<Failure, Vec<u8>>> {
    if !matches!(line.arg(1), b"if" | b"unless") {
        return Err(Ok(refuse(
            line,
            "requires either 'if' or 'unless' followed by a condition.",
        )));
    }
    let words: Vec<&[u8]> = line.statement.args_from(1).collect();
    condition(line.context, line.proxy, &words).map_err(Err)
}

/// `force-persist` and `ignore-persist`
fn force_persist(line: &mut Line) -> Outcome {
    not_in_defaults(line)?;
    line.warn_without(Caps::BE, "");
    let condition = rule_condition(line).map_err(|error| {
        error.unwrap_or_else(|why| {
            alert(&[
                b"error detected while parsing a '",
                line.arg(0),
                b"' rule : ",
                why.as_slice(),
                b".",
            ])
        })
    })?;
    warn_conflicts(line.context, &condition, val::BE_REQ_CNT);
    let action = if line.arg(0) == b"force-persist" {
        PersistAction::Force
    } else {
        PersistAction::Ignore
    };
    line.proxy
        .persistence
        .rules
        .push(PersistRule { action, condition });
    Ok(())
}

fn force_be_switch(line: &mut Line) -> Outcome {
    not_in_defaults(line)?;
    if !line.proxy.caps.contains(Caps::FE) {
        return Err(refuse(
            line,
            "only available in frontend or listen section.",
        ));
    }
    let failed =
        |line: &Line, why: Vec<u8>| alert(&[b"'", line.arg(0), b"' : ", why.as_slice(), b"."]);
    let condition =
        rule_condition(line).map_err(|error| error.unwrap_or_else(|why| failed(line, why)))?;
    if let Some(why) = conflict_message(&condition, val::FE_REQ_CNT) {
        return Err(failed(line, why));
    }
    line.proxy.persistence.rules.push(PersistRule {
        action: PersistAction::BackendSwitch,
        condition,
    });
    Ok(())
}

/// The seconds of `maxidle` and `maxlife`.
fn seconds(diag: &mut Diagnostics, keyword: &[u8], value: &[u8]) -> Result<u32, Failure> {
    let parsed = parse_time(value, TimeUnit::Seconds);
    parsed
        .value(|w| diag.warning(w))
        .map_err(|error| match error {
            TimeError::Overflow => alert(&[
                b"timer overflow in argument <",
                value,
                b"> to <",
                keyword,
                b">, maximum value is 2147483647 s (~68 years).",
            ]),
            TimeError::Underflow => alert(&[
                b"timer underflow in argument <",
                value,
                b"> to <",
                keyword,
                b">, minimum non-null value is 1 s.",
            ]),
            TimeError::Invalid(at) => alert(&[
                b"unexpected character '",
                value.get(at..=at).unwrap_or_default(),
                b"' in argument to <",
                keyword,
                b">.",
            ]),
        })
}

/// C: cfgparse-listen.c: proxy_parse_cookie()
fn cookie(line: &mut Line) -> Outcome {
    line.warn_without(Caps::BE, "");
    let name = line.statement.arg(1);
    if name.is_empty() {
        return Err(alert(&[
            b"'",
            line.arg(0),
            b"' expects <cookie_name> as argument.",
        ]));
    }
    // All is forgotten but the attributes.
    let cookie = &mut line.proxy.persistence.cookie;
    *cookie = Cookie {
        name: name.to_vec(),
        attributes: cookie.attributes.take(),
        ..Cookie::default()
    };
    let mut at = 2;
    while !line.arg(at).is_empty() {
        let (word, value) = (line.statement.arg(at), line.statement.arg(at + 1));
        let expects = |what: &[u8]| alert(&[b"'", word, b"' expects <", what, b"> as argument."]);
        let cookie = &mut line.proxy.persistence.cookie;
        let flag = match word {
            b"rewrite" => CookieFlags::REWRITE,
            b"indirect" => CookieFlags::INDIRECT,
            b"insert" => CookieFlags::INSERT,
            b"nocache" => CookieFlags::NOCACHE,
            b"postonly" => CookieFlags::POSTONLY,
            b"preserve" => CookieFlags::PRESERVE,
            b"prefix" => CookieFlags::PREFIX,
            b"httponly" => CookieFlags::HTTPONLY,
            b"secure" => CookieFlags::SECURE,
            b"dynamic" => CookieFlags::DYNAMIC,
            b"domain" => {
                if value.is_empty() {
                    return Err(expects(b"domain"));
                }
                match &mut cookie.domain {
                    Some(all) => all.extend([&b"; domain="[..], value].concat()),
                    None => cookie.domain = Some(value.to_vec()),
                }
                if !value.contains(&b'.') {
                    let message = [
                        b": domain '",
                        value,
                        b"' contains no embedded dot, this configuration may not work properly \
                          (see RFC6265#5.2.3).",
                    ];
                    line.context.warning(&message);
                }
                let allowed = |c: &u8| c.is_ascii_alphanumeric() || b"._-".contains(c);
                if let Some(&bad) = value.iter().find(|&c| !allowed(c)) {
                    return Err(alert(&[
                        b"character '",
                        &[bad],
                        b"' is not permitted in domain name '",
                        value,
                        b"'.",
                    ]));
                }
                at += 2;
                continue;
            }
            b"maxidle" | b"maxlife" => {
                let idle = word == b"maxidle";
                if value.is_empty() {
                    let what: &[u8] = if idle { b"idletime" } else { b"lifetime" };
                    return Err(alert(&[
                        b"'",
                        word,
                        b"' expects <",
                        what,
                        b"> in seconds as argument.",
                    ]));
                }
                let delay = seconds(line.context.diag, word, value)?;
                if idle {
                    cookie.max_idle = delay;
                } else {
                    cookie.max_life = delay;
                }
                at += 2;
                continue;
            }
            b"attr" => {
                if value.is_empty() {
                    return Err(expects(b"value"));
                }
                if let Some(&bad) = value.iter().find(|&&c| c.is_ascii_control() || c == b';') {
                    let message =
                        format!("character '%x{bad:02X}' is not permitted in attribute value.");
                    return Err(Failure::Alert(message.into_bytes()));
                }
                match &mut cookie.attributes {
                    Some(all) => all.extend([&b"; "[..], value].concat()),
                    None => cookie.attributes = Some(value.to_vec()),
                }
                at += 2;
                continue;
            }
            _ => {
                return Err(alert(&[
                    b"'",
                    line.arg(0),
                    b"' supports 'rewrite', 'insert', 'prefix', 'indirect', 'nocache', \
                      'postonly', 'domain', 'maxidle', 'dynamic', 'maxlife' and 'attr' options.",
                ]));
            }
        };
        cookie.flags |= flag;
        at += 1;
    }
    let flags = line.proxy.persistence.cookie.flags;
    let both = |some: CookieFlags| (flags & some).bits().count_ones() > 1;
    if both(CookieFlags::REWRITE | CookieFlags::INDIRECT) {
        return Err(alert(&[
            b"cookie 'rewrite' and 'indirect' modes are incompatible.",
        ]));
    }
    if both(CookieFlags::REWRITE | CookieFlags::INSERT | CookieFlags::PREFIX) {
        return Err(alert(&[
            b"cookie 'rewrite', 'insert' and 'prefix' modes are incompatible.",
        ]));
    }
    let needing = CookieFlags::PRESERVE | CookieFlags::INSERT | CookieFlags::INDIRECT;
    if flags & needing == CookieFlags::PRESERVE {
        return Err(alert(&[
            b"cookie 'preserve' requires at least 'insert' or 'indirect'.",
        ]));
    }
    Ok(())
}

/// The cookie of a server under `cookie ... dynamic`: the hash of the secret,
/// its address and its port.
/// C: server.c: srv_set_dyncookie()
pub fn dynamic_cookie(secret: &[u8], address: IpAddr, port: u32) -> [u8; 16] {
    let mut input = secret.to_vec();
    match address {
        IpAddr::V4(ip) => input.extend(ip.octets()),
        IpAddr::V6(ip) => input.extend(ip.octets()),
    }
    input.extend(port.to_be_bytes());
    let text = format!("{:016x}", xxh64(&input, 0));
    let mut out = [0; 16];
    out.copy_from_slice(text.as_bytes());
    out
}

/// The address a server has, `None` for one which is not an IP address.
pub fn ip_of(server: &Server) -> Option<IpAddr> {
    server.resolved.or(match server.address.address {
        Address::V4(ip) => Some(ip.into()),
        Address::V6(ip) => Some(ip.into()),
        _ => None,
    })
}

/// Makes the cookies `proxy` has before it starts, and says which of them two
/// servers share. C: proxy.c: proxy_finalize, srv_check_for_dup_dyncookie()
pub(super) fn check_dynamic_cookies(diag: &mut Diagnostics, proxy: &Proxy) {
    let persistence = &proxy.persistence;
    if !persistence.cookie.flags.contains(CookieFlags::DYNAMIC) {
        return;
    }
    let Some(secret) = &persistence.dynamic_cookie_key else {
        return;
    };
    let mut cookies: Vec<Option<Vec<u8>>> = proxy
        .servers
        .iter()
        .map(|server| server.settings.cookie.clone())
        .collect();
    for (at, server) in proxy.servers.iter().enumerate() {
        let Some(address) = ip_of(server) else {
            continue;
        };
        if server.settings.cookie.is_some() {
            continue;
        }
        let port = server.address.port as u32;
        let cookie = dynamic_cookie(secret, address, port).to_vec();
        cookies[at] = Some(cookie.clone());
        if server.settings.disabled || address.is_unspecified() {
            continue;
        }
        for (other, peer) in proxy.servers.iter().enumerate() {
            if other == at || peer.settings.disabled {
                continue;
            }
            let Some(their) = ip_of(peer) else {
                continue;
            };
            if their.is_unspecified() {
                break;
            }
            if (their, peer.address.port as u32) == (address, port) {
                continue;
            }
            if cookies[other].as_deref() == Some(&cookie[..]) {
                equal_cookies(diag, proxy, server, peer);
            }
        }
    }
}

/// Says which servers have the cookie of the one at `at`, whose host name
/// has just been looked up. Those with names before it have theirs by now,
/// those after it not yet.
/// C: server.c: srv_iterate_initaddr, srv_check_for_dup_dyncookie()
pub(super) fn check_looked_up_cookie(diag: &mut Diagnostics, proxy: &Proxy, at: usize) {
    let persistence = &proxy.persistence;
    if !persistence.cookie.flags.contains(CookieFlags::DYNAMIC) {
        return;
    }
    let Some(secret) = &persistence.dynamic_cookie_key else {
        return;
    };
    let server = &proxy.servers[at];
    if server.address.fqdn.is_none() || server.settings.cookie.is_some() || server.settings.disabled
    {
        return;
    }
    let Some(address) = ip_of(server).filter(|ip| !ip.is_unspecified()) else {
        return;
    };
    let cookie = dynamic_cookie(secret, address, server.address.port as u32);
    let mut label = Some(server.label(&proxy.name));
    for (other, peer) in proxy.servers.iter().enumerate() {
        if other == at || peer.settings.disabled {
            continue;
        }
        let Some(their) = ip_of(peer) else {
            continue;
        };
        if their.is_unspecified() {
            break;
        }
        // The port an address carries beside the one in use tells two apart:
        // a host name has none (`ipcpy`).
        let named = peer.address.fqdn.is_some();
        let carried = if named { 0 } else { peer.address.port };
        if their == address && carried == 0 {
            continue;
        }
        let same = match &peer.settings.cookie {
            Some(given) => given[..] == cookie,
            None => {
                (!named || other < at)
                    && dynamic_cookie(secret, their, peer.address.port as u32) == cookie
            }
        };
        if same {
            if let Some(label) = label.take() {
                diag.set_context(label);
            }
            equal_cookies(diag, proxy, server, peer);
        }
    }
}

fn equal_cookies(diag: &mut Diagnostics, proxy: &Proxy, server: &Server, peer: &Server) {
    let (kind, name) = (proxy.type_name(), &proxy.name);
    diag.warning(msg!(
        "We generated two equal cookies for two different servers in {} '{}' \
         ('{}/{}' and '{}/{}').\nPlease change the secret key for {} '{}'.",
        kind,
        name,
        name,
        &server.name,
        name,
        &peer.name,
        kind,
        name
    ));
}

/// C: proxy.c: proxy_cfg_ensure_no_http()
pub(super) fn ignored_without_http(diag: &mut Diagnostics, proxy: &Proxy) {
    if !proxy.persistence.cookie.name.is_empty() && proxy.mode != Mode::Http {
        diag.warning(msg!(
            "cookie will be ignored for {} '{}' (needs 'mode http').",
            proxy.type_name(),
            &proxy.name
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::tests::accepted;

    #[test]
    fn a_new_cookie_line_keeps_only_the_attributes() {
        let proxies = accepted(
            "defaults\n mode http\n timeout connect 1s\n timeout server 1s\n \
             cookie a insert maxidle 1h domain .x attr A\n\
             backend b\n cookie c prefix attr B\n",
        );
        let cookie = &proxies.list[0].persistence.cookie;
        assert_eq!(
            (cookie.name.as_slice(), cookie.flags),
            (&b"c"[..], CookieFlags::PREFIX)
        );
        assert_eq!((cookie.max_idle, &cookie.domain), (0, &None));
        assert_eq!(cookie.attributes.as_deref(), Some(&b"A; B"[..]));
    }
}
