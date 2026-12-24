//! Keeping connections to servers for later requests, and requests to the
//! server they were on.

use bitflags::bitflags;
use hap_core::units::{TimeError, TimeUnit, parse_time};

use super::keywords::{Failure, Line, Outcome, Table, alert};
use super::{Caps, Mode, Proxy};
use crate::diag::Diagnostics;

pub(super) const KEYWORDS: Table = &[("cookie", cookie), ("http-reuse", http_reuse)];

/// `http-reuse`: which requests may go over a connection another one opened.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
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

/// The settings that tie requests to connections and servers.
#[derive(Debug, Default, Clone)]
pub struct Persistence {
    pub reuse: Reuse,
    pub cookie: Cookie,
}

impl Persistence {
    pub(super) fn inherit(&mut self, from: &Persistence, caps: Caps) {
        self.reuse = from.reuse;
        if caps.contains(Caps::BE) {
            self.cookie.clone_from(&from.cookie);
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
    // Connections are not reused yet: `never` is what happens and `safe` is
    // what a proxy does without a line.
    if matches!(reuse, Reuse::Aggressive | Reuse::Always) {
        line.context.not_served(b"http-reuse");
    }
    Ok(())
}

/// The seconds of `maxidle` and `maxlife`.
fn seconds(keyword: &[u8], value: &[u8]) -> Result<u32, Failure> {
    let parsed = parse_time(value, TimeUnit::Seconds);
    parsed.value.map_err(|error| match error {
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
                let delay = seconds(word, value)?;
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
    line.context.not_served(b"cookie");
    Ok(())
}

/// C: proxy.c: proxy_cfg_ensure_no_http()
pub(super) fn ignored_without_http(diag: &mut Diagnostics, proxy: &Proxy) {
    if !proxy.persistence.cookie.name.is_empty() && proxy.mode != Mode::Http {
        diag.warning(format!(
            "cookie will be ignored for {} '{}' (needs 'mode http').",
            proxy.type_name(),
            String::from_utf8_lossy(&proxy.name)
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
