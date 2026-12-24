//! The options of `server` and `default-server` lines.
//! C: server.c, check.c, cfgparse-ssl.c, cfgparse-tcp.c: server keywords

use hap_core::number::atol;

use super::{Server, ServerSettings};

/// The most a server can weigh.
const MAX_WEIGHT: i64 = 256;

pub(super) type Apply = fn(&mut Target, &[u8]) -> Result<(), Vec<u8>>;

/// An option of a server line.
pub(super) struct Keyword {
    pub name: &'static str,
    /// Words it takes after itself.
    pub values: usize,
    pub default_server: bool,
    pub apply: Option<Apply>,
}

/// What an option works on.
pub(super) struct Target<'a> {
    pub name: &'a [u8],
    pub settings: &'a mut ServerSettings,
    pub id: &'a mut u32,
    pub others: &'a [Server],
}

const fn keyword(
    name: &'static str,
    values: usize,
    default_server: bool,
    apply: fn(&mut Target, &[u8]) -> Result<(), Vec<u8>>,
) -> Keyword {
    Keyword {
        name,
        values,
        default_server,
        apply: Some(apply),
    }
}

/// An option of the reference that is not implemented, known for suggestions.
const fn missing(name: &'static str) -> Keyword {
    Keyword {
        name,
        values: 0,
        default_server: true,
        apply: None,
    }
}

/// In C's registration order, which decides between equally good suggestions.
pub(super) const OPTIONS: &[Keyword] = &[
    missing("quic-cc-algo"),
    missing("allow-0rtt"),
    missing("alpn"),
    missing("ca-file"),
    missing("check-alpn"),
    missing("check-sni"),
    missing("check-sni-auto"),
    missing("check-ssl"),
    missing("ciphers"),
    missing("ciphersuites"),
    missing("client-sigalgs"),
    missing("crl-file"),
    missing("curves"),
    missing("crt"),
    missing("force-sslv3"),
    missing("force-tlsv10"),
    missing("force-tlsv11"),
    missing("force-tlsv12"),
    missing("force-tlsv13"),
    missing("ktls"),
    missing("no-check-sni-auto"),
    missing("no-check-ssl"),
    missing("no-pha"),
    missing("no-renegotiate"),
    missing("no-send-proxy-v2-ssl"),
    missing("no-send-proxy-v2-ssl-cn"),
    missing("no-sni-auto"),
    missing("no-ssl"),
    missing("no-ssl-reuse"),
    missing("no-sslv3"),
    missing("no-tlsv10"),
    missing("no-tlsv11"),
    missing("no-tlsv12"),
    missing("no-tlsv13"),
    missing("no-tls-tickets"),
    missing("npn"),
    missing("pha"),
    missing("renegotiate"),
    missing("send-proxy-v2-ssl"),
    missing("send-proxy-v2-ssl-cn"),
    missing("sigalgs"),
    missing("sni"),
    missing("sni-auto"),
    missing("ssl"),
    missing("ssl-min-ver"),
    missing("ssl-max-ver"),
    missing("ssl-reuse"),
    missing("tls-tickets"),
    missing("verify"),
    missing("verifyhost"),
    keyword("backup", 0, true, backup),
    missing("cookie"),
    keyword("disabled", 0, true, disabled),
    keyword("enabled", 0, true, enabled),
    missing("error-limit"),
    missing("ws"),
    keyword("id", 1, false, id),
    missing("init-addr"),
    missing("init-state"),
    missing("log-bufsize"),
    missing("log-proto"),
    missing("maxconn"),
    missing("maxqueue"),
    missing("max-reuse"),
    missing("minconn"),
    missing("namespace"),
    keyword("no-backup", 0, true, no_backup),
    missing("no-send-proxy"),
    missing("no-send-proxy-v2"),
    missing("no-tfo"),
    missing("non-stick"),
    missing("observe"),
    missing("on-error"),
    missing("on-marked-down"),
    missing("on-marked-up"),
    missing("pool-low-conn"),
    missing("pool-max-conn"),
    missing("pool-conn-name"),
    missing("pool-purge-delay"),
    missing("proto"),
    missing("proxy-v2-options"),
    missing("redir"),
    missing("resolve-net"),
    missing("resolve-opts"),
    missing("resolve-prefer"),
    missing("resolvers"),
    missing("send-proxy"),
    missing("send-proxy-v2"),
    missing("set-proxy-v2-tlv-fmt"),
    missing("shard"),
    missing("slowstart"),
    missing("socks4"),
    missing("source"),
    missing("stick"),
    missing("tfo"),
    missing("track"),
    keyword("weight", 1, true, weight),
    missing("healthcheck"),
    missing("addr"),
    missing("agent-addr"),
    missing("agent-check"),
    missing("agent-inter"),
    missing("agent-port"),
    missing("agent-send"),
    missing("check"),
    missing("check-pool-conn-name"),
    missing("check-proto"),
    missing("check-reuse-pool"),
    missing("check-send-proxy"),
    missing("check-via-socks4"),
    missing("no-agent-check"),
    missing("no-check"),
    missing("no-check-reuse-pool"),
    missing("no-check-send-proxy"),
    missing("rise"),
    missing("fall"),
    missing("inter"),
    missing("fastinter"),
    missing("downinter"),
    missing("port"),
    missing("cc"),
    missing("tcp-md5sig"),
    missing("tcp-ut"),
];

/// Words the reference suggests that are not keywords.
pub(super) const EXTRA: &[&str] = &[
    "ipv4",
    "ipv6",
    "legacy",
    "octet-count",
    "fail-check",
    "sudden-death",
    "mark-down",
];

fn backup(target: &mut Target, _: &[u8]) -> Result<(), Vec<u8>> {
    target.settings.backup = true;
    Ok(())
}

fn no_backup(target: &mut Target, _: &[u8]) -> Result<(), Vec<u8>> {
    target.settings.backup = false;
    Ok(())
}

fn disabled(target: &mut Target, _: &[u8]) -> Result<(), Vec<u8>> {
    target.settings.disabled = true;
    Ok(())
}

fn enabled(target: &mut Target, _: &[u8]) -> Result<(), Vec<u8>> {
    target.settings.disabled = false;
    Ok(())
}

fn id(target: &mut Target, value: &[u8]) -> Result<(), Vec<u8>> {
    if value.is_empty() {
        return Err(b"'id' : expects an integer argument".to_vec());
    }
    let number = atol(value);
    let Some(number) = u32::try_from(number).ok().filter(|&n| n >= 1) else {
        return Err(b"'id' : custom id has to be between 1 and 4294967295.".to_vec());
    };
    *target.id = number;
    if let Some(other) = target.others.iter().find(|s| s.id == number) {
        let found = format!(
            "'id' : custom id {number} already used at {}:{} ('server {}')",
            String::from_utf8_lossy(&other.file),
            other.line,
            String::from_utf8_lossy(&other.name)
        );
        return Err(found.into_bytes());
    }
    Ok(())
}

fn weight(target: &mut Target, value: &[u8]) -> Result<(), Vec<u8>> {
    let number = atol(value) as i32;
    if !(0..=MAX_WEIGHT).contains(&i64::from(number)) {
        let head = b"weight of server ";
        let tail = format!(" is not within 0 and {MAX_WEIGHT} ({number}).");
        return Err([head, target.name, tail.as_bytes()].concat());
    }
    target.settings.weight = number as u16;
    Ok(())
}
