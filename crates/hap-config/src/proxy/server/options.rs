//! The options of `server` and `default-server` lines, and those of server.c.
//! C: server.c: srv_kws, the list of all modules in registration order

use hap_core::msg;
use hap_core::number::{atol, strtol};
use hap_core::units::{TimeError, TimeUnit, parse_time};

use super::settings::{
    HashKey, InitAddr, InitState, LogProto, MUXES, Namespace, Observe, OnError, Websocket,
};
use super::target::{Problem, Target, fatal};
use super::{check, network, ssl};
use crate::proxy::Mode;
use crate::sections::namespaces::opens;
use hap_core::netns::Netns;

pub(super) type Apply = fn(&mut Target) -> Result<(), Problem>;

/// An option of a server line.
pub(super) struct Keyword {
    pub name: &'static str,
    /// Words it takes after itself.
    pub values: usize,
    pub default_server: bool,
    /// Nothing but the settings nobody uses yet would be needed for it to
    /// have no effect. A line with another one is noted as not served.
    pub served: bool,
    pub apply: Apply,
}

/// Room for the most words a single option takes, which `source` extends.
const MAX_WEIGHT: i64 = 256;

const fn keyword(name: &'static str, values: usize, apply: Apply) -> Keyword {
    Keyword {
        name,
        values,
        default_server: true,
        served: false,
        apply,
    }
}

impl Keyword {
    const fn served(mut self) -> Self {
        self.served = true;
        self
    }

    const fn not_in_default_server(mut self) -> Self {
        self.default_server = false;
        self
    }
}

/// In C's registration order, which decides between equally good suggestions.
pub(super) const OPTIONS: &[Keyword] = &[
    keyword("quic-cc-algo", 1, ssl::quic_cc_algo)
        .served()
        .not_in_default_server(),
    keyword("allow-0rtt", 0, ssl::allow_0rtt).served(),
    keyword("alpn", 1, ssl::alpn).served(),
    keyword("ca-file", 1, ssl::ca_file).served(),
    keyword("check-alpn", 1, ssl::check_alpn).served(),
    keyword("check-sni", 1, ssl::check_sni).served(),
    keyword("check-sni-auto", 0, ssl::check_sni_auto).served(),
    keyword("check-ssl", 0, ssl::check_ssl).served(),
    keyword("ciphers", 1, ssl::ciphers).served(),
    keyword("ciphersuites", 1, ssl::ciphersuites).served(),
    keyword("client-sigalgs", 1, ssl::client_sigalgs).served(),
    keyword("crl-file", 1, ssl::crl_file).served(),
    keyword("curves", 1, ssl::curves).served(),
    keyword("crt", 1, ssl::crt).served(),
    keyword("force-sslv3", 0, ssl::tls_method).served(),
    keyword("force-tlsv10", 0, ssl::tls_method).served(),
    keyword("force-tlsv11", 0, ssl::tls_method).served(),
    keyword("force-tlsv12", 0, ssl::tls_method).served(),
    keyword("force-tlsv13", 0, ssl::tls_method).served(),
    keyword("ktls", 1, ssl::ktls).served(),
    keyword("no-check-sni-auto", 0, ssl::no_check_sni_auto).served(),
    keyword("no-check-ssl", 0, ssl::no_check_ssl).served(),
    keyword("no-pha", 0, ssl::no_pha).served(),
    keyword("no-renegotiate", 0, ssl::no_renegotiate).served(),
    keyword("no-send-proxy-v2-ssl", 0, ssl::no_send_proxy_ssl).served(),
    keyword("no-send-proxy-v2-ssl-cn", 0, ssl::no_send_proxy_cn).served(),
    keyword("no-sni-auto", 0, ssl::no_sni_auto).served(),
    keyword("no-ssl", 0, ssl::no_ssl).served(),
    keyword("no-ssl-reuse", 0, ssl::no_ssl_reuse).served(),
    keyword("no-sslv3", 0, ssl::tls_method)
        .served()
        .not_in_default_server(),
    keyword("no-tlsv10", 0, ssl::tls_method)
        .served()
        .not_in_default_server(),
    keyword("no-tlsv11", 0, ssl::tls_method)
        .served()
        .not_in_default_server(),
    keyword("no-tlsv12", 0, ssl::tls_method)
        .served()
        .not_in_default_server(),
    keyword("no-tlsv13", 0, ssl::tls_method)
        .served()
        .not_in_default_server(),
    keyword("no-tls-tickets", 0, ssl::no_tls_tickets).served(),
    keyword("npn", 1, ssl::npn).served(),
    keyword("pha", 0, ssl::pha).served(),
    keyword("renegotiate", 0, ssl::renegotiate).served(),
    keyword("send-proxy-v2-ssl", 0, ssl::send_proxy_ssl).served(),
    keyword("send-proxy-v2-ssl-cn", 0, ssl::send_proxy_cn).served(),
    keyword("sigalgs", 1, ssl::sigalgs).served(),
    keyword("sni", 1, ssl::sni).served(),
    keyword("sni-auto", 0, ssl::sni_auto).served(),
    keyword("ssl", 0, ssl::ssl).served(),
    keyword("ssl-min-ver", 1, ssl::tls_version).served(),
    keyword("ssl-max-ver", 1, ssl::tls_version).served(),
    keyword("ssl-reuse", 0, ssl::ssl_reuse).served(),
    keyword("tls-tickets", 0, ssl::tls_tickets).served(),
    keyword("verify", 1, ssl::verify).served(),
    keyword("verifyhost", 1, ssl::verify_host).served(),
    keyword("backup", 0, backup).served(),
    keyword("cookie", 1, cookie).served(),
    keyword("disabled", 0, disabled).served(),
    keyword("enabled", 0, enabled).served(),
    keyword("error-limit", 1, error_limit).served(),
    keyword("from", 1, from),
    keyword("guid", 1, guid).served().not_in_default_server(),
    keyword("ws", 1, websocket).served(),
    keyword("hash-key", 1, hash_key).served(),
    keyword("id", 1, id).served().not_in_default_server(),
    keyword("idle-ping", 1, idle_ping).served(),
    keyword("init-addr", 1, init_addr).served(),
    keyword("init-state", 1, init_state).served(),
    keyword("log-bufsize", 1, log_bufsize).served(),
    keyword("log-proto", 1, log_proto).served(),
    keyword("maxconn", 1, max_conn).served(),
    keyword("maxqueue", 1, max_queue).served(),
    // HTTP/1, which alone is spoken to servers, takes no notice of these two.
    keyword("max-reuse", 1, max_reuse).served(),
    keyword("minconn", 1, min_conn).served(),
    keyword("namespace", 1, namespace).served(),
    keyword("no-backup", 0, no_backup).served(),
    keyword("http-hardening", 1, http_hardening).served(),
    keyword("no-send-proxy", 0, network::no_send_proxy).served(),
    keyword("no-send-proxy-v2", 0, network::no_send_proxy_v2).served(),
    keyword("no-tfo", 0, no_tfo).served(),
    keyword("non-stick", 0, non_stick).served(),
    keyword("observe", 1, observe).served(),
    keyword("on-error", 1, on_error).served(),
    keyword("on-marked-down", 1, on_marked_down).served(),
    keyword("on-marked-up", 1, on_marked_up).served(),
    keyword("pool-conn-name", 1, pool_conn_name).served(),
    keyword("pool-low-conn", 1, pool_low_conn).served(),
    keyword("pool-max-conn", 1, pool_max_conn).served(),
    keyword("pool-purge-delay", 1, pool_purge_delay).served(),
    keyword("proto", 1, proto).served(),
    keyword("proxy-v2-options", 1, network::proxy_v2_options).served(),
    keyword("redir", 1, redirect).served(),
    keyword("resolve-net", 1, network::resolve_net).served(),
    keyword("resolve-opts", 1, network::resolve_opts).served(),
    keyword("resolve-prefer", 1, network::resolve_prefer).served(),
    keyword("resolvers", 1, network::resolvers).served(),
    keyword("send-proxy", 0, network::send_proxy).served(),
    keyword("send-proxy-v2", 0, network::send_proxy_v2).served(),
    // With the value it consumes on its own.
    keyword("set-proxy-v2-tlv-fmt", 1, network::tlv_format).served(),
    keyword("shard", 1, shard).served(),
    keyword("slowstart", 1, slow_start).served(),
    // It moves past its words itself.
    keyword("source", 0, network::source).served(),
    keyword("stick", 0, stick).served(),
    keyword("strict-maxconn", 0, strict_max_conn).served(),
    keyword("tfo", 0, tfo).served(),
    keyword("track", 1, track).served(),
    keyword("socks4", 1, network::socks4).served(),
    keyword("usesrc", 0, usesrc).served(),
    keyword("weight", 1, weight).served(),
    keyword("healthcheck", 1, check::healthcheck).served(),
    keyword("addr", 1, check::addr).served(),
    keyword("agent-addr", 1, check::agent_addr).served(),
    keyword("agent-check", 0, check::agent_check).served(),
    keyword("agent-inter", 1, check::agent_inter).served(),
    keyword("agent-port", 1, check::agent_port).served(),
    keyword("agent-send", 1, check::agent_send).served(),
    keyword("check", 0, check::check).served(),
    keyword("check-pool-conn-name", 1, check::pool_conn_name).served(),
    keyword("check-proto", 1, check::proto).served(),
    keyword("check-reuse-pool", 0, check::reuse_pool).served(),
    keyword("check-send-proxy", 0, check::send_proxy).served(),
    keyword("check-via-socks4", 0, check::via_socks4).served(),
    keyword("no-agent-check", 0, check::no_agent_check).served(),
    keyword("no-check", 0, check::no_check).served(),
    keyword("no-check-reuse-pool", 0, check::no_reuse_pool).served(),
    keyword("no-check-send-proxy", 0, check::no_send_proxy).served(),
    keyword("rise", 1, check::rise).served(),
    keyword("fall", 1, check::fall).served(),
    keyword("inter", 1, check::inter).served(),
    keyword("fastinter", 1, check::fast_inter).served(),
    keyword("downinter", 1, check::down_inter).served(),
    keyword("port", 1, check::port).served(),
    keyword("cc", 1, network::congestion_control).served(),
    keyword("tcp-md5sig", 1, network::tcp_md5sig).served(),
    keyword("tcp-ut", 1, network::tcp_user_timeout).served(),
];

/// The keywords `-dK` lists, with the number of words C says each takes, -1 for as many as there are. `from`
/// is refused as C refuses it.
pub(crate) fn listed() -> impl Iterator<Item = (&'static str, isize)> {
    OPTIONS
        .iter()
        .filter(|k| k.served || k.name == "from")
        .map(|k| {
            let skip = match k.name {
                // It takes its value on its own.
                "set-proxy-v2-tlv-fmt" => 0,
                "source" => -1,
                _ => k.values.cast_signed(),
            };
            (k.name, skip)
        })
}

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

/// The keyword `word` names; anything from an opening parenthesis on is not
/// part of the name (`srv_find_kw()`).
pub(super) fn find(word: &[u8]) -> Option<&'static Keyword> {
    let name = word.split(|&c| c == b'(').next().unwrap_or_default();
    OPTIONS.iter().find(|k| k.name.as_bytes() == name)
}

fn backup(t: &mut Target) -> Result<(), Problem> {
    t.settings.backup = true;
    Ok(())
}

fn no_backup(t: &mut Target) -> Result<(), Problem> {
    t.settings.backup = false;
    Ok(())
}

fn disabled(t: &mut Target) -> Result<(), Problem> {
    t.settings.disabled = true;
    t.settings.added_health = 0;
    Ok(())
}

fn enabled(t: &mut Target) -> Result<(), Problem> {
    t.settings.disabled = false;
    t.settings.starts_at_rise = true;
    t.settings.starts_down = false;
    t.settings.added_health = t.settings.check.rise;
    t.settings.init_added_health();
    Ok(())
}

fn cookie(t: &mut Target) -> Result<(), Problem> {
    let value = t.required("expects <value> as argument")?;
    t.settings.cookie = Some(value);
    Ok(())
}

fn redirect(t: &mut Target) -> Result<(), Problem> {
    let value = t.required("expects <prefix> as argument")?;
    t.settings.redirect = Some(value);
    Ok(())
}

/// An option whose value must be a positive number.
fn positive(t: &mut Target) -> Result<i32, Problem> {
    let keyword = t.keyword();
    if t.value().is_empty() {
        return fatal(msg!("'{}' expects an integer argument.", keyword));
    }
    let number = atol(t.value()) as i32;
    if number <= 0 {
        return fatal(msg!("{} has to be > 0.", keyword));
    }
    Ok(number)
}

fn error_limit(t: &mut Target) -> Result<(), Problem> {
    t.settings.error_limit = positive(t)?;
    Ok(())
}

fn log_bufsize(t: &mut Target) -> Result<(), Problem> {
    t.settings.log_bufsize = positive(t)?;
    Ok(())
}

fn from(t: &mut Target) -> Result<(), Problem> {
    if t.proxy.mode == Mode::Peers {
        return fatal(msg!("'{}' not supported in a peers section", t.keyword()));
    }
    fatal(msg!(
        "'{}' is a positional keyword. It must be specified before any other server setting",
        t.keyword()
    ))
}

/// `guid_is_valid_fmt()` and `guid_insert()`
fn guid(t: &mut Target) -> Result<(), Problem> {
    if t.value().is_empty() {
        return fatal("'guid' : expects an argument");
    }
    let guid = t.value().to_vec();
    if guid.len() > 127 {
        return fatal("'guid': invalid length");
    }
    if let Some(bad) = hap_core::text::invalid_name_char(&guid) {
        let c = guid.get(bad).copied().unwrap_or_default();
        return Err(Problem::Fatal(
            [&b"'guid': invalid character '"[..], &[c], b"'"].concat(),
        ));
    }
    // C does not look whether another has the new one.
    if let Some(old) = &t.settings.guid
        && let Some((taken, _)) = t.context.proxies.guids.iter_mut().find(|(g, _)| g == old)
    {
        taken.clone_from(&guid);
        t.settings.guid = Some(guid);
        return Ok(());
    }
    if let Some((_, owner)) = t.context.proxies.guids.iter().find(|(g, _)| *g == guid) {
        return Err(Problem::Fatal(
            [b"'guid': duplicate entry with ", owner.as_slice()].concat(),
        ));
    }
    let owner = [
        b"server ",
        t.proxy.name.as_slice(),
        b"/",
        t.name.unwrap_or(t.statement.arg(1)),
    ]
    .concat();
    t.settings.guid = Some(guid.clone());
    t.context.proxies.guids.push((guid, owner));
    Ok(())
}

fn websocket(t: &mut Target) -> Result<(), Problem> {
    t.settings.websocket = match t.value() {
        b"h1" => Websocket::H1,
        b"h2" => Websocket::H2,
        b"auto" => Websocket::Auto,
        _ => {
            return fatal(msg!("'{}' has to be 'auto', 'h1' or 'h2'", t.keyword()));
        }
    };
    Ok(())
}

fn hash_key(t: &mut Target) -> Result<(), Problem> {
    t.settings.hash_key = match t.value() {
        b"id" => HashKey::Id,
        b"id32" => HashKey::Id32,
        b"guid" => HashKey::Guid,
        b"addr" => HashKey::Address,
        b"addr-port" => HashKey::AddressPort,
        _ => {
            return fatal(msg!(
                "'{}' has to be 'id', 'id32', 'guid', 'addr', or 'addr-port'",
                t.keyword()
            ));
        }
    };
    Ok(())
}

fn id(t: &mut Target) -> Result<(), Problem> {
    if t.value().is_empty() {
        return fatal("'id' : expects an integer argument");
    }
    let number = atol(t.value());
    let Some(number) = u32::try_from(number).ok().filter(|&n| n >= 1) else {
        return fatal("'id' : custom id has to be between 1 and 4294967295.");
    };
    *t.id = number;
    if let Some(other) = t.proxy.servers.iter().find(|s| s.id == number) {
        return fatal(msg!(
            "'id' : custom id {} already used at {}:{} ('server {}')",
            number as i32, // C's `(null)` for one added at run time.
            if other.file.is_empty() {
                &b"(null)"[..]
            } else {
                other.file.as_slice()
            },
            other.line,
            &other.name
        ));
    }
    Ok(())
}

/// A value of `parse_time_err()`, with the warning it prints.
pub(super) fn time(t: &mut Target) -> Result<u32, TimeError> {
    let parsed = parse_time(t.value(), TimeUnit::Millis);
    parsed.value(|w| t.warn(w))
}

/// The character `TimeError::Invalid` points at, and what follows a message
/// with it: `%c` of the end of the string cuts the message off.
pub(super) fn bad_character(t: &Target, at: usize, head: &str, tail: Vec<u8>) -> Problem {
    let mut message = head.as_bytes().to_vec();
    match t.value().get(at).copied() {
        Some(c) if c != 0 => {
            message.push(c);
            message.extend_from_slice(&tail);
        }
        _ => {}
    }
    Problem::Fatal(message)
}

fn idle_ping(t: &mut Target) -> Result<(), Problem> {
    let keyword = t.keyword();
    if t.value().is_empty() {
        return fatal(msg!("'{}' expects an argument.", keyword));
    }
    let (value, server) = (t.shown(), t.server_id());
    match time(t) {
        Ok(delay) => t.settings.idle_ping = delay,
        Err(TimeError::Overflow) => {
            return fatal(msg!(
                "timer overflow in argument <{}> to <{}> of server {}, \
                 maximum value is 2147483647 ms (~24.8 days).",
                value,
                keyword,
                server
            ));
        }
        Err(TimeError::Underflow) => {
            return fatal(msg!(
                "timer underflow in argument <{}> to <{}> of server {}, \
                 minimum non-null value is 1 ms.",
                value,
                keyword,
                server
            ));
        }
        Err(TimeError::Invalid(at)) => {
            return Err(bad_character(
                t,
                at,
                "unexpected character '",
                msg!("' in '{}' argument of server {}.", keyword, server),
            ));
        }
    }
    Ok(())
}

/// `srv_append_initaddr()` keeps three bits for each method in 32.
const MAX_INIT_ADDR: usize = 10;

fn init_addr(t: &mut Target) -> Result<(), Problem> {
    t.settings.init_addr.clear();
    t.settings.init_addr_ip = None;
    let value = t.value().to_vec();
    let mut methods: Vec<&[u8]> = value.split(|&c| c == b',').collect();
    // The text after the last comma, and an empty argument, are not methods.
    if methods.last().is_some_and(|m| m.is_empty()) {
        methods.pop();
    }
    for method in methods {
        let keyword = t.keyword();
        let step = match method {
            b"libc" => InitAddr::Libc,
            b"last" => InitAddr::Last,
            b"none" => InitAddr::None,
            _ => {
                let Some(ip) = hap_core::addr::parse_ip(method, None, None) else {
                    return fatal(msg!(
                        "'{}' : unknown init-addr method '{}', supported methods are \
                         'libc', 'last', 'none'.",
                        keyword,
                        method
                    ));
                };
                if t.settings
                    .init_addr_ip
                    .is_some_and(|ip| !ip.is_unspecified())
                {
                    return fatal(msg!(
                        "'{}' : initial address already specified, cannot add '{}'.",
                        keyword,
                        method
                    ));
                }
                t.settings.init_addr_ip = Some(ip);
                InitAddr::Ip
            }
        };
        if t.settings.init_addr.len() >= MAX_INIT_ADDR {
            return fatal(msg!(
                "'{}' : too many init-addr methods when trying to add '{}'",
                keyword,
                method
            ));
        }
        t.settings.init_addr.push(step);
    }
    Ok(())
}

fn init_state(t: &mut Target) -> Result<(), Problem> {
    t.settings.init_state = match t.value() {
        b"none" => InitState::None,
        b"fully-up" => InitState::FullyUp,
        b"up" => InitState::Up,
        b"down" => InitState::Down,
        b"fully-down" => InitState::FullyDown,
        other => {
            return fatal(msg!(
                "'{}' expects one of 'none', 'fully-up', 'up', 'down', or 'fully-down' but got \
                 '{}'",
                t.keyword(),
                other
            ));
        }
    };
    t.settings.init_added_health();
    Ok(())
}

/// An option with a fixed set of values.
fn expects(t: &Target, choices: &str) -> Problem {
    Problem::Fatal(
        [
            b"'",
            t.word(),
            b"' expects ",
            choices.as_bytes(),
            b" but got '",
            t.value(),
            b"'",
        ]
        .concat(),
    )
}

fn log_proto(t: &mut Target) -> Result<(), Problem> {
    t.settings.log_proto = match t.value() {
        b"legacy" => LogProto::Legacy,
        b"octet-count" => LogProto::OctetCount,
        _ => return Err(expects(t, "one of 'legacy' or 'octet-count'")),
    };
    Ok(())
}

fn max_conn(t: &mut Target) -> Result<(), Problem> {
    t.settings.max_conn = atol(t.value()) as u32;
    Ok(())
}

fn min_conn(t: &mut Target) -> Result<(), Problem> {
    t.settings.min_conn = atol(t.value()) as u32;
    Ok(())
}

fn max_queue(t: &mut Target) -> Result<(), Problem> {
    t.settings.max_queue = atol(t.value()) as i32;
    Ok(())
}

fn shard(t: &mut Target) -> Result<(), Problem> {
    t.settings.shard = atol(t.value()) as i32;
    Ok(())
}

fn max_reuse(t: &mut Target) -> Result<(), Problem> {
    let value = t.required("expects <value> as argument")?;
    t.settings.max_reuse = atol(&value) as i32;
    Ok(())
}

fn namespace(t: &mut Target) -> Result<(), Problem> {
    let keyword = t.keyword();
    if t.value().is_empty() {
        return fatal(msg!("'{}' : expects <name> as argument", keyword));
    }
    let name = t.value().to_vec();
    if name == b"*" {
        t.settings.namespace = Namespace::FromProxyProtocol;
        t.context.global.sys_admin_needed = true;
        return Ok(());
    }
    let netns = match t.context.sections.namespaces.lookup(&name) {
        Some(netns) => netns,
        None => {
            // `netns_store_insert()` opens the file.
            let path = [&b"/var/run/netns/"[..], &name].concat();
            if !opens(t.context.system.read_file(network::path(&path).as_ref())) {
                return Err(Problem::Fatal(
                    [&b"Cannot open namespace '"[..], &name, b"'"].concat(),
                ));
            }
            let netns = Netns::new(&name);
            t.context.sections.namespaces.insert(netns.clone());
            netns
        }
    };
    t.settings.namespace = Namespace::Named(netns);
    t.context.global.sys_admin_needed = true;
    Ok(())
}

fn no_tfo(t: &mut Target) -> Result<(), Problem> {
    t.settings.fast_open = false;
    Ok(())
}

fn tfo(t: &mut Target) -> Result<(), Problem> {
    t.settings.fast_open = true;
    Ok(())
}

fn non_stick(t: &mut Target) -> Result<(), Problem> {
    t.settings.non_stick = true;
    Ok(())
}

fn stick(t: &mut Target) -> Result<(), Problem> {
    t.settings.non_stick = false;
    Ok(())
}

fn strict_max_conn(t: &mut Target) -> Result<(), Problem> {
    t.settings.strict_max_conn = true;
    Ok(())
}

fn observe(t: &mut Target) -> Result<(), Problem> {
    let value = t.required("expects <mode> as argument")?;
    t.settings.observe = match value.as_slice() {
        b"none" => Observe::None,
        b"layer4" => Observe::Layer4,
        b"layer7" => {
            if t.proxy.mode != super::super::Mode::Http {
                return Err(Problem::Alert(
                    b"'layer7' can only be used in http proxies.".to_vec(),
                ));
            }
            Observe::Layer7
        }
        _ => return Err(expects(t, "one of 'none', 'layer4', 'layer7'")),
    };
    Ok(())
}

fn on_error(t: &mut Target) -> Result<(), Problem> {
    t.settings.on_error = match t.value() {
        b"fastinter" => OnError::FastInter,
        b"fail-check" => OnError::FailCheck,
        b"sudden-death" => OnError::SuddenDeath,
        b"mark-down" => OnError::MarkDown,
        _ => {
            return Err(expects(
                t,
                "one of 'fastinter', 'fail-check', 'sudden-death' or 'mark-down'",
            ));
        }
    };
    Ok(())
}

fn on_marked_down(t: &mut Target) -> Result<(), Problem> {
    if t.value() != b"shutdown-sessions" {
        return Err(expects(t, "'shutdown-sessions'"));
    }
    t.settings.shutdown_on_marked_down = true;
    Ok(())
}

fn on_marked_up(t: &mut Target) -> Result<(), Problem> {
    if t.value() != b"shutdown-backup-sessions" {
        return Err(expects(t, "'shutdown-backup-sessions'"));
    }
    t.settings.shutdown_backups_on_marked_up = true;
    Ok(())
}

fn pool_conn_name(t: &mut Target) -> Result<(), Problem> {
    if t.value().is_empty() {
        return fatal(msg!("'{}' expects <value> as argument", t.keyword()));
    }
    t.settings.pool_conn_name = Some(t.value().to_vec());
    Ok(())
}

fn pool_low_conn(t: &mut Target) -> Result<(), Problem> {
    let value = t.required("expects <value> as argument")?;
    t.settings.pool_low_conn = atol(&value) as u32;
    Ok(())
}

fn pool_max_conn(t: &mut Target) -> Result<(), Problem> {
    let value = t.required("expects <value> as argument")?;
    let number = atol(&value) as i32;
    t.settings.pool_max_conn = number;
    if number < -1 {
        return fatal(msg!("'{}' must be >= -1", t.keyword()));
    }
    Ok(())
}

fn pool_purge_delay(t: &mut Target) -> Result<(), Problem> {
    let keyword = t.keyword();
    let value = t.required("expects <value> as argument")?.to_vec();
    t.settings.pool_purge_delay = match time(t) {
        Ok(delay) => delay,
        Err(TimeError::Overflow) => {
            return fatal(msg!(
                "timer overflow in argument '{}' to '{}' (maximum value is \
                 2147483647 ms or ~24.8 days)",
                value,
                keyword
            ));
        }
        Err(TimeError::Underflow) => {
            return fatal(msg!(
                "timer underflow in argument '{}' to '{}' (minimum non-null value \
                 is 1 ms)",
                value,
                keyword
            ));
        }
        Err(TimeError::Invalid(at)) => {
            return Err(bad_character(
                t,
                at,
                "unexpected character '",
                msg!("' in argument to <{}>.", keyword),
            ));
        }
    };
    Ok(())
}

fn proto(t: &mut Target) -> Result<(), Problem> {
    let keyword = t.keyword();
    if t.value().is_empty() {
        return fatal(msg!("'{}' : missing value", keyword));
    }
    let name = t.shown();
    let Some(mux) = MUXES.iter().find(|m| m.name.as_bytes() == t.value()) else {
        return fatal(msg!("'{}' :  unknown MUX protocol '{}'", keyword, name));
    };
    t.settings.mux = Some(mux);
    if !matches!(mux.name, "h1" | "h2" | "fcgi" | "none" | "qmux") {
        let what = msg!("server proto {}", mux.name);
        t.context.not_served(what.as_slice());
    }
    if mux.experimental {
        if !t.context.global.experimental_allowed {
            return fatal(msg!(
                "'{}' : '{}' protocol is experimental, must be allowed via a global \
                 'expose-experimental-directives'",
                keyword,
                name
            ));
        }
        t.context.global.experimental_used = true;
    }
    Ok(())
}

fn slow_start(t: &mut Target) -> Result<(), Problem> {
    let (keyword, value) = (t.keyword(), t.shown());
    let server = t.server_id();
    match time(t) {
        Ok(delay) => t.settings.slow_start = delay.div_ceil(1000),
        Err(TimeError::Overflow) => {
            return fatal(msg!(
                "overflow in argument <{}> to <{}> of server {}, maximum value \
                 is 2147483647 ms (~24.8 days).",
                value,
                keyword,
                server
            ));
        }
        Err(TimeError::Underflow) => {
            return fatal(msg!(
                "underflow in argument <{}> to <{}> of server {}, minimum \
                 non-null value is 1 ms.",
                value,
                keyword,
                server
            ));
        }
        Err(TimeError::Invalid(at)) => {
            return Err(bad_character(
                t,
                at,
                "unexpected character '",
                msg!("' in 'slowstart' argument of server {}.", server),
            ));
        }
    }
    Ok(())
}

fn http_hardening(t: &mut Target) -> Result<(), Problem> {
    let keyword = t.keyword();
    if t.value().is_empty() {
        return fatal(msg!("'{}' : expects a profile name as argument", keyword));
    }
    let name = t.value();
    let profile = t.context.sections.hardening.lookup(name);
    if name != b"auto" && profile.is_none() {
        return fatal(msg!(
            "'{}' : unknown http-hardening profile '{}' (it must be declared before)",
            keyword,
            name
        ));
    }
    t.settings.hardening = profile;
    Ok(())
}

fn track(t: &mut Target) -> Result<(), Problem> {
    if t.value().is_empty() {
        return fatal("'track' expects [<proxy>/]<server> as argument.");
    }
    t.settings.track = Some(t.value().to_vec());
    Ok(())
}

fn usesrc(_: &mut Target) -> Result<(), Problem> {
    fatal("'usesrc' only allowed after a 'source' statement.")
}

fn weight(t: &mut Target) -> Result<(), Problem> {
    let number = atol(t.value()) as i32;
    if !(0..=MAX_WEIGHT).contains(&i64::from(number)) {
        return fatal(msg!(
            "weight of server {} is not within 0 and {} ({}).",
            t.server_id(),
            MAX_WEIGHT,
            number
        ));
    }
    t.settings.weight = number as u16;
    Ok(())
}

/// `strtoul()` with base 0, as the TLV number and the congestion window use it.
pub(super) fn number(text: &[u8]) -> (i64, usize) {
    strtol(text, 0)
}
