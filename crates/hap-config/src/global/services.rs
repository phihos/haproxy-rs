//! The global keywords of peers, health checks, the HTTP client, ACME, the
//! resolvers and the profiler.

use hap_core::number::atol;

use super::internals::switch;
use super::settings::ServerVerify;
use super::tune::quoted_time;
use super::{KeywordError, KeywordResult, alert, too_many};
use crate::diag::{Diagnostics, ErrorCode};
use crate::parse::{Context, Statement};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressFamily {
    Ipv4,
    Ipv6,
}

/// `httpclient.*`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpClientTune {
    pub resolvers_disabled: bool,
    /// The section which resolves names; `default` if not given.
    pub resolvers_id: Option<Vec<u8>>,
    pub prefer: Option<AddressFamily>,
    pub retries: i32,
    pub connect_timeout_ms: u32,
    pub ssl_verify: ServerVerify,
    pub ca_file: Option<Vec<u8>>,
    /// A line said how to verify: a CA file which cannot be loaded is then an
    /// error instead of leaving the client without TLS.
    pub ssl_configured: bool,
}

impl Default for HttpClientTune {
    fn default() -> Self {
        Self {
            resolvers_disabled: false,
            resolvers_id: None,
            prefer: None,
            retries: 3,
            connect_timeout_ms: 5000,
            ssl_verify: ServerVerify::Required,
            ca_file: None,
            ssl_configured: false,
        }
    }
}

impl HttpClientTune {
    /// The check of the client's `do-resolve` rule, which C makes with those
    /// of the proxies: of its several clients, the one for OCSP on the command
    /// line comes first. `found` says which sections exist; without an `id`
    /// a missing `default` is passed over.
    pub(crate) fn check_resolvers(
        &self,
        found: impl Fn(&[u8]) -> bool,
        diag: &mut Diagnostics,
    ) -> ErrorCode {
        match &self.resolvers_id {
            Some(id) if !self.resolvers_disabled && !found(id) => {
                let message = [
                    &b"Proxy '<CLT-OCSP-CHK>': Can't find resolvers section '"[..],
                    id,
                    b"' for do-resolve action.",
                ];
                diag.alert(message.concat());
                ErrorCode::ALERT_FATAL
            }
            _ => ErrorCode::empty(),
        }
    }
}

/// `dns-accept-family`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsFamilies {
    pub ipv4: bool,
    pub ipv6: bool,
    /// IPv6 addresses are taken if IPv6 seems to work.
    pub auto: bool,
}

impl Default for DnsFamilies {
    fn default() -> Self {
        Self {
            ipv4: false,
            ipv6: false,
            auto: true,
        }
    }
}

/// Whether the profiler measures tasks.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum TaskProfiling {
    On,
    /// Off until the CPU is busy enough.
    #[default]
    Auto,
    Off,
}

/// `profiling.tasks`
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Profiling {
    pub tasks: TaskProfiling,
    pub locks: bool,
    pub memory: bool,
}

pub(super) fn max_updates_at_once(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    // `atoi()`
    let updates = atol(statement.arg(1)) as i32;
    let Some(updates) = u32::try_from(updates).ok().filter(|&n| n > 0) else {
        return Err(alert(&[
            b"'",
            statement.arg(0),
            b"' expects an integer argument greater than 0.",
        ]));
    };
    context.global.tune.peers_max_updates_at_once = updates;
    Ok(())
}

pub(super) fn max_checks_per_thread(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    context.global.tune.max_checks_per_thread = atol(statement.arg(1)) as u32;
    Ok(())
}

/// The messages C prints itself and then reports once more without a text.
fn said(context: &mut Context, parts: &[&[u8]]) -> KeywordError {
    let message = [&[&b" : "[..]], parts].concat();
    context.alert(&message);
    alert(&[b"(null)"])
}

pub(super) fn acme_scheduler(context: &mut Context, statement: &Statement) -> KeywordResult {
    let keyword = statement.arg(0);
    // C puts the location into its message a second time.
    let again = |context: &Context, rest: &str| {
        let mut message = context.located(&[b": keyword '", keyword]);
        message.extend_from_slice(rest.as_bytes());
        KeywordError::Alert(message)
    };
    let value = statement.arg(1);
    if value.is_empty() {
        return Err(again(
            context,
            "' in 'global' section requires an argument\n",
        ));
    }
    let extra = statement.arg(2);
    if !extra.is_empty() {
        let parts: &[&[u8]] = &[
            b"'",
            keyword,
            b"' cannot handle unexpected argument '",
            extra,
            b"'.",
        ];
        return Err(said(context, parts));
    }
    context.global.acme_scheduler = match value {
        b"auto" => true,
        b"off" => false,
        _ => {
            return Err(again(
                context,
                "' in 'global' section requires either 'auto' or 'off' argument",
            ));
        }
    };
    Ok(())
}

pub(super) fn dns_accept_family(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let value = statement.arg(1);
    let usage = || {
        // C cuts the argument at its commas while reading it, so only the
        // first item is shown.
        let shown = value.split(|&c| c == b',').next().unwrap_or_default();
        alert(&[
            b"'",
            statement.arg(0),
            b"' expects a comma-delimited list of 'ipv4' and 'ipv6' but got '",
            shown,
            b"'.",
        ])
    };
    if value.is_empty() {
        return Err(usage());
    }
    let mut families = DnsFamilies {
        auto: false,
        ..DnsFamilies::default()
    };
    // A comma at the very end is accepted.
    let items = value.strip_suffix(b",").unwrap_or(value);
    for item in items.split(|&c| c == b',') {
        match item {
            b"ipv4" => families.ipv4 = true,
            b"ipv6" => families.ipv6 = true,
            b"auto" => families.auto = true,
            _ => return Err(usage()),
        }
    }
    context.global.dns_families = families;
    Ok(())
}

pub(super) fn profiling_tasks(context: &mut Context, statement: &Statement) -> KeywordResult {
    let profiling = &mut context.global.profiling;
    let mut at = 1;
    loop {
        match statement.arg(at) {
            b"on" => profiling.tasks = TaskProfiling::On,
            b"auto" => profiling.tasks = TaskProfiling::Auto,
            b"off" => profiling.tasks = TaskProfiling::Off,
            b"lock" => profiling.locks = true,
            b"no-lock" => profiling.locks = false,
            b"memory" => profiling.memory = true,
            b"no-memory" => profiling.memory = false,
            _ => break,
        }
        at += 1;
    }
    let left = statement.arg(at);
    if at == 1 || !left.is_empty() {
        return Err(alert(&[
            b"'",
            statement.arg(0),
            b"' expects a combination of either 'on', 'auto', 'off', 'lock', 'no-lock', 'memory', \
              or 'no-memory', but got '",
            left,
            b"'.",
        ]));
    }
    Ok(())
}

pub(super) fn resolvers_disabled(context: &mut Context, statement: &Statement) -> KeywordResult {
    context.global.httpclient.resolvers_disabled = switch(statement, true)?;
    Ok(())
}

pub(super) fn resolvers_id(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    context.global.httpclient.resolvers_id = Some(statement.arg(1).to_vec());
    Ok(())
}

pub(super) fn resolvers_prefer(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    context.global.httpclient.prefer = Some(match statement.arg(1) {
        b"ipv4" => AddressFamily::Ipv4,
        b"ipv6" => AddressFamily::Ipv6,
        _ => {
            let keyword = statement.arg(0);
            let parts: &[&[u8]] = &[b"'", keyword, b"' expects 'ipv4' or 'ipv6' as argument."];
            return Err(said(context, parts));
        }
    });
    Ok(())
}

pub(super) fn ssl_verify(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    context.global.httpclient.ssl_configured = true;
    context.global.httpclient.ssl_verify = match statement.arg(1) {
        b"none" => ServerVerify::None,
        b"required" => ServerVerify::Required,
        _ => {
            let keyword = statement.arg(0);
            let parts: &[&[u8]] = &[
                b"'",
                keyword,
                b"' expects 'none' or 'required' as argument.",
            ];
            return Err(said(context, parts));
        }
    };
    Ok(())
}

pub(super) fn ca_file(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    context.global.httpclient.ssl_configured = true;
    context.global.httpclient.ca_file = Some(statement.arg(1).to_vec());
    Ok(())
}

/// The word that `httpclient.retries` and `httpclient.timeout.connect` need.
fn integer_argument<'s>(
    context: &mut Context,
    statement: &'s Statement,
) -> Result<&'s [u8], KeywordError> {
    too_many(statement, 1)?;
    match statement.arg(1) {
        [] => {
            let keyword = statement.arg(0);
            let parts: &[&[u8]] = &[b"'", keyword, b"' expects an integer argument."];
            Err(said(context, parts))
        }
        value => Ok(value),
    }
}

pub(super) fn retries(context: &mut Context, statement: &Statement) -> KeywordResult {
    let value = integer_argument(context, statement)?;
    context.global.httpclient.retries = atol(value) as i32;
    Ok(())
}

pub(super) fn connect_timeout(context: &mut Context, statement: &Statement) -> KeywordResult {
    let value = integer_argument(context, statement)?;
    let millis = quoted_time(context, statement.arg(0), value)?;
    context.global.httpclient.connect_timeout_ms = millis;
    Ok(())
}
