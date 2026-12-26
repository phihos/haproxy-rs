//! The `ocsp-update.*` keywords of the `global` section.
//! C: ssl_ocsp.c: cfg_kws

use hap_core::addr::{AddrOpts, AddrRequest, ParsedAddr, parse_address};
use hap_core::number::atol;
use hap_core::units::TimeError;

use super::{Keyword, KeywordError, KeywordResult, ParserEnv, alert, keyword, too_many, warning};
use crate::parse::{Context, Statement};

/// How responses are to be fetched. Whether they are is in the options of the
/// certificate store, which reads `ocsp-update.mode` as it loads.
#[derive(Debug, Clone)]
pub struct OcspUpdate {
    /// `ocsp-update.mindelay` and `ocsp-update.maxdelay`, in seconds.
    pub delay_min: i32,
    pub delay_max: i32,
    /// `ocsp-update.timeout`
    pub timeout_ms: u32,
    /// `ocsp-update.httpproxy`
    pub proxy: Option<ParsedAddr>,
}

impl Default for OcspUpdate {
    fn default() -> Self {
        Self {
            delay_min: 300,
            delay_max: 3600,
            timeout_ms: 10_000,
            proxy: None,
        }
    }
}

/// In C's registration order.
pub const KEYWORDS: &[Keyword] = &[
    keyword("ocsp-update.disable", disable),
    keyword("tune.ssl.ocsp-update.maxdelay", max_delay),
    keyword("ocsp-update.maxdelay", max_delay),
    keyword("tune.ssl.ocsp-update.mindelay", min_delay),
    keyword("ocsp-update.mindelay", min_delay),
    keyword("ocsp-update.mode", mode),
    keyword("ocsp-update.httpproxy", proxy),
    keyword("ocsp-update.timeout", timeout),
];

/// `on` or `off`. C's complaint about anything else is a warning, and the
/// setting stays as it was.
fn switch(statement: &Statement) -> Result<bool, KeywordError> {
    match statement.arg(1) {
        b"on" => Ok(true),
        b"off" => Ok(false),
        _ => Err(warning(&[
            b"'",
            statement.arg(0),
            b"' : expecting <on|off>",
        ])),
    }
}

fn disable(context: &mut Context, statement: &Statement) -> KeywordResult {
    context.global.tls.store.options.ocsp_update_disabled = switch(statement)?;
    Ok(())
}

fn mode(context: &mut Context, statement: &Statement) -> KeywordResult {
    context.global.tls.store.options.ocsp_update = switch(statement)?;
    Ok(())
}

/// The value of one of the two delays, `atoi()` of it.
fn delay(statement: &Statement) -> Result<i32, KeywordError> {
    let complaint = |why: &[u8]| alert(&[b"'", statement.arg(0), b"' ", why]);
    let value = statement.arg(1);
    if value.is_empty() {
        return Err(complaint(b"expects an integer argument."));
    }
    let value = atol(value) as i32;
    if value < 0 {
        return Err(complaint(b"expects a positive numeric value."));
    }
    Ok(value)
}

fn max_delay(context: &mut Context, statement: &Statement) -> KeywordResult {
    let value = delay(statement)?;
    if context.global.ocsp.delay_min > value {
        return Err(alert(&[
            b"'",
            statement.arg(0),
            b"' can not be lower than tune.ssl.ocsp-update.mindelay.",
        ]));
    }
    context.global.ocsp.delay_max = value;
    delays(context);
    Ok(())
}

fn min_delay(context: &mut Context, statement: &Statement) -> KeywordResult {
    let value = delay(statement)?;
    if value > context.global.ocsp.delay_max {
        return Err(alert(&[
            b"'",
            statement.arg(0),
            b"' can not be higher than tune.ssl.ocsp-update.maxdelay.",
        ]));
    }
    context.global.ocsp.delay_min = value;
    delays(context);
    Ok(())
}

/// The table schedules the certificates which the lines after this one load.
fn delays(context: &Context) {
    let ocsp = &context.global.ocsp;
    let table = &context.global.tls.store.ocsp;
    table.set_delays(ocsp.delay_min, ocsp.delay_max);
}

fn timeout(context: &mut Context, statement: &Statement) -> KeywordResult {
    let keyword = statement.arg(0);
    let value = statement.arg(1);
    if value.is_empty() {
        return Err(alert(&[b"'", keyword, b"' expects an integer argument."]));
    }
    let range = |what: &str, limit: &str| {
        alert(&[
            what.as_bytes(),
            b" in argument <",
            value,
            b"> to <",
            keyword,
            b">, ",
            limit.as_bytes(),
        ])
    };
    context.global.ocsp.timeout_ms = super::time(context, value).map_err(|why| match why {
        TimeError::Overflow => range(
            "timer overflow",
            "maximum value is 2147483647 ms (~24.8 days).",
        ),
        TimeError::Underflow => range("timer underflow", "minimum non-null value is 1 ms."),
        TimeError::Invalid(at) => alert(&[
            b"unsupported character '",
            value.get(at..at + 1).unwrap_or_default(),
            b"' in '",
            keyword,
            b"' (wants an integer delay).",
        ]),
    })?;
    Ok(())
}

fn proxy(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    context.global.ocsp.proxy = None;
    let parsed = {
        let request = AddrRequest {
            opts: AddrOpts::PORT_OK | AddrOpts::STREAM | AddrOpts::XPRT | AddrOpts::CONNECT,
            experimental: context.global.experimental_allowed,
            ..AddrRequest::default()
        };
        let env = ParserEnv {
            env: context.env,
            system: context.system,
            gai: context.global.getaddrinfo,
        };
        parse_address(statement.arg(1), &request, &env)
    };
    match parsed {
        Ok(parsed) => {
            context.global.experimental_used |= parsed.used_experimental;
            context.global.ocsp.proxy = Some(parsed);
            Ok(())
        }
        Err(why) => {
            context.diag.alert(
                [
                    b"ocsp-update: Failed to parse destination address in ",
                    &why[..],
                ]
                .concat(),
            );
            // C gives no message of its own.
            Err(alert(&[b"(null)"]))
        }
    }
}
