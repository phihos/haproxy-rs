//! The bandwidth limitation filters `bwlim-in` and `bwlim-out`, and the
//! `set-bandwidth-limit` action which turns one on for a stream.
//! C: flt_bwlim.c

use hap_core::msg;
use hap_core::units::{TimeUnit, parse_size_u32, parse_time};
use hap_sample::expr::Expr;
use hap_sample::place::{source_names, val};

use crate::diag::Diagnostics;
use crate::proxy::http_rules::actions::{Args, Parsed};
use crate::proxy::http_rules::{Action, RuleSet};
use crate::proxy::stick::{DataType, StickTable, accepts, find_table};
use crate::proxy::{Caps, Proxy};

/// What a filter limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// `bwlim-in`: what clients send.
    In,
    /// `bwlim-out`: what clients receive.
    Out,
}

/// How the limit applies.
#[derive(Debug, Clone)]
pub enum Sharing {
    /// Each stream has its own, which the rule may change.
    PerStream {
        /// Milliseconds.
        default_period: u32,
    },
    /// Streams with the same key share one, counted in a table.
    Shared {
        key: Box<Expr>,
        /// The table, if not that of the proxy.
        table: Option<Vec<u8>>,
    },
}

/// `filter bwlim-in|bwlim-out`
#[derive(Debug, Clone)]
pub struct BwlimFilter {
    pub direction: Direction,
    pub name: Vec<u8>,
    pub sharing: Sharing,
    /// Bytes each period; the default of a per-stream filter.
    pub limit: u32,
    /// The smallest piece forwarded.
    pub min_size: u32,
}

/// Where a `key` expression is parsed: the words and the one to start at.
pub(super) type Expression<'a> = dyn FnMut(&[&[u8]], &mut usize) -> Result<Box<Expr>, Vec<u8>> + 'a;

/// Reads `words`, which start with the filter's keyword. Returns the filter and
/// how many words it took; `warnings` get what there is to say even of a filter
/// refused. `exists` says whether the proxy has a limit of a name already
/// (`parse_bwlim_flt()`).
pub(super) fn parse_filter(
    direction: Direction,
    words: &[&[u8]],
    exists: &dyn Fn(&[u8]) -> bool,
    proxy: &[u8],
    expression: &mut Expression,
    warnings: &mut Vec<Vec<u8>>,
) -> Result<(BwlimFilter, usize), Vec<u8>> {
    let word = |i: usize| words.get(i).copied().unwrap_or_default();
    let keyword = word(0);
    let say = |tail: &[u8]| [b"'", keyword, b"' : ", tail].concat();
    let name = word(1);
    if name.is_empty() {
        return Err(say(b"a name is expected as first argument "));
    }
    if exists(name) {
        let parts = [
            b"bwlim filter '",
            name,
            b"' already declared for proxy '",
            proxy,
            b"'\n",
        ];
        return Err(parts.concat());
    }
    let mixed = || say(b"cannot mix per-stream and shared parameter");
    let (mut shared, mut per_stream) = (false, false);
    let (mut key, mut table) = (None, None);
    let (mut limit, mut min_size, mut period) = (0, 0, 0);
    let mut at = 2;
    loop {
        let option = word(at);
        let value = word(at + 1);
        let without = |what: &[u8]| say(&[what, b"' option"].concat());
        let missing = || without(&[b"the value is missing for '", option].concat());
        let size = || parse_size_u32(value).map_err(|bad| invalid(keyword, option, value, bad));
        match option {
            b"key" => {
                if per_stream {
                    return Err(mixed());
                }
                if value.is_empty() {
                    let head = [b"the sample expression is missing for '", option].concat();
                    return Err(without(&head));
                }
                shared = true;
                at += 1;
                key = Some(expression(words, &mut at)?);
                continue;
            }
            b"table" => {
                if per_stream {
                    return Err(mixed());
                }
                if value.is_empty() {
                    let head = [b"the table name is missing for '", option].concat();
                    return Err(without(&head));
                }
                shared = true;
                table = Some(value.to_vec());
            }
            b"default-period" => {
                if shared {
                    return Err(mixed());
                }
                if value.is_empty() {
                    return Err(missing());
                }
                per_stream = true;
                let parsed = parse_time(value, TimeUnit::Millis);
                warnings.extend(parsed.warning.map(trimmed));
                period = parsed.value.map_err(|error| {
                    // The reference crashes on a number out of range.
                    let at = match error {
                        hap_core::units::TimeError::Invalid(at) => at,
                        _ => 0,
                    };
                    invalid(keyword, option, value, at)
                })?;
            }
            b"limit" | b"default-limit" => {
                let ours = option == b"limit";
                if if ours { per_stream } else { shared } {
                    return Err(mixed());
                }
                if value.is_empty() {
                    return Err(missing());
                }
                if ours {
                    shared = true;
                } else {
                    per_stream = true;
                }
                limit = size()?;
            }
            b"min-size" => {
                if value.is_empty() {
                    return Err(missing());
                }
                min_size = size()?;
            }
            _ => break,
        }
        at += 2;
    }
    let sharing = if shared {
        let Some(key) = key else {
            return Err(say(b"<key> option is missing"));
        };
        if limit == 0 {
            return Err(say(b"<limit> option is missing"));
        }
        Sharing::Shared { key, table }
    } else {
        if period == 0 {
            return Err(say(b"<default-period> option is missing"));
        }
        if limit == 0 {
            return Err(say(b"<default-limit> option is missing"));
        }
        Sharing::PerStream {
            default_period: period,
        }
    };
    let filter = BwlimFilter {
        direction,
        name: name.to_vec(),
        sharing,
        limit,
        min_size,
    };
    Ok((filter, at))
}

/// The time parser ends its warnings with the newline the printer adds.
fn trimmed(mut warning: Vec<u8>) -> Vec<u8> {
    warning.pop_if(|c| *c == b'\n');
    warning
}

fn invalid(keyword: &[u8], option: &[u8], value: &[u8], at: usize) -> Vec<u8> {
    let bad = value.get(at..=at).unwrap_or_default();
    let parts = [
        b"'",
        keyword,
        b"' : invalid value for option '",
        option,
        b"' (unexpected character '",
        bad,
        b"')",
    ];
    parts.concat()
}

/// The table of a shared limit must be there, hold the rate and take the key
/// (`bwlim_check()`). The message says what is wrong.
pub(crate) fn check_filter(
    list: &[Proxy],
    shared: &[StickTable],
    proxy: &Proxy,
    filter: &BwlimFilter,
) -> Result<(), Vec<u8>> {
    let Sharing::Shared { key, table } = &filter.sharing else {
        return Ok(());
    };
    let shown = table.as_deref().unwrap_or(&proxy.name);
    let head = [b"Proxy ", &proxy.name[..], b" : "].concat();
    let found = find_table(list, shared, proxy, table.as_deref());
    let say = |before: &[u8], after: &[u8]| [&head, before, shown, after].concat();
    let Some(found) = found else {
        let after = [b"' referenced by bwlim filter '", &filter.name[..], b"'"].concat();
        return Err(say(b"unable to find table '", &after));
    };
    let (rate, name) = match filter.direction {
        Direction::In => (DataType::BytesInRate, "bytes_in_rate"),
        Direction::Out => (DataType::BytesOutRate, "bytes_out_rate"),
    };
    if !found.stores.iter().any(|s| s.data == rate) {
        let after = [
            b"' uses a data type incompatible with bwlim filter '",
            &filter.name[..],
            b"'. It must be '",
            name.as_bytes(),
            b"'",
        ];
        return Err(say(b"stick-table '", &after.concat()));
    }
    if !accepts(found.key_type, key) {
        let after = [
            b"' uses a key type incompatible with bwlim filter '",
            &filter.name[..],
            b"'",
        ];
        return Err(say(b"stick-table '", &after.concat()));
    }
    Ok(())
}

/// A limit or period of a rule.
#[derive(Debug, Clone)]
pub enum Amount {
    Constant(u32),
    Expression(Box<Expr>),
}

/// `set-bandwidth-limit <name> [limit <size>|<expr>] [period <time>|<expr>]`
#[derive(Debug, Clone)]
pub struct SetBandwidthLimit {
    pub name: Vec<u8>,
    /// `None` for the filter's default, which a constant 0 also means.
    pub limit: Option<Amount>,
    pub period: Option<Amount>,
    /// The rule set, which decides when the expressions are evaluated.
    pub(crate) set: RuleSet,
}

/// `parse_bandwidth_limit()`
pub(crate) fn action(a: &mut Args) -> Parsed {
    let name = a.peek(0);
    if name.is_empty() {
        return Err(b"missing bwlim filter name".to_vec());
    }
    a.at += 1;
    let mut rule = SetBandwidthLimit {
        name: name.to_vec(),
        limit: None,
        period: None,
        set: a.set,
    };
    let constant = |value: u32| (value != 0).then_some(Amount::Constant(value));
    loop {
        match a.peek(0) {
            b"limit" => {
                a.at += 1;
                rule.limit = match parse_size_u32(a.peek(0)) {
                    Ok(value) => {
                        a.at += 1;
                        constant(value)
                    }
                    Err(_) => Some(amount(a, "size")?),
                };
            }
            b"period" => {
                a.at += 1;
                let parsed = parse_time(a.peek(0), TimeUnit::Millis);
                if let Some(warning) = parsed.warning {
                    a.context.diag.warning(trimmed(warning));
                }
                rule.period = match parsed.value {
                    Ok(value) => {
                        a.at += 1;
                        constant(value)
                    }
                    Err(_) => Some(amount(a, "time")?),
                };
            }
            _ => break,
        }
    }
    Ok(Action::SetBandwidthLimit(Box::new(rule)))
}

fn amount(a: &mut Args, what: &str) -> Result<Amount, Vec<u8>> {
    a.expression().map(Amount::Expression).map_err(|_| {
        let before = a.word(a.at.saturating_sub(1));
        let middle = msg!("': invalid {} value or unknown fetch method '", what);
        [b"'", before, middle.as_slice(), a.peek(0), b"'"].concat()
    })
}

/// What can only be checked once the proxy, which can do `caps`, is complete
/// (`check_bwlim_action()`).
pub(crate) fn check_rule(
    diag: &mut Diagnostics,
    proxy: &Proxy,
    caps: Caps,
    rule: &SetBandwidthLimit,
) -> Result<(), Vec<u8>> {
    let Some(filter) = proxy.filters.bwlim(&rule.name) else {
        let parts = [
            b"unable to find bwlim filter '",
            &rule.name[..],
            b"' referenced by set-bandwidth-limit rule",
        ];
        return Err(parts.concat());
    };
    let key = match &filter.sharing {
        Sharing::Shared { key, .. } => Some(key),
        Sharing::PerStream { .. } => None,
    };
    let refused = |what: &str| {
        let text = msg!(
            "set-bandwidth-limit rule cannot define a {} for a shared bwlim filter",
            what
        );
        Err(text)
    };
    if key.is_some() && rule.limit.is_some() {
        return refused("limit");
    }
    if key.is_some() && rule.period.is_some() {
        return refused("period");
    }
    let places = rule.set.places(caps);
    let warn = |diag: &mut Diagnostics, expr: &Expr| {
        let (direction, missing) = match rule.set {
            RuleSet::TcpContent => (
                "request",
                caps.contains(Caps::FE)
                    && proxy.tcp.request_inspect_delay == 0
                    && expr.fetch.places() & val::FE_SES_ACC == 0,
            ),
            RuleSet::TcpResponse => (
                "response",
                caps.contains(Caps::BE)
                    && proxy.tcp.response_inspect_delay == 0
                    && expr.fetch.places() & val::BE_SRV_CON == 0,
            ),
            _ => return,
        };
        if missing {
            diag.warning(msg!(
                "{} '{}' : a 'tcp-{} content set-bandwidth-limit*' rule explicitly \
                 depending on {} contents without any 'tcp-{} inspect-delay' \
                 setting. This means that this rule will randomly find its contents. This can be \
                 fixed by setting the tcp-{} inspect-delay.",
                caps.type_name(),
                &proxy.name,
                direction,
                direction,
                direction,
                direction
            ));
        }
    };
    for (amount, what) in [(&rule.limit, "limit"), (&rule.period, "period")] {
        let Some(Amount::Expression(expr)) = amount else {
            continue;
        };
        if expr.fetch.places() & places == 0 {
            let text = msg!(
                "set-bandwidth-limit rule uses a {} extracting information from '{}', none \
                 of which is available here",
                what,
                source_names(expr.fetch.use_bits)
            );
            return Err(text);
        }
        warn(diag, expr);
    }
    if let Some(expr) = key {
        if expr.fetch.places() & places == 0 {
            let tail = msg!(
                " uses a key extracting information from '{}', none of which is available here",
                source_names(expr.fetch.use_bits)
            );
            return Err([b"bwlim filter '", &filter.name[..], tail.as_slice()].concat());
        }
        warn(diag, expr);
    }
    Ok(())
}
