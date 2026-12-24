//! `stick-table` and `stick` lines.
//! C: stick_table.c: parse_stick_table(), cfgparse-listen.c:
//! proxy_parse_stick(), proxy.c: resolve_stick_rule()

use hap_core::number::{atol, strtol};
use hap_core::units::{TimeError, parse_size_u32};
use hap_sample::Expr;
use hap_sample::acl::Condition;
use hap_sample::expr::ArgContext;
use hap_sample::place::{source_names, val};
use hap_sample::{Cast, SmpType};

use super::keywords::{Failure, Line, Outcome, Table, alert};
use super::sample::with_env;
use super::switching::{condition, warn_conflicts};
use super::{Caps, Proxy};
use crate::global::time;
use crate::parse::{Context, Statement};

/// The keywords of this module.
pub(super) const KEYWORDS: Table = &[("stick-table", stick_table), ("stick", stick)];

/// What the keys of a table are (`stktable_types`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyType {
    Integer,
    Ip,
    Ipv6,
    Str,
    Binary,
}

impl KeyType {
    pub fn name(self) -> &'static str {
        match self {
            KeyType::Integer => "integer",
            KeyType::Ip => "ip",
            KeyType::Ipv6 => "ipv6",
            KeyType::Str => "string",
            KeyType::Binary => "binary",
        }
    }

    /// The sample type a value has as a key.
    pub fn sample_type(self) -> SmpType {
        match self {
            KeyType::Integer => SmpType::Sint,
            KeyType::Ip => SmpType::Ipv4,
            KeyType::Ipv6 => SmpType::Ipv6,
            KeyType::Str => SmpType::Str,
            KeyType::Binary => SmpType::Bin,
        }
    }

    fn of(word: &[u8]) -> Option<KeyType> {
        Some(match word {
            b"integer" => KeyType::Integer,
            b"ip" | b"ipv4" => KeyType::Ip,
            b"ipv6" => KeyType::Ipv6,
            b"string" => KeyType::Str,
            b"binary" => KeyType::Binary,
            _ => return None,
        })
    }

    /// The key size without `len`, and whether `len` may change it.
    fn size(self) -> (u64, bool) {
        match self {
            KeyType::Integer | KeyType::Ip => (4, false),
            KeyType::Ipv6 => (16, false),
            KeyType::Str | KeyType::Binary => (32, true),
        }
    }

    /// Whether values of `expr` can be keys (`stktable_compatible_sample()`).
    pub(crate) fn accepts(self, expr: &Expr) -> bool {
        expr.output_type().cast_to(self.sample_type()) != Cast::No
    }
}

/// What an entry of a table can hold, in the order of the reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataType {
    ServerId,
    Gpt0,
    Gpc0,
    Gpc0Rate,
    ConnCnt,
    ConnRate,
    ConnCur,
    SessCnt,
    SessRate,
    HttpReqCnt,
    HttpReqRate,
    HttpErrCnt,
    HttpErrRate,
    BytesInCnt,
    BytesInRate,
    BytesOutCnt,
    BytesOutRate,
    Gpc1,
    Gpc1Rate,
    ServerKey,
    HttpFailCnt,
    HttpFailRate,
    Gpt,
    Gpc,
    GpcRate,
    GlitchCnt,
    GlitchRate,
}

impl DataType {
    /// The most bytes one element takes in a message between peers.
    fn wire_size(self) -> u32 {
        use DataType as D;
        match self {
            D::Gpc0Rate
            | D::ConnRate
            | D::SessRate
            | D::HttpReqRate
            | D::HttpErrRate
            | D::BytesInRate
            | D::BytesOutRate
            | D::Gpc1Rate
            | D::HttpFailRate
            | D::GpcRate
            | D::GlitchRate => 15,
            D::BytesInCnt | D::BytesOutCnt => 9,
            _ => 5,
        }
    }
}

/// The argument a data type takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Takes {
    Nothing,
    /// The period of a rate.
    Period,
    /// A number of elements.
    Elements,
    ElementsAndPeriod,
}

const DATA_TYPES: &[(&str, DataType, Takes)] = {
    use DataType as D;
    use Takes::{Elements, ElementsAndPeriod, Nothing, Period};
    &[
        ("server_id", D::ServerId, Nothing),
        ("gpt0", D::Gpt0, Nothing),
        ("gpc0", D::Gpc0, Nothing),
        ("gpc0_rate", D::Gpc0Rate, Period),
        ("conn_cnt", D::ConnCnt, Nothing),
        ("conn_rate", D::ConnRate, Period),
        ("conn_cur", D::ConnCur, Nothing),
        ("sess_cnt", D::SessCnt, Nothing),
        ("sess_rate", D::SessRate, Period),
        ("http_req_cnt", D::HttpReqCnt, Nothing),
        ("http_req_rate", D::HttpReqRate, Period),
        ("http_err_cnt", D::HttpErrCnt, Nothing),
        ("http_err_rate", D::HttpErrRate, Period),
        ("bytes_in_cnt", D::BytesInCnt, Nothing),
        ("bytes_in_rate", D::BytesInRate, Period),
        ("bytes_out_cnt", D::BytesOutCnt, Nothing),
        ("bytes_out_rate", D::BytesOutRate, Period),
        ("gpc1", D::Gpc1, Nothing),
        ("gpc1_rate", D::Gpc1Rate, Period),
        ("server_key", D::ServerKey, Nothing),
        ("http_fail_cnt", D::HttpFailCnt, Nothing),
        ("http_fail_rate", D::HttpFailRate, Period),
        ("gpt", D::Gpt, Elements),
        ("gpc", D::Gpc, Elements),
        ("gpc_rate", D::GpcRate, ElementsAndPeriod),
        ("glitch_cnt", D::GlitchCnt, Nothing),
        ("glitch_rate", D::GlitchRate, Period),
    ]
};

/// One data type a table stores.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Store {
    pub data: DataType,
    /// 1 but for the arrays.
    pub elements: u32,
    /// Of a rate, in milliseconds.
    pub period: u32,
}

/// How `srvkey` names the servers in entries.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum ServerKeyType {
    #[default]
    Name,
    Address,
}

/// A `stick-table`.
#[derive(Debug, Clone)]
pub struct StickTable {
    pub name: Vec<u8>,
    pub key_type: KeyType,
    pub key_size: u64,
    /// Entries.
    pub size: u32,
    /// Milliseconds; 0 keeps entries for ever.
    pub expire: u32,
    pub no_purge: bool,
    pub receive_only: bool,
    pub server_key: ServerKeyType,
    /// The `peers` section it is synchronized with.
    pub peers: Option<Vec<u8>>,
    /// The table its updates are also written to.
    pub write_to: Option<Vec<u8>>,
    pub bytes_rate_factor: u32,
    pub stores: Vec<Store>,
    pub file: Vec<u8>,
    pub line: u32,
}

impl StickTable {
    /// Adds `data` if it is not there (`stktable_alloc_data_type()` without
    /// arguments).
    pub(crate) fn also_store(&mut self, data: DataType) {
        if !self.stores(data) {
            self.stores.push(Store {
                data,
                elements: 1,
                period: 0,
            });
        }
    }

    /// About how many bytes an update of one entry takes between peers, which
    /// must fit in a buffer (`proto_size`, an `int`).
    fn message_size(&self) -> i32 {
        let data: u32 = self
            .stores
            .iter()
            .map(|s| s.elements * s.data.wire_size())
            .sum();
        // The header, the update and expiry numbers, and the length of the
        // whole and of a string.
        let fixed = 2 + 5 + 8;
        let key = if self.key_type == KeyType::Str {
            5
        } else {
            self.key_size as i32
        };
        (data as i32 + fixed).wrapping_add(key)
    }

    fn stores(&self, data: DataType) -> bool {
        self.stores.iter().any(|s| s.data == data)
    }
}

/// What a `stick` line does with its key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StickKind {
    Match,
    Store,
    /// `on`
    MatchAndStore,
    StoreResponse,
}

/// A `stick` line.
#[derive(Debug, Clone)]
pub struct StickRule {
    pub kind: StickKind,
    pub key: Box<Expr>,
    /// The table, if not that of the proxy.
    pub table: Option<Vec<u8>>,
    pub condition: Option<Condition>,
}

/// The line is wrong and has been said so.
struct Refused;

fn lossy(text: &[u8]) -> std::borrow::Cow<'_, str> {
    String::from_utf8_lossy(text)
}

/// The messages of a `stick-table` line.
struct Lines<'a, 'c> {
    context: &'a mut Context<'c>,
    keyword: Vec<u8>,
}

impl Lines<'_, '_> {
    /// `keyword: ...`, refused.
    fn refuse(&mut self, rest: &[&[u8]]) -> Refused {
        self.context
            .alert(&[b" : ", &self.keyword, b": ", &rest.concat()]);
        Refused
    }

    fn unexpected(&mut self, text: &[u8], at: usize, option: &[u8]) -> Refused {
        // The NUL at the end of a word ends the reference's message too.
        let Some(bad) = text.get(at..=at) else {
            return self.refuse(&[b"unexpected character '"]);
        };
        self.refuse(&[
            b"unexpected character '",
            bad,
            b"' in argument of '",
            option,
            b"'.",
        ])
    }

    fn size(&mut self, text: &[u8], option: &[u8]) -> Result<u32, Refused> {
        parse_size_u32(text).map_err(|at| self.unexpected(text, at, option))
    }

    fn needs(&mut self, text: &[u8], option: &[u8]) -> Result<(), Refused> {
        if text.is_empty() {
            return Err(self.refuse(&[b"missing argument after '", option, b"'."]));
        }
        Ok(())
    }
}

/// `parse_stick_table()`: the words from `start` on describe the table `name`.
/// Messages call the keyword `statement.arg(0)`.
pub(crate) fn parse_stick_table(
    context: &mut Context,
    statement: &Statement,
    start: usize,
    name: &[u8],
) -> Result<StickTable, ()> {
    let keyword = statement.arg(0).to_vec();
    let mut lines = Lines { context, keyword };
    table_options(&mut lines, statement, start, name).map_err(|Refused| ())
}

fn table_options(
    lines: &mut Lines,
    statement: &Statement,
    start: usize,
    name: &[u8],
) -> Result<StickTable, Refused> {
    let mut table = StickTable {
        name: name.to_vec(),
        key_type: KeyType::Ip,
        key_size: 0,
        size: 0,
        expire: 0,
        no_purge: false,
        receive_only: false,
        server_key: ServerKeyType::default(),
        peers: None,
        write_to: None,
        bytes_rate_factor: 1,
        stores: Vec::new(),
        file: lines.context.file.to_vec(),
        line: lines.context.line,
    };
    let mut typed = false;
    let mut at = start;
    loop {
        let option = statement.arg(at);
        if option.is_empty() {
            break;
        }
        at += 1;
        let value = statement.arg(at);
        match option {
            b"size" => {
                lines.needs(value, option)?;
                table.size = lines.size(value, option)?;
                at += 1;
            }
            b"peers" => {
                lines.needs(value, option)?;
                table.peers = Some(value.to_vec());
                at += 1;
            }
            b"expire" => {
                lines.needs(value, option)?;
                table.expire = expiry(lines, value)?;
                at += 1;
            }
            b"nopurge" => table.no_purge = true,
            b"recv-only" => table.receive_only = true,
            b"type" => {
                let Some(key_type) = KeyType::of(value) else {
                    let tail = [b"unknown type '", value, b"'."].concat();
                    return Err(lines.refuse(&[&tail]));
                };
                at += 1;
                let (mut key_size, custom) = key_type.size();
                if custom && statement.arg(at) == b"len" {
                    at += 1;
                    let word = statement.arg(at);
                    let (length, used) = strtol(word, 10);
                    if used != word.len() || length == 0 {
                        lines
                            .context
                            .alert(&[b" : 'len' expects a positive integer argument."]);
                        return Err(Refused);
                    }
                    // A string is stored with the byte that ends it.
                    key_size = (length as u64).wrapping_add(u64::from(key_type == KeyType::Str));
                    at += 1;
                }
                (table.key_type, table.key_size, typed) = (key_type, key_size, true);
            }
            b"store" => {
                stores(lines, &mut table, value)?;
                at += 1;
                exclusive(lines, &table)?;
            }
            b"srvkey" => {
                table.server_key = match value {
                    b"name" => ServerKeyType::Name,
                    b"addr" => ServerKeyType::Address,
                    _ => {
                        let message = [
                            b" : ",
                            &lines.keyword[..],
                            b" : unknown server key type '",
                            value,
                            b"'.",
                        ]
                        .concat();
                        lines.context.alert(&[&message]);
                        return Err(Refused);
                    }
                };
                at += 1;
            }
            b"write-to" => {
                if value.is_empty() {
                    let keyword = lines.keyword.clone();
                    lines
                        .context
                        .alert(&[b" : ", &keyword, b" : write-to requires table name."]);
                    return Err(Refused);
                }
                table.write_to = Some(value.to_vec());
                at += 1;
            }
            b"brates-factor" => {
                lines.needs(value, option)?;
                table.bytes_rate_factor = lines.size(value, option)?;
                if !(1..=1024).contains(&table.bytes_rate_factor) {
                    return Err(lines.refuse(&[
                        b"argument '",
                        option,
                        b"' must be greater than 0 and lower or equal than 1024.",
                    ]));
                }
                at += 1;
            }
            _ => return Err(lines.refuse(&[b"unknown argument '", option, b"'."])),
        }
    }
    if table.size == 0 {
        return Err(lines.refuse(&[b"missing size."]));
    }
    if !typed {
        return Err(lines.refuse(&[b"missing type."]));
    }
    let bytes = table.message_size();
    let bufsize = lines.context.global.tune.bufsize;
    if i64::from(bytes) > i64::from(bufsize) {
        let text = format!(
            "too large key+data ({bytes} bytes on wire) for bufsize ({bufsize}). Reduce key len, \
             reduce stored data, or increase tune.bufsize."
        );
        return Err(lines.refuse(&[text.as_bytes()]));
    }
    Ok(table)
}

fn expiry(lines: &mut Lines, value: &[u8]) -> Result<u32, Refused> {
    time(lines.context, value).map_err(|error| {
        let (what, limit) = match error {
            TimeError::Overflow => ("overflow", "maximum value is 2147483647 ms (~24.8 days)"),
            TimeError::Underflow => ("underflow", "minimum non-null value is 1 ms"),
            TimeError::Invalid(at) => return lines.unexpected(value, at, b"expire"),
        };
        let head = format!(": timer {what} in argument <");
        let tail = format!("> to <expire>, {limit}.");
        let message = [
            b": ",
            &lines.keyword[..],
            head.as_bytes(),
            value,
            tail.as_bytes(),
        ]
        .concat();
        lines.context.alert(&[&message]);
        Refused
    })
}

/// The comma-separated list after `store`, as the reference walks through it:
/// what follows a `)` up to the next comma is not looked at.
fn stores(lines: &mut Lines, table: &mut StickTable, list: &[u8]) -> Result<(), Refused> {
    let mut at = 0;
    while at < list.len() {
        let start = at;
        let mut name_end = None;
        let (mut first, mut second) = (None, None);
        while at < list.len() && list[at] != b',' {
            if list[at] == b'(' {
                name_end.get_or_insert(at);
                at += 1;
                let open = at;
                let (mut end, mut last) = (None, None);
                loop {
                    let Some(&c) = list.get(at) else {
                        let name = &list[start..name_end.unwrap_or(at)];
                        return Err(lines.refuse(&[
                            b"missing closing parenthesis after store option '",
                            name,
                            b"'.",
                        ]));
                    };
                    if c == b')' {
                        break;
                    }
                    if c == b',' {
                        end.get_or_insert(at);
                        last = Some(at + 1);
                    }
                    at += 1;
                }
                first = Some(&list[open..end.unwrap_or(at)]);
                second = last.map(|from| &list[from..at]).or(second);
            }
            at += 1;
        }
        let name = &list[start..name_end.unwrap_or(at.min(list.len()))];
        at += 1;
        store(lines, table, name, first, second)?;
    }
    Ok(())
}

fn store(
    lines: &mut Lines,
    table: &mut StickTable,
    name: &[u8],
    first: Option<&[u8]>,
    second: Option<&[u8]>,
) -> Result<(), Refused> {
    // An old name of `server_key`.
    let wanted: &[u8] = if name == b"server_name" {
        b"server_key"
    } else {
        name
    };
    let found = DATA_TYPES.iter().find(|(n, ..)| n.as_bytes() == wanted);
    let Some(&(_, data, takes)) = found else {
        return Err(lines.refuse(&[b"unknown store option '", name, b"'."]));
    };
    if table.stores(data) {
        let message = [
            b": ",
            &lines.keyword[..],
            b": store option '",
            name,
            b"' already enabled, ignored.",
        ]
        .concat();
        lines.context.warning(&[&message]);
        return Ok(());
    }
    let option = |what: &str| [what.as_bytes(), b" store option '", name, b"'."].concat();
    let mut arg = first;
    let mut elements = 1;
    if matches!(takes, Takes::Elements | Takes::ElementsAndPeriod) {
        let Some(count) = arg else {
            return Err(lines.refuse(&[&option("missing argument to")]));
        };
        elements = atol(count) as u32;
        if !(1..=100).contains(&elements) {
            return Err(lines.refuse(&[&option("array size is out of allowed range (1-100) for")]));
        }
        arg = second;
    }
    let mut period = 0;
    if matches!(takes, Takes::Period | Takes::ElementsAndPeriod) {
        let Some(text) = arg else {
            return Err(lines.refuse(&[&option("missing argument to")]));
        };
        period = time(lines.context, text)
            .map_err(|_| lines.refuse(&[&option("error when processing")]))?;
    } else if arg.is_some() {
        return Err(lines.refuse(&[&option("unexpected argument to")]));
    }
    table.stores.push(Store {
        data,
        elements,
        period,
    });
    Ok(())
}

/// Data types which stand for each other cannot both be stored.
fn exclusive(lines: &mut Lines, table: &StickTable) -> Result<(), Refused> {
    use DataType as D;
    let pairs: [(D, &[D], &str, &str); 3] = [
        (D::Gpt, &[D::Gpt0], "gpt", "gpt0"),
        (D::Gpc, &[D::Gpc0, D::Gpc1], "gpc", "gpc[0/1]"),
        (
            D::GpcRate,
            &[D::Gpc0Rate, D::Gpc1Rate],
            "gpc_rate",
            "gpc[0/1]_rate",
        ),
    ];
    for (array, singles, name, others) in pairs {
        if table.stores(array) && singles.iter().any(|&s| table.stores(s)) {
            let text = format!(
                "simultaneous usage of '{name}' and '{others}' in a same table is not permitted as \
                 '{name}' overrides '{others}'."
            );
            return Err(lines.refuse(&[text.as_bytes()]));
        }
    }
    Ok(())
}

/// `stick-table type <type> size <size> ...`
fn stick_table(line: &mut Line) -> Outcome {
    if line.proxy.caps.contains(Caps::DEF) {
        return Err(alert(&[
            b"'",
            line.arg(0),
            b"' is not supported in 'defaults' section.",
        ]));
    }
    let name = line.proxy.name.clone();
    let taken = line
        .context
        .proxies
        .list
        .iter()
        .chain(std::iter::once(&*line.proxy))
        .find(|p| p.table.as_ref().is_some_and(|t| t.name == name));
    if let Some(other) = taken
        && let Some(table) = &other.table
    {
        let message = format!(
            "stick-table name '{}' conflicts with table declared in {} '{}' at {}:{}.",
            lossy(&name),
            other.type_name(),
            lossy(&other.name),
            lossy(&table.file),
            table.line
        );
        return Err(Failure::Alert(message.into_bytes()));
    }
    let table = parse_stick_table(line.context, line.statement, 1, &name)
        .map_err(|()| Failure::Reported)?;
    line.proxy.table = Some(table);
    line.context.not_served(b"stick-table");
    Ok(())
}

/// `stick {on|match|store|store-request|store-response} <expr> ...`
fn stick(line: &mut Line) -> Outcome {
    if line.proxy.caps.contains(Caps::DEF) {
        return Err(alert(&[
            b"'",
            line.arg(0),
            b"' is not supported in 'defaults' section.",
        ]));
    }
    if line.warn_without(Caps::BE, "") {
        return Ok(());
    }
    let kind = match line.arg(1) {
        b"store" | b"store-request" => StickKind::Store,
        b"store-response" => StickKind::StoreResponse,
        b"match" => StickKind::Match,
        b"on" => StickKind::MatchAndStore,
        _ => {
            return Err(alert(&[
                b"'",
                line.arg(0),
                b"' expects 'on', 'match', or 'store'.",
            ]));
        }
    };
    let keyword = line.arg(0).to_vec();
    let words: Vec<&[u8]> = line.statement.args_from(0).collect();
    let word = |i: usize| line.statement.arg(i);
    let refused = |rest: &[&[u8]]| alert(&[b"'", &keyword, b"': ", &rest.concat()]);
    if word(2).is_empty() {
        return Err(alert(&[b"'", &keyword, b"' expects a fetch method."]));
    }
    let mut at = 2;
    let key = with_env(line.context, line.proxy, ArgContext::Stk, |env| {
        Expr::parse(&words, &mut at, env)
    })
    .map_err(|error| refused(&[error.as_bytes()]))?;
    let response = kind == StickKind::StoreResponse;
    let places = if response {
        val::BE_STO_RUL
    } else {
        val::BE_SET_SRV
    };
    if key.fetch.places() & places == 0 {
        let tail = format!(
            "fetch method '{}' extracts information from '{}', none of which is available {}.",
            key.fetch.name,
            source_names(key.fetch.use_bits),
            if response {
                "for 'store-response'"
            } else {
                "during request"
            }
        );
        return Err(refused(&[tail.as_bytes()]));
    }
    let mut table = None;
    if word(at) == b"table" {
        table = Some(word(at + 1).to_vec());
        at += 2;
    }
    let next = word(at);
    let mut built = None;
    if matches!(next, b"if" | b"unless") {
        let rest = words.get(at..).unwrap_or_default();
        let parsed = condition(line.context, line.proxy, rest).map_err(|error| {
            refused(&[
                b"error detected while parsing sticking condition : ",
                error.as_bytes(),
                b".",
            ])
        })?;
        warn_conflicts(line.context, &parsed, places);
        built = Some(parsed);
    } else if !next.is_empty() {
        return Err(refused(&[b"unknown keyword '", next, b"'."]));
    }
    let rule = StickRule {
        kind,
        key: Box::new(key),
        table,
        condition: built,
    };
    if response {
        line.proxy.store_response_rules.push(rule);
    } else {
        line.proxy.stick_rules.push(rule);
    }
    line.context.not_served(b"stick");
    Ok(())
}

/// The table `name`, or that of `proxy` without one, among the frontends and
/// backends `list` (`stktable_find_by_name()`).
pub(crate) fn find_table<'a>(
    list: &'a [Proxy],
    proxy: &'a Proxy,
    name: Option<&[u8]>,
) -> Option<&'a StickTable> {
    match name {
        Some(name) => list
            .iter()
            .filter_map(|p| p.table.as_ref())
            .find(|t| t.name == name),
        None => proxy.table.as_ref(),
    }
}

#[cfg(test)]
mod tests;
