//! `show stat`, `show info`, `show schema json` and `clear counters`: the
//! values they report and the three forms they take.
//! C: stats.c, stats-json.c

pub(crate) mod columns;
pub(crate) mod info;
pub(crate) mod proxy;
mod tasks;

use hap_config::bind::AccessLevel;
use hap_core::encode::{CsvLines, CsvQuote, csv_encode};

use super::command::{Answer, Args, Client, Command, Reply, Severity, error};
use super::proxies::find;
use super::servers::target;
use crate::runtime::counters::Backend;
use hap_config::proxy::Caps;

pub(super) const COMMANDS: &[Command] = &[
    Command::new(
        &["dump", "stats-file"],
        "dump stats-file                         : dump stats for restore",
        dump_stats_file,
    ),
    Command::new(
        &["clear", "counters"],
        "clear counters [all|server <bk>/<srv> [force]] : clear max statistics counters (or all, \
         or one server's)",
        clear_counters,
    ),
    Command::new(
        &["show", "info"],
        "show info [desc|json|typed|float]*      : report information about the running process",
        show_info,
    ),
    Command::new(
        &["show", "stat"],
        "show stat [desc|json|no-maint|typed|up]*: report counters for each proxy and server",
        show_stat,
    ),
    Command::new(
        &["show", "schema", "json"],
        "show schema json                        : report schema used for stats",
        show_schema,
    ),
];

/// What a value is about, as typed and JSON output tag it: its origin, its
/// nature and its scope, by the letters of the typed form.
type Tags = [u8; 3];

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Value {
    S32(i32),
    U32(u32),
    U64(u64),
    Float(f64),
    Str(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Field {
    tags: Tags,
    value: Value,
}

/// A number which is measured (`MGP`).
const GAUGE: Tags = *b"MGP";
const COUNTER: Tags = *b"MCP";
const RATE: Tags = *b"MRP";
const MAXIMUM: Tags = *b"MMP";
const AVERAGE: Tags = *b"MaP";
const DURATION: Tags = *b"MDP";
/// Text which is no key and no metric (`FN_OUTPUT`).
const OUTPUT: Tags = *b"MOP";

impl Field {
    pub(crate) fn value(&self) -> &Value {
        &self.value
    }

    /// Whether it counts (`FN_COUNTER`).
    pub(crate) fn counts(&self) -> bool {
        self.tags[1] == b'C'
    }

    /// The values of C's `mkf_u32`, which cuts to 32 bits.
    fn u32(tags: Tags, value: u64) -> Field {
        Field {
            tags,
            value: Value::U32(value as u32),
        }
    }

    fn u64(tags: Tags, value: u64) -> Field {
        Field {
            tags,
            value: Value::U64(value),
        }
    }

    fn str(tags: Tags, value: impl Into<Vec<u8>>) -> Field {
        Field {
            tags,
            value: Value::Str(value.into()),
        }
    }

    /// The value without its type, as CSV and `show info` write it.
    fn raw(&self, out: &mut Vec<u8>) {
        match &self.value {
            Value::S32(v) => out.extend_from_slice(v.to_string().as_bytes()),
            Value::U32(v) => out.extend_from_slice(v.to_string().as_bytes()),
            Value::U64(v) => out.extend_from_slice(v.to_string().as_bytes()),
            Value::Float(v) => out.extend_from_slice(float(*v).as_bytes()),
            Value::Str(v) => csv_encode(
                out,
                v,
                CsvQuote::IfNeeded,
                CsvLines::JoinAndTrim,
                usize::MAX / 2,
            ),
        }
    }

    /// `type:value`
    fn typed(&self, out: &mut Vec<u8>) {
        let name = match self.value {
            Value::S32(_) => "s32:",
            Value::U32(_) => "u32:",
            Value::U64(_) => "u64:",
            Value::Float(_) => "flt:",
            Value::Str(_) => "str:",
        };
        out.extend_from_slice(name.as_bytes());
        match &self.value {
            // Unlike CSV nothing is quoted.
            Value::Str(v) => out.extend_from_slice(v),
            _ => self.raw(out),
        }
    }

    /// `OriginNatureScopeV:`
    fn typed_tags(&self, out: &mut Vec<u8>, shared: bool) {
        out.extend_from_slice(&self.tags);
        out.push(if shared { b'P' } else { b'V' });
        out.push(b':');
    }

    /// `"tags":{...},"value":{...}}`
    fn json(&self, out: &mut Vec<u8>) {
        let [origin, nature, scope] = self.tags;
        let origin = match origin {
            b'M' => "Metric",
            b'S' => "Status",
            b'K' => "Key",
            b'C' => "Config",
            b'P' => "Product",
            _ => "Unknown",
        };
        let nature = match nature {
            b'G' => "Gauge",
            b'L' => "Limit",
            b'm' => "Min",
            b'M' => "Max",
            b'R' => "Rate",
            b'C' => "Counter",
            b'D' => "Duration",
            b'A' => "Age",
            b'T' => "Time",
            b'N' => "Name",
            b'O' => "Output",
            b'a' => "Avg",
            _ => "Unknown",
        };
        let scope = match scope {
            b'P' => "Process",
            b'S' => "Service",
            b's' => "System",
            b'C' => "Cluster",
            _ => "Unknown",
        };
        out.extend_from_slice(
            format!(
                "\"tags\":{{\"origin\":\"{origin}\",\"nature\":\"{nature}\",\
                 \"scope\":\"{scope}\"}},\"value\":{{\"type\":"
            )
            .as_bytes(),
        );
        let (kind, quote) = match self.value {
            Value::S32(_) => ("s32", ""),
            Value::U32(_) => ("u32", ""),
            Value::U64(_) => ("u64", ""),
            Value::Float(_) => ("flt", ""),
            Value::Str(_) => ("str", "\""),
        };
        out.extend_from_slice(format!("\"{kind}\",\"value\":{quote}").as_bytes());
        // C escapes nothing.
        match &self.value {
            Value::Str(v) => out.extend_from_slice(v),
            _ => self.raw(out),
        }
        out.extend_from_slice(quote.as_bytes());
        out.push(b'}');
    }
}

/// A row of CSV or typed output as C builds it in a buffer of
/// `tune.bufsize`: what does not fit is left out piece by piece
/// (`chunk_appendf`), and a fixed string that does not fit ends the row
/// (`chunk_strcat`).
struct Row {
    data: Vec<u8>,
    size: usize,
}

impl Row {
    fn new(size: usize) -> Row {
        Row {
            data: Vec::new(),
            size,
        }
    }

    fn append(&mut self, piece: &[u8]) {
        if piece.len() < self.size - self.data.len() {
            self.data.extend_from_slice(piece);
        }
    }

    #[must_use]
    fn end(&mut self, text: &[u8]) -> bool {
        let fits = self.data.len() + text.len() < self.size;
        if fits {
            self.data.extend_from_slice(text);
        }
        fits
    }
}

/// `%f` without the zeros which say nothing (`flt_trim`).
fn float(value: f64) -> String {
    let text = format!("{value:.6}");
    let trimmed = text.trim_end_matches('0');
    trimmed.trim_end_matches('.').to_string()
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Format {
    #[default]
    Plain,
    Typed,
    Json,
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Form {
    pub(crate) format: Format,
    /// `desc`
    pub(crate) descriptions: bool,
}

fn show_info(client: &mut Client, args: &Args<'_>) -> Answer {
    let mut form = Form::default();
    let mut floats = false;
    for at in (2..).take_while(|&at| !args.get(at).is_empty()) {
        match args.get(at) {
            b"typed" => form.format = Format::Typed,
            b"json" => form.format = Format::Json,
            b"desc" => form.descriptions = true,
            b"float" => floats = true,
            _ => {}
        }
    }
    Ok(Reply::Output(info::dump(&client.shared, form, floats)))
}

/// What `show stat` is to show.
pub(crate) struct Selection {
    /// Only the proxy of this number, -1 for all, with only those kinds
    /// (`1 << type`) and only the listener or server of this number, -1 for
    /// all.
    pub(crate) bound: Option<(i32, i32, i32)>,
    pub(crate) hide_maintenance: bool,
    pub(crate) hide_down: bool,
    /// Addresses, cookies and algorithms are shown.
    pub(crate) legends: bool,
}

/// `atoi()`
fn atoi(text: &[u8]) -> i32 {
    hap_core::number::atol(text) as i32
}

fn show_stat(client: &mut Client, args: &Args<'_>) -> Answer {
    let shared = &client.shared;
    let mut at = 2;
    let mut selection = Selection {
        bound: None,
        hide_maintenance: false,
        hide_down: false,
        legends: client.line_level != AccessLevel::User,
    };
    let mut resolvers = false;
    if args.get(at) == b"domain" {
        at += 1;
        match args.get(at) {
            b"proxy" => at += 1,
            b"resolvers" => {
                resolvers = true;
                at += 1;
            }
            _ => return Err(error("Invalid statistics domain.\n")),
        }
    }
    if !resolvers && (0..3).all(|n| !args.get(at + n).is_empty()) {
        let name = args.get(at);
        let id = match find(shared, name, Caps::empty()) {
            Some(proxy) => shared.proxies[proxy].uuid as i32,
            None => atoi(name),
        };
        if id == 0 {
            return Err(error("No such proxy.\n"));
        }
        selection.bound = Some((id, atoi(args.get(at + 1)), atoi(args.get(at + 2))));
        at += 3;
    }
    let mut form = Form::default();
    for at in (at..).take_while(|&at| !args.get(at).is_empty()) {
        match args.get(at) {
            b"typed" => form.format = Format::Typed,
            b"json" => form.format = Format::Json,
            b"desc" => form.descriptions = true,
            b"no-maint" => selection.hide_maintenance = true,
            b"up" => selection.hide_down = true,
            _ => {}
        }
    }
    Ok(Reply::Output(if resolvers {
        proxy::resolvers(shared, form)
    } else {
        proxy::dump(shared, &selection, form)
    }))
}

fn dump_stats_file(client: &mut Client, _: &Args<'_>) -> Answer {
    Ok(Reply::Output(crate::stats_file::dump(&client.shared)))
}

/// `show schema json`
pub(crate) const SCHEMA: &[u8] = include_bytes!("schema.json");

fn show_schema(_: &mut Client, _: &Args<'_>) -> Answer {
    Ok(Reply::Output(SCHEMA.to_vec()))
}

fn clear_counters(client: &mut Client, args: &Args<'_>) -> Answer {
    if args.get(2) == b"server" {
        client.require(AccessLevel::Admin)?;
        let at = target(client, args.get(3))?;
        let counters = &client.shared.states[at.proxy].servers[at.server].counters;
        if args.get(4) != b"force" && counters.is_shared() {
            return Err(Reply::Message(
                Severity::Err,
                b"Server counters are stored in a shared-memory stats file; clearing them \
                  breaks monotonicity for monitoring tools and affects all attached \
                  processes. Append 'force' to clear anyway.\n"
                    .to_vec(),
            ));
        }
        counters.lock().reset();
        return Ok(Reply::Message(
            Severity::Notice,
            b"Server counters cleared.\n".to_vec(),
        ));
    }
    let all = args.get(2) == b"all";
    client.require(AccessLevel::Operator)?;
    if all {
        client.require(AccessLevel::Admin)?;
    }
    let shared = &client.shared;
    let back = |counters: &mut Backend| {
        if all {
            counters.reset();
        } else {
            counters.reset_max();
            counters.reset_protocols();
        }
    };
    let front = |counters: &mut crate::runtime::counters::Frontend| {
        if all {
            counters.reset();
        } else {
            counters.reset_max();
            counters.reset_protocols();
        }
    };
    shared.quic.clear_counters();
    for state in &shared.states {
        back(&mut state.back.lock());
        front(&mut state.front.lock());
        state.h1_front.reset();
        state.h1_back.reset();
        for server in &state.servers {
            back(&mut server.counters.lock());
        }
    }
    if all {
        shared.resolvers.clear_counters();
    }
    for listener in &shared.listeners {
        front(&mut listener.counters.lock());
    }
    let mut totals = shared.totals.lock();
    totals.conn_rate.max = 0;
    totals.session_rate.max = 0;
    Ok(Reply::Silent)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields_in_their_three_forms() {
        let field = Field::str(*b"KNS", "a,b");
        let mut out = Vec::new();
        field.raw(&mut out);
        out.push(b' ');
        field.typed_tags(&mut out, false);
        field.typed(&mut out);
        assert_eq!(out, b"\"a,b\" KNSV:str:a,b");
        out.clear();
        field.json(&mut out);
        assert_eq!(
            String::from_utf8_lossy(&out),
            "\"tags\":{\"origin\":\"Key\",\"nature\":\"Name\",\"scope\":\"Service\"},\
             \"value\":{\"type\":\"str\",\"value\":\"a,b\"}"
        );
    }

    #[test]
    fn floats_lose_their_zeros() {
        assert_eq!(float(1.5), "1.5");
        assert_eq!(float(2.0), "2");
        assert_eq!(float(0.000001), "0.000001");
    }
}
