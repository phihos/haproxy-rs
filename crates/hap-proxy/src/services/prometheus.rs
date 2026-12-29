//! `use-service prometheus-exporter`: the counters of the statistics in the text format of
//! Prometheus, one metric after the other over all proxies.
//! C: addons/promex/service-prometheus.c, and the modules of stick_table.c and resolvers.c

mod metrics;
mod query;

use std::io::Write;
use std::sync::Arc;

use hap_core::version;
use hap_http::message::{Block, LineFlags, StatusLine};
use hap_stick::Table;

use crate::checks::health::CheckState;
use crate::checks::status::Status as CheckStatus;
use crate::cli::stats::columns::{BE, FE, LI, PROXY, SV, inf, px};
use crate::cli::stats::proxy::{self, EXTRA, Side};
use crate::cli::stats::{self, Field, Value};
use crate::http_rules::Target;
use crate::runtime::Shared;
use crate::server::state::{self, Operational};
use crate::service::{Io, Service, Step};
use query::{BadRequest, Module, Query};

/// The room C wants free before it makes a series (`PROMEX_MAX_METRIC_LENGTH`).
const ROOM_WANTED: usize = 512;

/// What of `tune.bufsize` an empty HTX message cannot give to one block.
const BUFFER_OVERHEAD: usize = 56;

/// What logs show in the server's place.
pub(crate) const NAME: &[u8] = b"<PROMEX>";

/// Proxies and servers gone through after which others get their turn, should a long run of them
/// show nothing.
const PIECES_A_TURN: usize = 4096;

/// The states of a check which has failed or passed, by which its status is given
/// (`get_check_status_result() >= CHK_RES_FAILED`).
const CHECK_STATES: [CheckStatus; 16] = [
    CheckStatus::Analyze,
    CheckStatus::SocketError,
    CheckStatus::L4Ok,
    CheckStatus::L4Timeout,
    CheckStatus::L4Connection,
    CheckStatus::L6Ok,
    CheckStatus::L6Timeout,
    CheckStatus::L6Response,
    CheckStatus::L7Timeout,
    CheckStatus::L7Response,
    CheckStatus::L7Ok,
    CheckStatus::L7OkConditional,
    CheckStatus::L7Status,
    CheckStatus::ProcessError,
    CheckStatus::ProcessTimeout,
    CheckStatus::ProcessOk,
];

const SERVER_STATES: [&str; 5] = ["DOWN", "UP", "MAINT", "DRAIN", "NOLB"];
const LISTENER_STATES: [&str; 3] = ["WAITING", "OPEN", "FULL"];
const UP_DOWN: [&str; 2] = ["DOWN", "UP"];
const CODES: [&str; 6] = ["1xx", "2xx", "3xx", "4xx", "5xx", "other"];

/// The service of a `use-service prometheus-exporter` rule.
pub(crate) fn service(stream: &mut dyn Target) -> Box<dyn Service> {
    Box::new(Exporter {
        shared: stream.shared().clone(),
        longest: match (stream.shared().global.tune.bufsize as usize)
            .saturating_sub(BUFFER_OVERHEAD)
        {
            room if room < ROOM_WANTED => 0,
            room => room,
        },
        dump: None,
        pending: Vec::new(),
    })
}

/// The parts of the answer, in their order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part {
    Global,
    Frontend,
    Listener,
    Backend,
    Server,
    Modules,
    Done,
}

impl Part {
    fn next(self) -> Part {
        match self {
            Part::Global => Part::Frontend,
            Part::Frontend => Part::Listener,
            Part::Listener => Part::Backend,
            Part::Backend => Part::Server,
            Part::Server => Part::Modules,
            Part::Modules | Part::Done => Part::Done,
        }
    }

    fn scope(self) -> u8 {
        match self {
            Part::Global => query::GLOBAL,
            Part::Frontend => query::FRONTEND,
            Part::Listener => query::LISTENER,
            Part::Backend => query::BACKEND,
            Part::Server => query::SERVER,
            Part::Modules => query::MODULE,
            Part::Done => 0,
        }
    }
}

/// A metric which the part at hand shows.
struct Metric {
    /// The column of the statistics, the field of `show info` or the counter of a module.
    column: usize,
    name: &'static str,
    help: &'static str,
    /// The module of a protocol's counter, or of the modules' own metrics.
    module: Option<&'static str>,
}

/// What the modules' metrics are about.
enum Subjects {
    Tables(Vec<Arc<Table>>),
    /// Section, name and counters of each name server.
    Nameservers(Vec<crate::resolvers::Counted>),
}

impl Subjects {
    fn len(&self) -> usize {
        match self {
            Subjects::Tables(tables) => tables.len(),
            Subjects::Nameservers(servers) => servers.len(),
        }
    }
}

/// Where the metrics stand.
struct Dump {
    query: Query,
    part: Part,
    metrics: Vec<Metric>,
    metric: usize,
    proxy: usize,
    /// The next server, listener or subject of a module.
    item: usize,
    /// The next series of the metric is to be preceded by its help and type.
    header: bool,
    /// The listeners with counters and their proxies, in the order of the proxies, for the part
    /// about them.
    listeners: Vec<(usize, usize)>,
    /// The fields of `show info`, as they were when the answer began.
    info: Vec<Option<Field>>,
    /// The modules to show, and what the one at hand is about.
    modules: Vec<Module>,
    module: usize,
    subjects: Subjects,
    /// A series has not fitted, and nothing follows.
    stuck: bool,
}

struct Exporter {
    shared: Arc<Shared>,
    /// The longest series C's answer can take, its help and type with it.
    longest: usize,
    /// `None` until the request has been read.
    dump: Option<Dump>,
    /// What has been made and not yet found room.
    pending: Vec<u8>,
}

/// `promex_ts_val_to_str`
fn number(value: Option<&Field>) -> String {
    match value.map(Field::value) {
        Some(Value::S32(v)) => v.to_string(),
        Some(Value::U32(v)) => v.to_string(),
        Some(Value::U64(v)) => v.to_string(),
        Some(Value::Float(v)) => format!("{v:.6}"),
        Some(Value::Str(_)) | None => "NaN".to_string(),
    }
}

fn seconds(millis: f64) -> String {
    format!("{:.6}", millis / 1000.0)
}

fn flag(set: bool) -> String {
    u32::from(set).to_string()
}

/// What has been made, and whether a series was too long for C's buffer: C tries the same one
/// for ever, so that the answer stops before it, until the client goes away.
struct Output<'a> {
    text: &'a mut Vec<u8>,
    longest: usize,
    stuck: bool,
}

/// One time series. `header` is the help and whether the metric counts, on the metric's first.
/// Labels are not escaped.
fn series(
    output: &mut Output,
    (prefix, name): (&str, &str),
    header: Option<(&str, bool)>,
    labels: &[(&str, &[u8])],
    value: &str,
) {
    if output.stuck {
        return;
    }
    let out = &mut *output.text;
    let start = out.len();
    if let Some((help, counts)) = header {
        let kind = if counts { "counter" } else { "gauge" };
        // Writing to a vector cannot fail.
        let _ = write!(
            out,
            "# HELP {prefix}{name} {help}\n# TYPE {prefix}{name} {kind}\n"
        );
    }
    // Most of an answer: put together without formatting.
    out.extend_from_slice(prefix.as_bytes());
    out.extend_from_slice(name.as_bytes());
    for (at, (label, text)) in labels.iter().enumerate() {
        out.push(if at == 0 { b'{' } else { b',' });
        out.extend_from_slice(label.as_bytes());
        out.extend_from_slice(b"=\"");
        out.extend_from_slice(text);
        out.push(b'"');
    }
    if !labels.is_empty() {
        out.push(b'}');
    }
    out.push(b' ');
    out.extend_from_slice(value.as_bytes());
    out.push(b'\n');
    if out.len() - start > output.longest {
        out.truncate(start);
        output.stuck = true;
    }
}

impl Dump {
    fn new(query: Query, shared: &Shared) -> Dump {
        let modules = if query.modules.is_empty() {
            Module::ALL.to_vec()
        } else {
            query.modules.clone()
        };
        let mut dump = Dump {
            query,
            part: Part::Global,
            metrics: Vec::new(),
            metric: 0,
            proxy: 0,
            item: 0,
            header: true,
            listeners: Vec::new(),
            info: Vec::new(),
            modules,
            module: 0,
            subjects: Subjects::Tables(Vec::new()),
            stuck: false,
        };
        dump.enter(shared);
        dump
    }

    /// Makes ready for `self.part`, which has no metrics if it is not asked for.
    fn enter(&mut self, shared: &Shared) {
        self.metrics.clear();
        // What a part has read for itself is not kept through the others.
        (self.info, self.listeners) = (Vec::new(), Vec::new());
        (self.metric, self.proxy, self.item, self.header) = (0, 0, 0, true);
        if self.query.scopes & self.part.scope() == 0 {
            return;
        }
        match self.part {
            Part::Global => {
                self.info = stats::info::fields(shared, false);
                let prefix = self.prefix();
                for &(column, name) in metrics::INFO {
                    if !self.query.filtered(prefix, name) {
                        self.metrics.push(Metric {
                            column,
                            name,
                            help: crate::cli::stats::columns::INFO[column].1,
                            module: None,
                        });
                    }
                }
            }
            Part::Frontend => self.proxy_metrics(FE),
            Part::Listener => {
                for (at, listener) in shared.listeners.iter().enumerate() {
                    if let crate::Owner::Frontend { proxy, .. } = listener.owner
                        && counted_listeners(shared, proxy)
                    {
                        self.listeners.push((proxy, at));
                    }
                }
                self.listeners.sort_unstable();
                self.proxy_metrics(LI);
            }
            Part::Backend => self.proxy_metrics(BE),
            Part::Server => self.proxy_metrics(SV),
            Part::Modules => {
                self.module = 0;
                self.module_metrics(shared);
            }
            Part::Done => {}
        }
    }

    fn prefix(&self) -> &'static str {
        match self.part {
            Part::Global => "haproxy_process_",
            Part::Frontend => "haproxy_frontend_",
            Part::Listener => "haproxy_listener_",
            Part::Backend => "haproxy_backend_",
            Part::Server => "haproxy_server_",
            Part::Modules => match self.modules.get(self.module) {
                Some(Module::Resolver) => "haproxy_resolver_",
                _ => "haproxy_sticktable_",
            },
            Part::Done => "",
        }
    }

    /// The columns of the lines of `kind`, and the counters of the protocols if asked for.
    fn proxy_metrics(&mut self, kind: u8) {
        let prefix = self.prefix();
        for &(column, name, has) in metrics::PROXY {
            if has & kind == 0 {
                continue;
            }
            let name = match column {
                px::ACT if kind == SV => "active",
                px::BCK if kind == SV => "backup",
                _ => name,
            };
            if !self.query.filtered(prefix, name) {
                let help = metrics::help(column).unwrap_or(PROXY[column].description);
                self.metrics.push(Metric {
                    column,
                    name,
                    help,
                    module: None,
                });
            }
        }
        if !self.query.extra_counters {
            return;
        }
        let mut column = PROXY.len();
        for (group, has, module) in EXTRA {
            for &(name, help, _) in group {
                if has & kind != 0 && !self.query.filtered(prefix, name) {
                    self.metrics.push(Metric {
                        column,
                        name,
                        help,
                        module: Some(module),
                    });
                }
                column += 1;
            }
        }
    }

    /// The metrics of the module at `self.module`, and what they are about.
    fn module_metrics(&mut self, shared: &Shared) {
        self.metrics.clear();
        (self.metric, self.item, self.header) = (0, 0, true);
        let asked = self.query.scopes & query::MODULE != 0;
        let Some(&module) = self.modules.get(self.module).filter(|_| asked) else {
            return;
        };
        let (all, subjects) = match module {
            Module::StickTable => (
                metrics::STICK_TABLE,
                Subjects::Tables(crate::cli::tables::all(shared)),
            ),
            Module::Resolver => (
                metrics::RESOLVER,
                Subjects::Nameservers(shared.resolvers.counters()),
            ),
        };
        self.subjects = subjects;
        let prefix = self.prefix();
        for (column, &(name, help)) in all.iter().enumerate() {
            if !self.query.filtered(prefix, name) {
                self.metrics.push(Metric {
                    column,
                    name,
                    help,
                    module: Some(module.name()),
                });
            }
        }
    }

    /// Goes on to the next metric of the part.
    fn next_metric(&mut self) {
        self.metric += 1;
        (self.proxy, self.item) = (0, 0);
        let column = self.metrics.get(self.metric).map(|m| m.column);
        // The codes after the first belong to its metric.
        self.header =
            !matches!(column, Some(px::HRSP_2XX..=px::HRSP_OTHER)) || self.part == Part::Modules;
    }

    /// Appends the next piece. False once there is none.
    fn produce(&mut self, shared: &Shared, out: &mut Output) -> bool {
        if self.part == Part::Done {
            return false;
        }
        if self.metric >= self.metrics.len() {
            if self.part == Part::Modules && self.module + 1 < self.modules.len() {
                self.module += 1;
                self.module_metrics(shared);
            } else {
                self.part = self.part.next();
                self.enter(shared);
            }
            return true;
        }
        match self.part {
            Part::Global => {
                self.global(shared, out);
                self.next_metric();
                // The flag says nothing of the codes here.
                self.header = true;
            }
            Part::Modules => {
                if self.item < self.subjects.len() {
                    self.item += 1;
                    self.subject(out);
                } else {
                    self.next_metric();
                }
            }
            _ => {
                if self.proxy < shared.proxies.len() {
                    self.proxy_series(shared, out);
                } else {
                    self.next_metric();
                }
            }
        }
        true
    }

    fn global(&mut self, shared: &Shared, out: &mut Output) {
        let metric = &self.metrics[self.metric];
        let field = self.info.get(metric.column).and_then(Option::as_ref);
        let counts = metrics::counted(metric.column) || field.is_some_and(Field::counts);
        let description = shared.global.description.as_deref();
        let mut labels: Vec<(&str, &[u8])> = Vec::new();
        let value = match metric.column {
            inf::NODE | inf::MASTER_ID | inf::WORKER_ID => {
                let Some(Value::Str(text)) = field.map(Field::value) else {
                    return;
                };
                labels.push((metric.name, text));
                flag(true)
            }
            inf::DESCRIPTION => {
                if description.is_none() {
                    return;
                }
                flag(true)
            }
            inf::BUILD_INFO => {
                labels.push(("version", version::version().as_bytes()));
                flag(true)
            }
            _ => number(field),
        };
        if let Some(description) = description
            && (metric.column == inf::DESCRIPTION || self.query.description_labels)
        {
            labels.push(("desc", description));
        }
        series(
            out,
            (self.prefix(), metric.name),
            Some((metric.help, counts)),
            &labels,
            &value,
        );
    }

    /// The series of the module's metric about the subject before `self.item`.
    fn subject(&mut self, out: &mut Output) {
        let metric = &self.metrics[self.metric];
        let at = self.item - 1;
        let header = self.header.then_some((metric.help, false));
        let prefix = self.prefix();
        match &self.subjects {
            Subjects::Tables(tables) => {
                let table = &tables[at];
                let settings = table.settings();
                if settings.size == 0 {
                    return;
                }
                let value = match metric.column {
                    0 => settings.size,
                    1 => table.used(),
                    _ => table.local_update(),
                };
                let labels: [(&str, &[u8]); 2] = [
                    ("name", &settings.name),
                    ("type", settings.key_type.name().as_bytes()),
                ];
                let value = value.to_string();
                series(out, (prefix, metric.name), header, &labels, &value);
            }
            Subjects::Nameservers(servers) => {
                let server = &servers[at];
                let labels: [(&str, &[u8]); 2] = [
                    ("resolver", &server.section),
                    ("nameserver", &server.nameserver),
                ];
                let value = server.values[metric.column].to_string();
                series(out, (prefix, metric.name), header, &labels, &value);
            }
        }
        self.header = false;
    }

    /// The series of the metric about the proxy at `self.proxy`: all of the proxy's, or those of
    /// one server or listener of it.
    fn proxy_series(&mut self, shared: &Shared, out: &mut Output) {
        let at = self.proxy;
        let proxy = &shared.proxies[at];
        let cap = match self.part {
            Part::Frontend | Part::Listener => hap_config::proxy::Caps::FE,
            _ => hap_config::proxy::Caps::BE,
        };
        let shown = !shared.proxies.is_removed(at)
            && !proxy.disabled
            && proxy.uuid != 0
            && proxy.caps.contains(cap);
        let first = match self.part {
            Part::Listener => self.listeners.partition_point(|&(proxy, _)| proxy < at),
            _ => 0,
        };
        let items = match self.part {
            _ if !shown => 0,
            Part::Listener => self.listeners[first..]
                .iter()
                .take_while(|&&(proxy, _)| proxy == at)
                .count(),
            Part::Server => proxy.servers.len(),
            _ => 1,
        };
        if self.item >= items {
            (self.proxy, self.item) = (at + 1, 0);
            return;
        }
        let item = self.item;
        self.item += 1;
        match self.part {
            Part::Server if proxy.servers.is_removed(item) => return,
            _ => {}
        }
        let metric = &self.metrics[self.metric];
        let column = metric.column;
        let extra = column >= PROXY.len();
        let http = proxy.mode == hap_config::proxy::Mode::Http;
        let about_http = !extra
            && (matches!(column, px::HRSP_1XX..=px::HRSP_OTHER)
                || match self.part {
                    Part::Frontend => matches!(
                        column,
                        px::REQ_RATE_MAX
                            | px::REQ_TOT
                            | px::INTERCEPTED
                            | px::CACHE_LOOKUPS
                            | px::CACHE_HITS
                            | px::CACHE_HINT_HITS
                            | px::COMP_IN..=px::COMP_RSP
                    ),
                    Part::Backend => matches!(
                        column,
                        px::REQ_TOT
                            | px::CACHE_LOOKUPS
                            | px::CACHE_HITS
                            | px::CACHE_HINT_HITS
                            | px::COMP_IN..=px::COMP_RSP
                    ),
                    Part::Server => column == px::REQ_TOT,
                    _ => false,
                });
        if about_http && !http {
            return;
        }

        let prefix = self.prefix();
        let mut labels: Vec<(&str, &[u8])> = Vec::with_capacity(6);
        labels.push(("proxy", &proxy.name));
        let description = proxy
            .description
            .as_deref()
            .filter(|_| self.query.description_labels);
        // The protocols' counters of frontends and backends name their module before the
        // description, those of listeners and servers after the listener or server.
        let module_first = matches!(self.part, Part::Frontend | Part::Backend);
        if let Some(module) = metric.module.filter(|_| module_first) {
            labels.push(("mod", module.as_bytes()));
        }
        if let Some(description) = description {
            labels.push(("desc", description));
        }
        let listener_name;
        let side = match self.part {
            Part::Frontend => Side::Frontend,
            Part::Backend => Side::Backend,
            Part::Server => {
                let settings = shared.states[at].servers[item].settings();
                if self.query.no_maintenance && settings.maint {
                    return;
                }
                labels.push(("server", &proxy.servers[item].name));
                Side::Server(item)
            }
            _ => {
                let (_, listener) = self.listeners[first + item];
                listener_name = listener_name_of(shared, proxy, listener);
                labels.push(("listener", &listener_name));
                Side::Listener(listener)
            }
        };
        if let Some(module) = metric.module.filter(|_| !module_first) {
            labels.push(("mod", module.as_bytes()));
        }

        if extra {
            let field = proxy::column(shared, at, side, column);
            // `val.type == FN_GAUGE` holds only for a value which is none.
            let header = self.header.then_some((metric.help, field.is_some()));
            series(
                out,
                (prefix, metric.name),
                header,
                &labels,
                &number(field.as_ref()),
            );
            self.header = false;
            return;
        }
        if let Some(code) = column
            .checked_sub(px::HRSP_1XX)
            .filter(|&c| c < CODES.len())
        {
            labels.push(("code", CODES[code].as_bytes()));
        }
        let line = Line {
            shared,
            at,
            side,
            column,
        };
        let Some(values) = line.values() else {
            return;
        };
        let counts = values.counts;
        for (state, value) in values.series {
            if let Some(state) = state {
                labels.push(("state", state.as_bytes()));
            }
            let header = self.header.then_some((metric.help, counts));
            series(out, (prefix, metric.name), header, &labels, &value);
            if state.is_some() {
                labels.pop();
            }
            self.header = false;
        }
    }
}

/// Whether the listeners of the proxy at `at` have counters (`option socket-stats`).
fn counted_listeners(shared: &Shared, at: usize) -> bool {
    let options = &shared.proxies[at].options;
    options
        .on
        .contains(hap_config::proxy::options::Flags::SOCKET_STATS)
}

fn listener_name_of(shared: &Shared, proxy: &hap_config::proxy::Proxy, at: usize) -> Vec<u8> {
    let listener = &shared.listeners[at];
    let name = match listener.owner {
        crate::Owner::Frontend { bind, .. } => proxy.binds[bind].name.clone(),
        _ => None,
    };
    name.unwrap_or_else(|| format!("sock-{}", listener.number).into_bytes())
}

/// What one line says in one column.
struct Line<'a> {
    shared: &'a Shared,
    at: usize,
    side: Side,
    column: usize,
}

/// The series of a column: by state where it has states.
struct Values {
    counts: bool,
    series: Vec<(Option<&'static str>, String)>,
}

impl Values {
    fn one(value: String) -> Option<Values> {
        Some(Values {
            counts: false,
            series: vec![(None, value)],
        })
    }

    /// One for each of `states`, 1 where `is` says so.
    fn states(states: &[&'static str], is: usize) -> Option<Values> {
        let series = states.iter().enumerate();
        Some(Values {
            counts: false,
            series: series.map(|(n, &s)| (Some(s), flag(n == is))).collect(),
        })
    }
}

impl Line<'_> {
    /// `None` if the line shows nothing.
    fn values(&self) -> Option<Values> {
        match self.side {
            Side::Backend => self.backend(),
            Side::Server(number) => self.server(number),
            Side::Listener(listener) if self.column == px::STATUS => {
                let state = &self.shared.listeners[listener];
                let current = state.connections.load(std::sync::atomic::Ordering::Relaxed);
                let full = state.max_connections != 0 && current >= state.max_connections;
                // Nothing here waits (`LI_LIMITED`).
                Values::states(&LISTENER_STATES, if full { 2 } else { 1 })
            }
            Side::Frontend if self.column == px::STATUS => {
                let stopped = self.shared.closing(self.at);
                Values::states(&UP_DOWN, usize::from(!stopped))
            }
            Side::Frontend | Side::Listener(_) => self.raw(),
        }
    }

    /// The value the statistics have, as it is.
    fn raw(&self) -> Option<Values> {
        let field = proxy::column(self.shared, self.at, self.side, self.column);
        Some(Values {
            counts: field.as_ref().is_some_and(Field::counts),
            series: vec![(None, number(field.as_ref()))],
        })
    }

    fn backend(&self) -> Option<Values> {
        let proxy = &self.shared.proxies[self.at];
        let state = &self.shared.states[self.at];
        match self.column {
            px::AGG_SRV_CHECK_STATUS | px::AGG_SRV_STATUS => {
                if !proxy.servers.any_live() {
                    return None;
                }
                let mut counts = [0u32; SERVER_STATES.len()];
                for (number, _) in proxy.servers.live() {
                    counts[server_state(self.shared, self.at, number)] += 1;
                }
                let series = SERVER_STATES.iter().zip(counts);
                Some(Values {
                    counts: false,
                    series: series.map(|(&s, n)| (Some(s), n.to_string())).collect(),
                })
            }
            px::AGG_CHECK_STATUS => {
                if !proxy.servers.any_live() {
                    return None;
                }
                let mut counts = [0u32; CHECK_STATES.len()];
                for (number, _) in proxy.servers.live() {
                    let check = state.servers[number].health.snapshot();
                    let found = CHECK_STATES.iter().position(|&s| s == check.status);
                    if let Some(found) = found.filter(|_| checking(&check)) {
                        counts[found] += 1;
                    }
                }
                let series = CHECK_STATES.iter().zip(counts);
                Some(Values {
                    counts: false,
                    series: series
                        .map(|(s, n)| (Some(s.info()), n.to_string()))
                        .collect(),
                })
            }
            px::STATUS => {
                let totals = state::totals(proxy, state);
                let serving = totals.weight as i32 > 0 || !proxy.servers.any_live();
                Values::states(&UP_DOWN, usize::from(serving))
            }
            _ => match self.times() {
                Some(value) => Values::one(value),
                None => self.raw(),
            },
        }
    }

    /// The times of a backend or server, in seconds and over 1024 requests however few there have
    /// been.
    fn times(&self) -> Option<String> {
        let (average, max) = match self.column {
            px::QTIME..=px::TTIME => (Some(self.column - px::QTIME), None),
            px::QT_MAX..=px::TT_MAX => (None, Some(self.column - px::QT_MAX)),
            _ => return None,
        };
        let state = &self.shared.states[self.at];
        let times = match self.side {
            Side::Server(number) => state.servers[number].counters.lock().times,
            _ => state.back.lock().times,
        };
        let value = match (average, max) {
            (Some(at), _) => times.average(0)[at],
            // C: COUNTERS_UPDATE_MAX
            (None, _) if !self.shared.global.stats.calculate_max_counters => 0,
            (None, at) => times.max[at.unwrap_or_default()],
        };
        Some(seconds(value as f64))
    }

    fn server(&self, number: usize) -> Option<Values> {
        let run = &self.shared.states[self.at].servers[number];
        let agent = matches!(
            self.column,
            px::AGENT_STATUS | px::AGENT_CODE | px::AGENT_DURATION
        );
        let check = || match agent {
            true => run.agent.snapshot(),
            false => run.health.snapshot(),
        };
        match self.column {
            px::STATUS => {
                Values::states(&SERVER_STATES, server_state(self.shared, self.at, number))
            }
            px::CHECK_STATUS | px::AGENT_STATUS => {
                let check = check();
                if !checking(&check) {
                    return None;
                }
                let series = CHECK_STATES.iter();
                Some(Values {
                    counts: false,
                    series: series
                        .map(|&s| (Some(s.info()), flag(check.status == s)))
                        .collect(),
                })
            }
            px::CHECK_CODE | px::AGENT_CODE => {
                let check = check();
                if !checking(&check) {
                    return None;
                }
                let code = if check.status.has_code() {
                    check.code as u32
                } else {
                    0
                };
                Values::one(code.to_string())
            }
            px::CHECK_DURATION | px::AGENT_DURATION => {
                let check = check();
                // Whether the check is enabled or not.
                if check.status == CheckStatus::Initializing {
                    return None;
                }
                Values::one(seconds(check.duration as f64))
            }
            _ => match self.times() {
                Some(value) => Values::one(value),
                None => self.raw(),
            },
        }
    }
}

/// Whether the check runs (`CHK_ST_ENABLED` and not `CHK_ST_PAUSED`).
fn checking(check: &CheckState) -> bool {
    check.enabled && !check.paused
}

/// The place of the server's state in [`SERVER_STATES`] (`promex_srv_status`).
fn server_state(shared: &Shared, at: usize, number: usize) -> usize {
    let settings = shared.states[at].servers[number].settings();
    match settings.operational {
        _ if settings.maint => 2,
        Operational::Running if settings.drain => 3,
        Operational::Running => 1,
        Operational::Stopping => 4,
        Operational::Stopped => 0,
    }
}

impl Exporter {
    /// Reads the request: the parameters, and whether the answer has a body.
    fn start(&mut self, io: &mut Io) -> Result<(), BadRequest> {
        let line = io.head.request_line();
        let uri = line.map_or(&[][..], |l| l.uri.as_slice());
        let head = line.is_some_and(|l| l.method == hap_http::method::Method::Head);
        let query = query::parse(uri)?;
        let mut dump = Dump::new(query, &self.shared);
        if head {
            dump.part = Part::Done;
        }
        self.dump = Some(dump);
        Ok(())
    }

    fn head(io: &mut Io) {
        let flags = LineFlags::IS_RESP
            | LineFlags::VER_11
            | LineFlags::XFER_ENC
            | LineFlags::XFER_LEN
            | LineFlags::CHNK;
        let line = StatusLine {
            flags: LineFlags(flags),
            status: 200,
            version: b"HTTP/1.1".into(),
            code: b"200".into(),
            reason: b"OK".into(),
        };
        // What does not fit leaves the response without its end, which the stream answers for.
        let _ = io.response.push(Block::Response(line));
        for (name, value) in [
            (&b"cache-control"[..], &b"no-cache"[..]),
            (b"content-type", b"text/plain; version=0.0.4"),
            (b"transfer-encoding", b"chunked"),
        ] {
            let _ = io.response.add_header(name, value, false);
        }
        let _ = io.response.push(Block::EndOfHeaders);
    }
}

impl Service for Exporter {
    fn name(&self) -> &[u8] {
        NAME
    }

    fn run(&mut self, io: &mut Io, _: &mut dyn Target) -> Step {
        // The whole request is eaten.
        io.consume(io.input().len());
        let first = self.dump.is_none();
        if first {
            if self.start(io).is_err() {
                // The built-in one, whatever `errorfile` says.
                let message = crate::errors::default_message(400, self.shared.limits);
                if let Some(message) = message {
                    io.response = message;
                }
                return Step::Done;
            }
            Self::head(io);
        }
        let Some(dump) = &mut self.dump else {
            return Step::Done;
        };
        // What C's applet makes may fill a buffer, of which the one with the
        // head takes less while rules may still write into it: the rest then
        // leaves with what the next turn makes.
        io.reserve = if first { io.reserve } else { 0 };
        let free = io.response.free_data();
        if self.pending.len() + ROOM_WANTED > free && !io.response.is_empty() {
            return Step::Wait(None);
        }
        for _ in 0..PIECES_A_TURN {
            let mut output = Output {
                text: &mut self.pending,
                longest: self.longest,
                stuck: dump.stuck,
            };
            let more = !output.stuck && dump.produce(&self.shared, &mut output);
            dump.stuck = output.stuck;
            let (more, stuck) = (more && !dump.stuck, dump.stuck);
            // C ends a turn before a series which may not fit.
            if !more || self.pending.len() + ROOM_WANTED > free {
                return match self.hand_on(io) {
                    Step::Yield if stuck => Step::Wait(None),
                    Step::Yield if !more => Step::Done,
                    Step::Yield => Step::Wait(None),
                    step => step,
                };
            }
        }
        self.hand_on(io)
    }
}

impl Exporter {
    /// Gives what has been made to the response, and keeps what finds no room.
    fn hand_on(&mut self, io: &mut Io) -> Step {
        let written = io.write(&self.pending);
        self.pending.drain(..written);
        match self.pending.is_empty() {
            true => Step::Yield,
            false => Step::Wait(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_series_is_written_as_c_writes_it() {
        let mut text = Vec::new();
        let mut output = Output {
            text: &mut text,
            longest: 100,
            stuck: false,
        };
        let labels: [(&str, &[u8]); 2] = [("proxy", b"a\"b"), ("state", b"UP")];
        series(
            &mut output,
            ("p_", "m"),
            Some(("Help.", true)),
            &labels,
            "1",
        );
        series(&mut output, ("p_", "m"), None, &[], "NaN");
        series(&mut output, ("p_", "m"), None, &[("x", &[b'y'; 100])], "1");
        series(&mut output, ("p_", "m"), None, &[], "2");
        assert!(output.stuck);
        assert_eq!(
            text,
            b"# HELP p_m Help.\n# TYPE p_m counter\np_m{proxy=\"a\"b\",state=\"UP\"} 1\np_m NaN\n"
        );
    }
}
