//! `http-request`, `http-response`, `http-after-response` and `redirect`.
//! C: http_rules.c, http_act.c, cfgparse-listen.c: proxy_parse_http_rules()

use hap_core::msg;
pub(crate) mod actions;
pub(crate) mod checks;
mod headers;
pub(crate) mod misc;
pub(crate) mod names;
mod redirect;
pub(crate) mod reply;
pub(crate) mod state;

use hap_lua::api::RuleKind;
use std::sync::Arc;

use hap_sample::acl::Condition;
use hap_sample::expr::{ArgContext, Expr};
use hap_sample::logformat::LogFormat;
use hap_sample::place::{use_, val};
use hap_sample::regex::Regex;
use hap_sample::vars::{Scope, VarDesc};

pub use crate::filters::bwlim::SetBandwidthLimit;
pub use redirect::{Redirect, RedirectKind, RedirectText};
pub use reply::{Body, Reply};

use actions::Args;
use names::Names;

use super::tcp_rules::names as tcp_names;

use super::keywords::{Failure, Line, Outcome, Table, alert};
use super::switching::{condition, warn_conflicts};
use super::{Caps, Proxy};
use crate::global::UnreliableRules;
use crate::parse::{Context, Statement};

/// The keywords of this module.
pub(super) const KEYWORDS: Table = &[
    ("http-request", request),
    ("http-response", response),
    ("http-after-response", after_response),
    ("redirect", redirect_line),
];

/// One rule, of the HTTP rule sets or of the TCP and QUIC ones.
#[derive(Debug, Clone)]
pub struct HttpRule {
    pub action: Action,
    pub condition: Option<Condition>,
    pub file: Vec<u8>,
    pub line: u32,
}

/// What a rule does.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Action {
    /// The message goes on without further rules of its set.
    Allow,
    /// The messages of an SPOE group are sent, built at `places`.
    SendSpoeGroup {
        engine: Vec<u8>,
        group: Vec<u8>,
        places: u32,
    },
    /// The OCSP response of the certificate in use is checked, the result and
    /// its reason put into variables.
    DoOcspRequest {
        status_var: Vec<u8>,
        reason_var: Option<Vec<u8>>,
    },
    Deny(Box<Reply>),
    Return(Box<Reply>),
    SetHeader {
        name: Vec<u8>,
        value: Box<LogFormat>,
    },
    AddHeader {
        name: Vec<u8>,
        value: Box<LogFormat>,
    },
    DelHeader {
        name: Vec<u8>,
        matching: NameMatch,
    },
    SetMethod(Box<LogFormat>),
    SetVar {
        var: VarDesc,
        /// The `VF_COND_*` flags of `hap_sample::vars::cond`.
        conditions: u32,
        value: VarValue,
    },
    UnsetVar(VarDesc),
    /// Closes without a response.
    Reject,
    /// `deny` with a delay.
    Tarpit(Box<Reply>),
    Auth {
        realm: Option<Vec<u8>>,
    },
    Redirect(Box<Redirect>),
    /// `replace-header`, and `replace-value` which works on each value of a
    /// list.
    ReplaceHeader {
        name: Vec<u8>,
        regex: Arc<Regex>,
        value: Box<LogFormat>,
        each_value: bool,
    },
    ReplaceLine {
        part: LinePart,
        regex: Arc<Regex>,
        value: Box<LogFormat>,
    },
    /// `set-path`, `set-pathq`, `set-query` and `set-uri`
    SetLine {
        part: LinePart,
        value: Box<LogFormat>,
    },
    SetHeadersBin {
        headers: Box<Expr>,
        prefix: Option<Vec<u8>>,
        /// `set-headers-bin` rather than `add-headers-bin`.
        replace: bool,
    },
    DelHeadersBin {
        names: Box<Expr>,
        matching: NameMatch,
    },
    EarlyHint {
        name: Vec<u8>,
        value: Box<LogFormat>,
    },
    SetStatus {
        status: u16,
        reason: Option<Vec<u8>>,
    },
    NormalizeUri(Normalizer),
    Pause(Delay),
    SetTimeout {
        kind: TimeoutKind,
        value: Delay,
    },
    StrictMode(bool),
    WaitForBody {
        /// Milliseconds.
        time: u32,
        /// 0 is the whole body.
        at_least: u32,
        large_buffer: bool,
        no_fail: bool,
    },
    DisableL7Retry,
    /// `cache-use`: answers from the `cache` section if it can.
    CacheUse {
        cache: Vec<u8>,
        /// `no-early-hints`
        no_early_hints: bool,
    },
    /// `cache-store`
    CacheStore(Vec<u8>),
    DoLog {
        /// The rule set, as `%OG` shows it.
        origin: &'static str,
        profile: Option<Vec<u8>>,
        /// Names of `loggers` sections, separated by commas.
        loggers: Option<Vec<u8>>,
        /// The file and line of the rule, which tell it from others: a rule of
        /// `defaults` is one in all proxies.
        place: (Vec<u8>, u32),
    },
    /// `add-acl`, `del-acl`, `del-map` and `set-map`
    UpdateMap {
        op: MapOp,
        file: Vec<u8>,
        key: Box<LogFormat>,
        value: Option<Box<LogFormat>>,
    },
    Capture {
        expr: Box<Expr>,
        slot: CaptureSlot,
    },
    SetAddress {
        part: AddressPart,
        value: Box<Expr>,
    },
    SetMark {
        /// Of the connection to the server rather than the client.
        server: bool,
        value: IntValue,
    },
    SetTos {
        server: bool,
        value: IntValue,
    },
    SilentDrop {
        /// 0 sends nothing at all.
        rst_ttl: u8,
    },
    SetVarsFromMap {
        scope: Scope,
        map: Vec<u8>,
        value_type: MapValueType,
    },
    /// `close`: ends the connection to the server.
    Close,
    ExpectProxy,
    ExpectNetscalerCip,
    SetRetries(IntValue),
    /// `None` is `silent`.
    SetLogLevel(Option<u8>),
    SetNice(i32),
    SwitchToHttp {
        /// The multiplexer named by `proto`.
        proto: Option<Vec<u8>>,
    },
    UseService(Service),
    /// Resolves what `name` evaluates to through the `resolvers` section and
    /// stores the address in the variable, which is named as written.
    DoResolve {
        variable: Vec<u8>,
        resolvers: Vec<u8>,
        prefer_ipv4: bool,
        name: Box<Expr>,
    },
    SetPriorityClass(Box<Expr>),
    SetPriorityOffset(Box<Expr>),
    WaitForHandshake,
    AttachSrv {
        /// `backend/server`
        server: Vec<u8>,
        name: Option<Box<Expr>>,
    },
    /// `track-sc<n>`
    SetBandwidthLimit(Box<SetBandwidthLimit>),
    TrackSc {
        counter: u32,
        key: Box<Expr>,
        /// The table, if not that of the proxy.
        table: Option<Vec<u8>>,
    },
    /// `sc-inc-gpc`, `sc-inc-gpc0` and `sc-inc-gpc1`
    ScIncGpc {
        counter: u32,
        gpc: Gpc,
    },
    ScAddGpc {
        counter: u32,
        index: u32,
        value: IntValue,
    },
    ScSetGpt {
        counter: u32,
        /// `None` is `gpt0`.
        index: Option<u32>,
        value: IntValue,
    },
    /// `lua.<name>`, with the words it was registered to take.
    Lua {
        name: Vec<u8>,
        args: Vec<Vec<u8>>,
    },
    /// `dgram-drop` of `quic-initial`.
    DropDatagram,
    SendRetry,
}

/// Which general purpose counter of an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gpc {
    Element(u32),
    Gpc0,
    Gpc1,
}

/// What `use-service` hands the request to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Service {
    PrometheusExporter,
    /// `lua.<name>`, one of `core.register_service`.
    Lua(Vec<u8>),
}

impl Action {
    /// Whether no later rule is reached once this one applies.
    fn is_final(&self) -> bool {
        match self {
            Action::Redirect(redirect) => !redirect.ignore_empty,
            _ => matches!(
                self,
                Action::Allow
                    | Action::Deny(_)
                    | Action::Return(_)
                    | Action::Tarpit(_)
                    | Action::Auth { .. }
            ),
        }
    }
}

/// How `del-header` compares names.
#[derive(Debug, Clone)]
pub enum NameMatch {
    Exact,
    Prefix,
    Suffix,
    Substring,
    Regex(Arc<Regex>),
}

/// What `set-var` and `set-var-fmt` store.
#[derive(Debug, Clone)]
pub enum VarValue {
    Expression(Box<Expr>),
    Format(Box<LogFormat>),
}

/// The part of the request line an action writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinePart {
    Path,
    PathAndQuery,
    Query,
    Uri,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Normalizer {
    PathMergeSlashes,
    PathStripDot,
    PathStripDotDot { full: bool },
    QuerySortByName,
    PercentToUppercase { strict: bool },
    PercentDecodeUnreserved { strict: bool },
    FragmentStrip,
    FragmentEncode,
}

#[derive(Debug, Clone)]
pub enum Delay {
    Millis(u32),
    Expression(Box<Expr>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeoutKind {
    Client,
    Connect,
    Queue,
    Server,
    Tarpit,
    Tunnel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapOp {
    AddAcl,
    SetMap,
    DelAcl,
    DelMap,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureSlot {
    /// A slot the rule declares.
    New { index: u32, length: u32 },
    /// One declared elsewhere.
    Id(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressPart {
    Source,
    SourcePort,
    Destination,
    DestinationPort,
}

#[derive(Debug, Clone)]
pub enum IntValue {
    Constant(u32),
    Expression(Box<Expr>),
}

/// How `set-vars-from-map` reads the values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapValueType {
    Str,
    Int,
    Bool,
}

/// Which rule set a line adds to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RuleSet {
    Request,
    Response,
    AfterResponse,
    TcpConnection,
    TcpSession,
    TcpContent,
    TcpResponse,
    QuicInitial,
}

impl RuleSet {
    /// What scripts register actions for under this set's name.
    pub(crate) fn lua_kind(self) -> Option<RuleKind> {
        Some(match self {
            RuleSet::Request => RuleKind::HttpRequest,
            RuleSet::Response => RuleKind::HttpResponse,
            RuleSet::AfterResponse => RuleKind::HttpAfterResponse,
            RuleSet::TcpContent => RuleKind::TcpRequest,
            RuleSet::TcpResponse => RuleKind::TcpResponse,
            RuleSet::TcpConnection | RuleSet::TcpSession | RuleSet::QuicInitial => return None,
        })
    }

    fn keyword(self) -> &'static str {
        match self {
            RuleSet::Request => "http-request",
            RuleSet::Response => "http-response",
            RuleSet::AfterResponse => "http-after-response",
            RuleSet::TcpConnection => "tcp-request connection",
            RuleSet::TcpSession => "tcp-request session",
            RuleSet::TcpContent => "tcp-request content",
            RuleSet::TcpResponse => "tcp-response content",
            RuleSet::QuicInitial => "quic-initial",
        }
    }

    /// The first word of the rule's line, which some parsers of the reference
    /// name in messages: in an HTTP rule that is the action.
    pub(crate) fn first_word(self, action: &[u8]) -> &[u8] {
        match self {
            RuleSet::Request | RuleSet::Response | RuleSet::AfterResponse => action,
            RuleSet::TcpConnection | RuleSet::TcpSession | RuleSet::TcpContent => b"tcp-request",
            RuleSet::TcpResponse => b"tcp-response",
            RuleSet::QuicInitial => b"quic-initial",
        }
    }

    pub(crate) fn actions(self) -> Names {
        match self {
            RuleSet::Request => names::REQUEST,
            RuleSet::Response => names::RESPONSE,
            RuleSet::AfterResponse => names::AFTER_RESPONSE,
            RuleSet::TcpConnection => tcp_names::CONNECTION,
            RuleSet::TcpSession => tcp_names::SESSION,
            RuleSet::TcpContent => tcp_names::CONTENT,
            RuleSet::TcpResponse => tcp_names::RESPONSE,
            RuleSet::QuicInitial => tcp_names::QUIC_INITIAL,
        }
    }

    /// Whether the rules see responses.
    fn is_response(self) -> bool {
        matches!(
            self,
            RuleSet::Response | RuleSet::AfterResponse | RuleSet::TcpResponse
        )
    }

    /// The points of processing where rules of a proxy with `caps` run.
    pub(crate) fn places(self, caps: Caps) -> u32 {
        let (fe, be) = match self {
            RuleSet::Request => (val::FE_HRQ_HDR, val::BE_HRQ_HDR),
            RuleSet::Response | RuleSet::AfterResponse => (val::FE_HRS_HDR, val::BE_HRS_HDR),
            // Only frontends have these three.
            RuleSet::TcpConnection | RuleSet::QuicInitial => return val::FE_CON_ACC,
            RuleSet::TcpSession => return val::FE_SES_ACC,
            RuleSet::TcpContent => (val::FE_REQ_CNT, val::BE_REQ_CNT),
            RuleSet::TcpResponse => (val::FE_RES_CNT, val::BE_RES_CNT),
        };
        let mut places = 0;
        if caps.contains(Caps::FE) {
            places |= fe;
        }
        if caps.contains(Caps::BE) {
            places |= be;
        }
        places
    }

    /// What the arguments of expressions are parsed as.
    pub(crate) fn arguments(self) -> ArgContext {
        match self {
            RuleSet::Request => ArgContext::Hrq,
            RuleSet::Response | RuleSet::AfterResponse => ArgContext::Hrs,
            RuleSet::TcpConnection => ArgContext::Tco,
            RuleSet::TcpSession => ArgContext::Tse,
            RuleSet::TcpContent => ArgContext::Trq,
            RuleSet::TcpResponse => ArgContext::Trs,
            RuleSet::QuicInitial => ArgContext::Acl,
        }
    }

    pub(crate) fn rules(self, proxy: &mut Proxy) -> &mut Vec<HttpRule> {
        match self {
            RuleSet::Request => &mut proxy.http_request,
            RuleSet::Response => &mut proxy.http_response,
            RuleSet::AfterResponse => &mut proxy.http_after_response,
            RuleSet::TcpConnection => &mut proxy.tcp.connection,
            RuleSet::TcpSession => &mut proxy.tcp.session,
            RuleSet::TcpContent => &mut proxy.tcp.content,
            RuleSet::TcpResponse => &mut proxy.tcp.response,
            RuleSet::QuicInitial => &mut proxy.tcp.quic_initial,
        }
    }
}

fn request(line: &mut Line) -> Outcome {
    rule(line, RuleSet::Request)
}

fn response(line: &mut Line) -> Outcome {
    rule(line, RuleSet::Response)
}

fn after_response(line: &mut Line) -> Outcome {
    rule(line, RuleSet::AfterResponse)
}

/// Says that a rule of `arg1 arg2` runs before one of `earlier`, which was
/// written first.
fn placed_after(context: &mut Context, words: &[&[u8]], earlier: &str) {
    let what = words.join(&b' ');
    let article = if earlier.starts_with("http-") {
        "an"
    } else {
        "a"
    };
    let tail = msg!(
        "' rule placed after {} '{}' rule will still be processed before.",
        article,
        earlier
    );
    context.warning(&[b" : a '", &what, tail.as_slice()]);
}

/// `warnif_misplaced_redirect()`. `words` name the line's keyword.
pub(crate) fn misplaced_redirect(context: &mut Context, proxy: &Proxy, words: &[&[u8]]) -> bool {
    let earlier = if !proxy.switching_rules.is_empty() {
        "use_backend"
    } else if !proxy.server_rules.is_empty() {
        "use-server"
    } else {
        return false;
    };
    placed_after(context, words, earlier);
    true
}

/// `warnif_misplaced_http_req()`
pub(crate) fn misplaced_http_request(
    context: &mut Context,
    proxy: &Proxy,
    words: &[&[u8]],
) -> bool {
    if !proxy.redirects.is_empty() {
        placed_after(context, words, "redirect");
        return true;
    }
    misplaced_redirect(context, proxy, words)
}

/// Adds to `proxy` a rule the program writes itself. What is wrong with it is
/// said as for a line of the configuration.
pub(crate) fn add(context: &mut Context, proxy: &mut Proxy, set: RuleSet, statement: &Statement) {
    if let Ok(rule) = parse(context, proxy, set, statement) {
        set.rules(proxy).push(rule);
    }
}

fn rule(line: &mut Line, set: RuleSet) -> Outcome {
    let keyword = set.keyword();
    if line.proxy.caps.contains(Caps::DEF) && line.proxy.name.is_empty() {
        return Err(alert(&[
            b"'",
            line.arg(0),
            b"' not allowed in anonymous 'defaults' section.",
        ]));
    }
    if set
        .rules(line.proxy)
        .last()
        .is_some_and(|r| r.condition.is_none() && r.action.is_final())
    {
        let text = msg!(
            "]: previous '{}' action is final and has no condition attached, further \
             entries are NOOP.",
            keyword
        );
        let file = line.context.file;
        let message = msg!("parsing [{}:{}{}", file, line.context.line, text);
        line.context.diag.warning(message);
    }
    let rule = parse(line.context, line.proxy, set, line.statement)?;
    if set == RuleSet::Request {
        misplaced_http_request(line.context, line.proxy, &[line.statement.arg(0)]);
    }
    if let Some(condition) = &rule.condition {
        warn_conflicts(line.context, condition, set.places(line.proxy.caps));
    }
    set.rules(line.proxy).push(rule);
    Ok(())
}

/// `redirect ...`, outside of the rule sets.
fn redirect_line(line: &mut Line) -> Outcome {
    if line.proxy.caps.contains(Caps::DEF) {
        return Err(alert(&[
            b"'",
            line.arg(0),
            b"' not allowed in 'defaults' section.",
        ]));
    }
    let words: Vec<&[u8]> = line.statement.args_from(1).collect();
    let set = RuleSet::Request;
    let parsed = redirect::parse(line.context, line.proxy, set, false, &words);
    let (redirect, condition) = parsed.map_err(|error| {
        let kind = line.proxy.type_name().as_bytes();
        Failure::Alert(
            [
                b"error detected in ",
                kind,
                b" '",
                &line.proxy.name,
                b"' while parsing redirect rule : ",
                &error,
                b".",
            ]
            .concat(),
        )
    })?;
    line.proxy.redirects.push(HttpRule {
        action: Action::Redirect(Box::new(redirect)),
        condition,
        file: line.context.file.to_vec(),
        line: line.context.line,
    });
    misplaced_redirect(line.context, line.proxy, &[line.statement.arg(0)]);
    if let Some(condition) = line
        .proxy
        .redirects
        .last()
        .and_then(|r| r.condition.as_ref())
    {
        warn_conflicts(line.context, condition, set.places(line.proxy.caps));
    }
    Ok(())
}

/// The names of the actions scripts have registered for `set`, as `lua.<name>`.
pub(crate) fn lua_names(context: &Context, set: RuleSet) -> Vec<Vec<u8>> {
    let (Some(states), Some(kind)) = (context.lua.as_ref(), set.lua_kind()) else {
        return Vec::new();
    };
    states
        .action_names(kind)
        .iter()
        .map(|name| msg!("lua.{}", name))
        .collect()
}

/// The message about a word that is no action.
fn unknown(set: RuleSet, word: &[u8], lua: &[Vec<u8>]) -> Vec<u8> {
    let mut list = names::list(set.actions());
    for name in lua {
        list.extend(msg!(", '{}'", name));
    }
    let head = msg!("'{}' expects {}, but got '", set.keyword(), list);
    let missing = if word.is_empty() {
        " (missing argument)"
    } else {
        ""
    };
    let tail = msg!(
        "'{}.{}",
        missing,
        names::suggestion(
            set.actions(),
            &lua.iter()
                .filter_map(|name| std::str::from_utf8(name).ok())
                .collect::<Vec<_>>(),
            word
        )
    );
    [head.as_slice(), word, tail.as_slice()].concat()
}

/// Whether the runtime does what the action says. Every rule set may use what
/// it accepts of these.
fn is_served(action: &Action) -> bool {
    matches!(
        action,
        Action::Deny(_)
            | Action::Return(_)
            | Action::Tarpit(_)
            | Action::Allow
            | Action::SetHeader { .. }
            | Action::AddHeader { .. }
            | Action::DelHeader { .. }
            | Action::SetMethod(_)
            | Action::SetVar { .. }
            | Action::UnsetVar(_)
            | Action::SetVarsFromMap { .. }
            | Action::ReplaceHeader { .. }
            | Action::ReplaceLine { .. }
            | Action::SetLine { .. }
            | Action::SetStatus { .. }
            | Action::Redirect(_)
            | Action::Auth { .. }
            | Action::Reject
            | Action::SilentDrop { .. }
            | Action::NormalizeUri(_)
            | Action::StrictMode(_)
            | Action::SetHeadersBin { .. }
            | Action::DelHeadersBin { .. }
            | Action::EarlyHint { .. }
            | Action::Lua { .. }
            | Action::SetBandwidthLimit(_)
            | Action::SendSpoeGroup { .. }
            | Action::UseService(Service::Lua(_))
            | Action::Pause(_)
            | Action::SetTimeout { .. }
            | Action::UpdateMap { .. }
            | Action::Capture { .. }
            | Action::SetAddress { .. }
            | Action::SetRetries(_)
            | Action::DisableL7Retry
            | Action::SetMark { .. }
            | Action::SetTos { .. }
            | Action::SetLogLevel(_)
            | Action::SetNice(_)
            | Action::DoLog { .. }
            | Action::DoResolve { .. }
            | Action::DoOcspRequest { .. }
            | Action::WaitForHandshake
            | Action::CacheUse { .. }
            | Action::CacheStore(_)
            | Action::SetPriorityClass(_)
            | Action::SetPriorityOffset(_)
            | Action::TrackSc { .. }
            | Action::ScIncGpc { .. }
            | Action::ScAddGpc { .. }
            | Action::ScSetGpt { .. }
            | Action::WaitForBody { .. }
    )
}

/// `parse_http_req_cond()` and its siblings.
fn parse(
    context: &mut Context,
    proxy: &mut Proxy,
    set: RuleSet,
    statement: &Statement,
) -> Result<HttpRule, Failure> {
    let words = statement.args_from(1).collect();
    parse_words(context, proxy, set, words)
}

/// A rule of `stats http-request`, whose `auth` asks in `realm` unless it
/// names another (`http_action_auth`).
pub(super) fn stats_rule(
    context: &mut Context,
    proxy: &mut Proxy,
    statement: &Statement,
    realm: &[u8],
) -> Result<HttpRule, Failure> {
    let words = statement.args_from(2).collect();
    let mut rule = parse_words(context, proxy, RuleSet::Request, words)?;
    if let Action::Auth {
        realm: named @ None,
    } = &mut rule.action
    {
        *named = Some(realm.to_vec());
    }
    Ok(rule)
}

fn parse_words(
    context: &mut Context,
    proxy: &mut Proxy,
    set: RuleSet,
    mut words: Vec<&[u8]>,
) -> Result<HttpRule, Failure> {
    let keyword = set.keyword();
    let action = words.first().copied().unwrap_or_default();
    let lua = actions::lua_keyword(context, set, action);
    let found = names::lookup(set.actions(), action);
    let registered = found.and_then(|n| Some((n, actions::keyword(n)?)));
    let Some((name, kind)) = lua.map(|kind| ("", kind)).or(registered) else {
        let file = context.file;
        let mut message = msg!("parsing [{}:{}]: ", file, context.line);
        let lua = lua_names(context, set);
        message.extend(unknown(set, action, &lua));
        context.diag.alert(message);
        return Err(Failure::Reported);
    };

    // Actions that restrict access accept `no-warn` before the condition.
    let access_control = set == RuleSet::Request && kind.access_control;
    let mut no_warn = false;
    if access_control {
        let condition_at = words
            .iter()
            .skip(1)
            .position(|w| matches!(*w, b"if" | b"unless"))
            .map(|at| at + 1);
        if let Some(at) = condition_at
            && words[at - 1] == b"no-warn"
        {
            words.remove(at - 1);
            no_warn = true;
        }
    }
    if kind.experimental {
        if !context.global.experimental_allowed {
            let text = msg!(
                " : '{}' action is experimental, must be allowed via a global \
                 'expose-experimental-directives'",
                name
            );
            context.alert(&[text.as_slice()]);
            return Err(Failure::Reported);
        }
        context.global.experimental_used = true;
    }

    let mut args = Args {
        context: &mut *context,
        proxy: &mut *proxy,
        set,
        words: &words,
        at: 1,
        warning: None,
        condition: None,
    };
    let parsed = (kind.parse)(&mut args);
    let (at, warning, mut built) = (args.at, args.warning.take(), args.condition.take());
    let action_parsed = match parsed {
        Ok(parsed) => parsed,
        Err(error) => {
            let (kind_name, name) = (proxy.type_name(), proxy.name.clone());
            context.alert(&[
                b" : error detected in ",
                kind_name.as_bytes(),
                b" '",
                &name,
                b"' while parsing '",
                keyword.as_bytes(),
                b" ",
                action,
                b"' rule : ",
                &error,
                b".",
            ]);
            return Err(Failure::Reported);
        }
    };
    if let Some(warning) = warning {
        context.warning(&[b" : ", &warning, b"."]);
    }

    let next = words.get(at).copied().unwrap_or_default();
    if matches!(next, b"if" | b"unless") {
        let parsed = match condition(context, proxy, &words[at..]) {
            Ok(parsed) => parsed,
            Err(error) => {
                context.alert(&[
                    b" : error detected while parsing an '",
                    keyword.as_bytes(),
                    b" ",
                    action,
                    b"' condition : ",
                    error.as_slice(),
                    b".",
                ]);
                return Err(Failure::Reported);
            }
        };
        if access_control && !no_warn {
            unreliable(context, &parsed, action, next);
        }
        built = Some(parsed);
    } else if !next.is_empty() {
        context.diag.alert(
            [
                &context.located(&[b": '"]),
                keyword.as_bytes(),
                b" ",
                action,
                b"' expects either 'if' or 'unless' followed by a condition but found '",
                next,
                b"'.",
            ]
            .concat(),
        );
        return Err(Failure::Reported);
    }
    if !is_served(&action_parsed) {
        context.not_served([keyword, " ", name].concat().as_bytes());
    }
    Ok(HttpRule {
        action: action_parsed,
        condition: built,
        file: context.file.to_vec(),
        line: context.line,
    })
}

/// Says that a rule which rejects what matches a pattern is easy to get past
/// (`on-unreliable-rules`).
fn unreliable(context: &mut Context, condition: &Condition, action: &[u8], word: &[u8]) {
    if context.global.on_unreliable_rules == UnreliableRules::Ignore {
        return;
    }
    let Some((acl, keyword)) = condition.positive_use(use_::MAY_ALIAS) else {
        return;
    };
    let from = if acl.name.is_empty() {
        Vec::new()
    } else {
        msg!(" (from ACL '{}')", &acl.name)
    };
    let text = msg!(
        " : 'http-request {}' applies when '{}'{} matches a pattern, which may be \
         bypassed since HTTP allows many equivalent forms of a same request (case, %-encoding, \
         '//', '/./', '/../', '\\', etc). Only rejecting what was not explicitly accepted is \
         reliable (e.g. 'http-request {} unless <accepted>'). If this rule is only an extra \
         filter, add 'no-warn' before '{}' to silence this warning. See 'Secure filtering of \
         HTTP requests' in the configuration manual.",
        action,
        keyword,
        from,
        action,
        word
    );
    let message = context.located(&[text.as_slice()]);
    if context.global.on_unreliable_rules == UnreliableRules::Warn {
        context.diag.warning(message);
    } else {
        context.diag.notice(message);
    }
}

#[cfg(test)]
mod tests;
