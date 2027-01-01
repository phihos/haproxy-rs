//! Running `http-request`, `http-response` and `http-after-response` rules over
//! a message.
//! C: http_ana.c: http_req_get_intercept_rule, http_res_get_intercept_rule,
//! http_act.c, vars.c
//!
//! [`run`] is synchronous. A rule that has to wait (`pause`, `wait-for-body`,
//! `early-hint`) makes it return [`Verdict::Wait`]; the caller waits, watching
//! the client, and calls it again with the same [`Position`], which goes on with
//! the rule that follows.

mod maps;
mod normalize;
mod redirect;
pub(crate) mod rewrite;

use std::net::IpAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Notify;

use hap_config::proxy::http_rules::{
    Action, CaptureSlot, Delay, HttpRule, IntValue, LinePart, NameMatch, Reply, Service,
    TimeoutKind, VarValue,
};
use hap_http::message::{Block, LineFlags, Message, NameMatch as HeaderMatch, StatusLine};
use hap_lua::api::RuleKind;
use hap_sample::logformat::LogContext;
use hap_sample::vars::VarDesc;
use hap_sample::{Context, Data, Direction, Expr, Sample, SmpType, opt};

pub(crate) use maps::variables as variables_from_map;
pub use redirect::{redirect, server_redirect};

use crate::lua::{Refusal, Step};
use crate::ocsp::{ClientCheck, Start, check_client, set_variables};
use crate::resolvers::Resolve;
use crate::runtime::Shared;
use crate::stream::context::Entities;
use crate::tcp;

/// What the rules decided (`HTTP_RULE_RES_*`).
#[derive(Debug)]
pub enum Verdict<'a> {
    /// The end of the rules was reached.
    Continue,
    /// `allow`: no more rules of this proxy.
    Stop,
    /// `deny`: refused with this response.
    Deny(&'a Reply),
    /// `tarpit`: refused with this response, later.
    Tarpit(&'a Reply),
    /// `return`: answered with this response.
    Return(&'a Reply),
    /// Answered with a response the rule made: `redirect` and `auth`.
    Respond(Box<Message>),
    /// `reject`: closed without a response.
    Reject,
    /// `silent-drop`, with the TTL of `rst-ttl`; 0 sends nothing at all.
    SilentDrop(u8),
    /// The request cannot be processed (400).
    Invalid,
    /// A rewrite failed in strict mode (500).
    RewriteFailed,
    /// Something else failed (500).
    Failed,
    /// The rules go on once the caller has waited.
    Wait(Wait),
    /// `act.DONE`: nothing more is done with the message.
    Done,
    /// `act.DENY`: refused with a 403.
    Forbid,
    /// The reply of `txn:done`.
    Answer(Box<Message>),
    /// `txn:done` without a reply: closed without a response.
    Quit,
    /// `act.ABORT` alone: it goes on, and nothing more looks at it.
    Abandon,
}

/// What a rule waits for.
#[derive(Debug)]
pub enum Wait {
    Pause(Duration),
    /// `wait-for-body`
    Body {
        /// Milliseconds; 0 is until a timeout of the connection.
        time: u32,
        /// 0 is the whole body.
        at_least: u32,
        no_fail: bool,
        /// `use-large-buffer`
        large_buffer: bool,
    },
    /// An interim response to send to the client.
    Interim(Box<Message>),
    /// A Lua function is suspended.
    Lua(crate::lua::Wake),
    /// A name of `do-resolve` is being looked up, or a response of
    /// `do-ocsp-request` waited for.
    Resolve(Arc<Notify>),
    /// `wait-for-handshake`
    Handshake,
}

/// Which rules are run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Request,
    Response,
    AfterResponse,
}

impl Phase {
    pub fn direction(self) -> Direction {
        match self {
            Phase::Request => Direction::Request,
            Phase::Response | Phase::AfterResponse => Direction::Response,
        }
    }

    fn options(self) -> u32 {
        match self.direction() {
            Direction::Request => opt::DIR_REQ | opt::FINAL,
            Direction::Response => opt::DIR_RES | opt::FINAL,
        }
    }
}

/// Where in the rules of one proxy the next run begins.
#[derive(Debug, Default)]
pub struct Position {
    set: usize,
    rule: usize,
    /// `strict-mode off`, which lasts to the end of its set.
    lax: bool,
    /// The `103` response that `early-hint` rules are filling.
    hint: Option<Box<Message>>,
    /// The Lua function which waits, the one of the rule before `rule`.
    lua: Option<Box<crate::lua::Pending>>,
    /// The `send-spoe-group` rule before `rule` waits.
    spoe: bool,
    /// Why Lua functions may not wait, if they may not.
    refusal: Option<Refusal>,
    /// The name `do-resolve`, the rule before `rule`, is waiting for.
    resolve: Option<Box<Resolve>>,
    /// The request of `do-ocsp-request`, the rule before `rule`.
    ocsp: Option<Box<ClientCheck>>,
}

impl Position {
    /// No Lua function of the rules to come may wait, a waiting one gets one more turn.
    pub fn refuse(&mut self, why: Refusal) {
        self.refusal = Some(why);
    }

    /// The position at the start of the rules of the next proxy.
    pub fn next_proxy(&self) -> Position {
        Position {
            refusal: self.refusal,
            ..Position::default()
        }
    }
}

/// What rules work on: the stream, which also answers their expressions.
pub trait Target: LogContext {
    fn message_mut(&mut self, direction: Direction) -> &mut Message;
    /// The addresses `src` and `dst` see, which rules may change.
    fn client_mut(&mut self) -> &mut hap_sample::Addresses;
    /// `set-retries`
    fn set_retries(&mut self, retries: i64);
    /// `set-timeout`, in milliseconds.
    fn set_timeout(&mut self, kind: TimeoutKind, millis: u32);
    /// `disable-l7-retry`
    fn disable_l7_retry(&mut self);
    /// `set-nice`, which only `show sess` shows: there are no priorities among
    /// tasks.
    fn set_nice(&mut self, nice: i32);
    /// `set-fc-mark` and, of the connection to the server, `set-bc-mark`.
    fn set_mark(&mut self, server: bool, mark: u32);
    /// `set-fc-tos` and `set-bc-tos`.
    fn set_tos(&mut self, server: bool, tos: i32);
    /// Where `last_entity` and `waiting_entity` are kept.
    fn entities(&self) -> &Rc<Entities>;
    /// Nothing waits any more: every rule says so, which makes nothing.
    fn resume_entities(&self);
    /// `set-log-level`, `None` being `silent`.
    fn set_log_level(&mut self, level: Option<u8>);

    /// The level of `txn:deflog()`, `None` of a stream which is silent.
    fn default_log_level(&mut self) -> Option<u8>;
    /// `do-log`, for the rule set `origin` names.
    fn do_log(&mut self, rule: &crate::log::DoLog<'_>);
    /// `track-sc*` and the `sc-*` actions, in a rule of `proxy`.
    fn table_action(&mut self, action: &Action, proxy: &[u8], phase: Phase);
    /// The class, or else the offset, by which the stream is queued.
    fn set_priority(&mut self, class: bool, value: i64);
    /// The proxy's error message of `status` (`http_error_message`).
    fn error_message(&mut self, status: u16) -> Option<Message>;
    fn shared(&self) -> &Arc<Shared>;
    fn session(&self) -> &crate::session::Session;
    fn frontend_name(&self) -> &[u8];
    /// Whether control characters are refused in header values
    /// (`reject-ctl-in-header-trailer`).
    fn rejects_ctl(&self) -> bool;
    /// The thread the stream is on, counted from 0.
    fn thread_index(&self) -> usize;
    /// The index of the backend of the stream, or of its frontend before one is chosen.
    fn backend_index(&self) -> usize;
    /// The connections of a TCP stream.
    fn tcp_pipe(&mut self) -> Option<&mut crate::tcp::pipe::Pipe>;
    /// Whether the stream handles HTTP messages.
    fn is_http(&self) -> bool;
    /// Whether the request came as HTTP/1.1.
    fn client_is_11(&self) -> bool;
    /// The stream's number (`uniq_id`).
    fn stream_number(&self) -> u32;
    /// The filters of the stream.
    fn filters(&self) -> Option<crate::filters::Filters>;
    /// Counts a header which there was no room to add.
    fn count_failed_rewrite(&mut self) {}
    /// What the Lua functions of the stream keep: in the shared state and in the thread's.
    fn lua_contexts(&mut self) -> &mut [hap_lua::api::StreamContext; 2];
    /// What wakes the stream while a Lua function of it waits for something of its own, such as a socket.
    fn lua_signal(&mut self) -> Arc<crate::lua::Waker>;
    /// Whether the request came as to a proxy, under
    /// `option http-use-proxy-header` (`TX_USE_PX_CONN`).
    fn to_proxy(&self) -> bool;
    /// `use-service`: the service answers in place of a server.
    fn use_service(&mut self, service: Box<dyn crate::service::Service>);
    /// Whether something of the proxy's own is to answer already.
    fn answered(&self) -> bool;
    /// `cache-use`: answers from the cache if it can, else returns the `103`
    /// to send if the cache has hints.
    fn cache_use(&mut self, cache: &[u8], no_early_hints: bool) -> Option<Box<Message>>;
    /// `cache-store`, a rule of `proxy`.
    fn cache_store(&mut self, proxy: &[u8], cache: &[u8]);
}

/// Why a rule could not be applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Error {
    /// Counted as a failed rewrite; fatal in strict mode only.
    Rewrite,
    Invalid,
    Internal,
}

/// Runs the rules of one proxy, `sets` being those of its `defaults` section and
/// its own. Every rule's condition sees what earlier ones did. `proxy` is the
/// name of the proxy.
pub fn run<'a>(
    sets: &[&'a [HttpRule]],
    proxy: &[u8],
    phase: Phase,
    target: &mut dyn Target,
    at: &mut Position,
) -> Verdict<'a> {
    while let Some(rules) = sets.get(at.set).copied() {
        while let Some(rule) = rules.get(at.rule) {
            at.rule += 1;
            // A function which waits has had its condition checked.
            if at.lua.is_none()
                && at.resolve.is_none()
                && at.ocsp.is_none()
                && !std::mem::take(&mut at.spoe)
                && let Some(condition) = &rule.condition
                && condition.holds(phase.options(), as_context(target)) != Some(true)
            {
                continue;
            }
            let next = rules.get(at.rule);
            target.resume_entities();
            let verdict = match apply(rule, proxy, phase, target, at, next) {
                // Nothing of C's waits for what is only sent along.
                Ok(Some(verdict @ Verdict::Wait(Wait::Interim(_)))) => return verdict,
                Ok(Some(verdict)) => verdict,
                Ok(None) => continue,
                Err(Error::Rewrite) if at.lax => continue,
                Err(Error::Rewrite) => Verdict::RewriteFailed,
                Err(Error::Invalid) => Verdict::Invalid,
                Err(Error::Internal) => Verdict::Failed,
            };
            let waits = matches!(verdict, Verdict::Wait(_));
            target.entities().rule(rule, waits);
            return verdict;
        }
        // Nothing of a set without rules is there to be dropped, and most
        // requests meet only such sets.
        if rules.is_empty() {
            at.set += 1;
        } else {
            *at = Position {
                set: at.set + 1,
                ..at.next_proxy()
            };
        }
    }
    Verdict::Continue
}

/// Starts what `do-resolve` asks for, unless its expression gives no name.
pub fn resolve(
    shared: &Arc<Shared>,
    section: &[u8],
    prefer_ipv4: bool,
    name: &Expr,
    options: u32,
    context: &mut dyn Context,
) -> Option<Box<Resolve>> {
    let sample = name.fetch_as(options | opt::FINAL, SmpType::Str, context)?;
    Resolve::new(shared, section, sample.data.bytes(), prefer_ipv4).map(Box::new)
}

/// Puts what was found into the variable of `do-resolve`.
pub fn set_resolved(context: &mut dyn Context, variable: &[u8], address: Option<IpAddr>) {
    let data = match address {
        Some(IpAddr::V4(address)) => Data::Ipv4(address),
        Some(IpAddr::V6(address)) => Data::Ipv6(address),
        None => return,
    };
    if let Ok(desc) = VarDesc::parse(variable) {
        context.with_vars(&mut |scopes, limits| {
            scopes.set(&desc, Some(&data), 0, limits);
        });
    }
}

impl Position {
    /// Keeps the rule in hand for the next run.
    fn stay(&mut self) {
        self.rule = self.rule.saturating_sub(1);
    }
}

/// Applies one rule whose condition holds; `next` is the one written after it.
fn apply<'a>(
    rule: &'a HttpRule,
    proxy: &[u8],
    phase: Phase,
    target: &mut dyn Target,
    at: &mut Position,
    next: Option<&HttpRule>,
) -> Result<Option<Verdict<'a>>, Error> {
    let direction = phase.direction();
    let size = target.shared().global.tune.bufsize as usize;
    let action = &rule.action;
    match action {
        Action::Lua { name, args } => {
            let kind = match phase {
                Phase::Request => RuleKind::HttpRequest,
                Phase::Response => RuleKind::HttpResponse,
                Phase::AfterResponse => RuleKind::HttpAfterResponse,
            };
            let refusal = at.refusal;
            let place = (rule.file.as_slice(), rule.line);
            let action = (name.as_slice(), args.as_slice(), place);
            let step = crate::lua::run_action(kind, action, proxy, target, &mut at.lua, refusal);
            if at.lua.is_some() {
                at.stay();
            }
            return Ok(step.map(|step| match step {
                Step::Stop => Verdict::Stop,
                Step::Done => Verdict::Done,
                Step::Failed => Verdict::Failed,
                Step::Deny => Verdict::Forbid,
                Step::Invalid => Verdict::Invalid,
                Step::Answer(message) => Verdict::Answer(message),
                Step::Quit => Verdict::Quit,
                Step::Abandon => Verdict::Abandon,
                Step::Wait(wake) => Verdict::Wait(Wait::Lua(wake)),
            }));
        }
        Action::DoResolve {
            variable,
            resolvers,
            prefer_ipv4,
            name,
        } => {
            if at.resolve.is_none() {
                let shared = target.shared().clone();
                at.resolve = resolve(
                    &shared,
                    resolvers,
                    *prefer_ipv4,
                    name,
                    phase.options(),
                    as_context(target),
                );
            }
            let Some(mut waiting) = at.resolve.take() else {
                return Ok(None);
            };
            match waiting.poll() {
                Some(address) => set_resolved(as_context(target), variable, address),
                // The stream takes no more waiting.
                None if at.refusal.is_some() => {}
                None => {
                    let wake = waiting.wake();
                    at.resolve = Some(waiting);
                    at.stay();
                    return Ok(Some(Verdict::Wait(Wait::Resolve(wake))));
                }
            }
        }
        Action::DoOcspRequest {
            status_var,
            reason_var,
        } => {
            // With its client gone the rule does nothing (`ACT_OPT_FINAL`).
            if at.refusal.is_some() {
                at.ocsp = None;
                return Ok(None);
            }
            let found = match at.ocsp.take() {
                Some(check) => match check.poll() {
                    Some(verdict) => Ok(verdict),
                    None => Err(check),
                },
                None => {
                    let shared = target.shared().clone();
                    let backend = target.backend_index();
                    match check_client(&shared, as_context(target), backend) {
                        Start::Done(verdict) => Ok(verdict),
                        Start::Wait(check) => Err(check),
                    }
                }
            };
            match found {
                Ok(verdict) => {
                    let reason = reason_var.as_deref();
                    set_variables(as_context(target), status_var, reason, verdict);
                }
                Err(check) => {
                    let wake = check.wake();
                    at.ocsp = Some(check);
                    at.stay();
                    return Ok(Some(Verdict::Wait(Wait::Resolve(wake))));
                }
            }
        }
        Action::UseService(Service::PrometheusExporter) => {
            if target.answered() {
                return Err(Error::Internal);
            }
            let service = crate::services::prometheus::service(target);
            target.use_service(service);
            return Ok(Some(Verdict::Stop));
        }
        Action::UseService(Service::Lua(name)) => {
            // Where the cache answers already, C cannot attach another (`sc_applet_create`).
            if target.answered() {
                return Err(Error::Internal);
            }
            let service = crate::lua::service(target, name).ok_or(Error::Internal)?;
            target.use_service(service);
            return Ok(Some(Verdict::Stop));
        }
        Action::CacheUse {
            cache,
            no_early_hints,
        } => {
            let hints = target.cache_use(cache, *no_early_hints);
            return Ok(hints.map(|hints| Verdict::Wait(Wait::Interim(hints))));
        }
        Action::CacheStore(cache) => target.cache_store(proxy, cache),
        Action::SendSpoeGroup { engine, group, .. } => {
            let direction = phase.direction();
            let names = (engine.as_slice(), group.as_slice());
            let last = at.refusal.is_some();
            if crate::filters::send_spoe_group(proxy, names, direction, last, target)
                == crate::filters::Step::Wait
            {
                at.stay();
                at.spoe = true;
                return Ok(Some(Verdict::Wait(Wait::Lua(crate::lua::Wake::Event))));
            }
        }
        Action::SetBandwidthLimit(rule) => {
            crate::filters::set_bandwidth_limit(proxy, rule, phase.options(), target);
        }
        Action::Allow => return Ok(Some(Verdict::Stop)),
        Action::Deny(reply) => return Ok(Some(Verdict::Deny(reply))),
        Action::Tarpit(reply) => return Ok(Some(Verdict::Tarpit(reply))),
        Action::Return(reply) => return Ok(Some(Verdict::Return(reply))),
        Action::Reject => return Ok(Some(Verdict::Reject)),
        Action::SilentDrop { rst_ttl } => return Ok(Some(Verdict::SilentDrop(*rst_ttl))),
        Action::Redirect(rule) => {
            let response = redirect(rule, target).map_err(|()| Error::Internal)?;
            return Ok(response.map(|m| Verdict::Respond(Box::new(m))));
        }
        Action::Auth { realm } => {
            let response = challenge(realm.as_deref().unwrap_or(proxy), target)?;
            return Ok(Some(Verdict::Respond(Box::new(response))));
        }
        Action::SetHeader { name, value } | Action::AddHeader { name, value } => {
            let value = value.render(as_log(target), size);
            let message = target.message_mut(direction);
            if matches!(action, Action::SetHeader { .. }) {
                remove_headers(message, HeaderMatch::Exact(name));
            }
            message
                .add_header(name, &value, true)
                .map_err(|_| Error::Rewrite)?;
        }
        Action::DelHeader { name, matching } => {
            let message = target.message_mut(direction);
            match matching {
                NameMatch::Exact => remove_headers(message, HeaderMatch::Exact(name)),
                NameMatch::Prefix => remove_headers(message, HeaderMatch::Prefix(name)),
                NameMatch::Suffix => remove_headers(message, HeaderMatch::Suffix(name)),
                NameMatch::Substring => remove_headers(message, HeaderMatch::Substring(name)),
                NameMatch::Regex(regex) => {
                    let matches = |name: &[u8]| regex.is_match(name);
                    remove_headers(message, HeaderMatch::Matching(&matches));
                }
            }
        }
        Action::ReplaceHeader {
            name,
            regex,
            value,
            each_value,
        } => {
            let replacement = value.render(as_log(target), size);
            rewrite::check_backrefs(value, &replacement)?;
            let rejects = target.rejects_ctl();
            let message = target.message_mut(direction);
            rewrite::headers(
                message,
                name,
                regex,
                &replacement,
                !each_value,
                size,
                rejects,
            )?;
        }
        Action::ReplaceLine { part, regex, value } => {
            // The format comes first: a converter in it may use the captures.
            let replacement = value.render(as_log(target), size);
            rewrite::check_backrefs(value, &replacement)?;
            let rejects = target.rejects_ctl();
            let message = target.message_mut(Direction::Request);
            rewrite::line(message, *part, regex, &replacement, size, rejects)?;
        }
        Action::SetLine { part, value } => {
            let mut new = Vec::new();
            if *part == LinePart::Query {
                new.push(b'?');
            }
            let room = size - new.len();
            new.extend(value.render(as_log(target), room));
            rewrite::set_part(target.message_mut(Direction::Request), *part, &new)?;
        }
        Action::SetMethod(value) => {
            let value = value.render(as_log(target), size);
            target
                .message_mut(direction)
                .replace_request_method(&value)
                .map_err(|_| Error::Rewrite)?;
        }
        Action::SetStatus { status, reason } => {
            let reason = match reason {
                Some(reason) => reason.as_slice(),
                None => hap_http::status::reason(*status).as_bytes(),
            };
            target
                .message_mut(Direction::Response)
                .replace_response_status(status.to_string().as_bytes(), Some(reason))
                .map_err(|_| Error::Rewrite)?;
        }
        Action::NormalizeUri(normalizer) => {
            normalize::apply(target.message_mut(Direction::Request), *normalizer, size)?;
        }
        Action::StrictMode(on) => at.lax = !on,
        Action::SetHeadersBin {
            headers,
            prefix,
            replace,
        } => {
            if let Some(data) = binary(headers, phase, target) {
                let message = target.message_mut(direction);
                rewrite::add_binary(message, &data, prefix.as_deref(), *replace)?;
            }
        }
        Action::DelHeadersBin { names, matching } => {
            if let Some(data) = binary(names, phase, target) {
                rewrite::remove_binary(target.message_mut(direction), &data, matching)?;
            }
        }
        Action::EarlyHint { name, value } => {
            return early_hint(name, value, target, at, next, size);
        }
        Action::Pause(delay) => {
            let time = match delay {
                Delay::Millis(time) => i64::from(*time),
                Delay::Expression(expr) => expr
                    .fetch_as(phase.options(), SmpType::Sint, as_context(target))
                    .map_or(0, |sample| match sample.data {
                        Data::Sint(time) => time,
                        _ => 0,
                    }),
            };
            if time > 0 {
                let time = Duration::from_millis(time.min(i64::from(i32::MAX)) as u64);
                return Ok(Some(Verdict::Wait(Wait::Pause(time))));
            }
        }
        Action::WaitForBody {
            time,
            at_least,
            no_fail,
            large_buffer,
        } => {
            return Ok(Some(Verdict::Wait(Wait::Body {
                time: *time,
                at_least: *at_least,
                no_fail: *no_fail,
                large_buffer: *large_buffer,
            })));
        }
        Action::Capture { expr, slot } => capture(expr, *slot, proxy, phase, target),
        Action::UpdateMap {
            op,
            file,
            key,
            value,
        } => maps::update(*op, file, key, value.as_deref(), target),
        Action::SetVar {
            var,
            conditions,
            value,
        } => {
            let data = match value {
                VarValue::Format(format) => Some(Data::Str(format.render(as_log(target), size))),
                VarValue::Expression(expr) => {
                    let mut sample = Sample::new(phase.options());
                    expr.process(&mut sample, as_context(target))
                        .then_some(sample.data)
                }
            };
            if data.is_some() {
                let mut data = data;
                as_context(target).with_vars(&mut |scopes, limits| {
                    if let Some(data) = data.take() {
                        scopes.set_owned(var, data, *conditions, limits);
                    }
                });
            }
        }
        Action::SetVarsFromMap {
            scope,
            map,
            value_type,
        } => {
            let shared = target.shared().clone();
            maps::variables(*scope, map, *value_type, &shared, as_context(target));
        }
        Action::UnsetVar(var) => as_context(target).with_vars(&mut |scopes, limits| {
            scopes.unset(var, limits);
        }),
        Action::SetAddress { part, value } => {
            tcp::rules::set_address_from(target, *part, value, phase.options());
        }
        Action::TrackSc { .. }
        | Action::ScIncGpc { .. }
        | Action::ScAddGpc { .. }
        | Action::ScSetGpt { .. } => target.table_action(action, proxy, phase),
        Action::DisableL7Retry => target.disable_l7_retry(),
        Action::SetMark { .. }
        | Action::SetTos { .. }
        | Action::SetLogLevel(_)
        | Action::DoLog { .. } => connection_action(action, target),
        &Action::SetNice(nice) => target.set_nice(nice),
        Action::WaitForHandshake => {
            let early = as_context(target).tls().and_then(|tls| tls.early.as_ref());
            if early.is_some_and(|early| early.pending()) {
                return Ok(Some(Verdict::Wait(Wait::Handshake)));
            }
        }
        Action::SetTimeout { kind, value } => {
            let millis = match value {
                Delay::Millis(millis) => Some(*millis),
                // C keeps the low 32 bits of the number.
                Delay::Expression(expr) => expr
                    .fetch_as(opt::FINAL, SmpType::Sint, as_context(target))
                    .map(|sample| match sample.data {
                        Data::Sint(time) => time as u32,
                        _ => 0,
                    }),
            };
            if let Some(millis) = millis {
                target.set_timeout(*kind, millis);
            }
        }
        Action::SetRetries(value) => set_retries(target, value, phase.options()),
        Action::SetPriorityClass(value) | Action::SetPriorityOffset(value) => {
            let class = matches!(action, Action::SetPriorityClass(_));
            set_priority(target, class, value, phase.options());
        }
        // The configuration refuses to start with any other action
        // (`is_served`); one that slips through fails the request.
        _ => return Err(Error::Internal),
    }
    Ok(None)
}

/// The actions on the connections and the log, which TCP rules have too.
pub(crate) fn connection_action(action: &Action, target: &mut dyn Target) {
    match action {
        Action::SetMark { server, value } => {
            if let Some(mark) = integer(value, target) {
                target.set_mark(*server, mark as u32);
            }
        }
        Action::SetTos { server, value } => {
            if let Some(tos) = integer(value, target) {
                target.set_tos(*server, tos as i32);
            }
        }
        Action::SetLogLevel(level) => target.set_log_level(*level),
        Action::DoLog {
            origin,
            profile,
            loggers,
            place,
        } => target.do_log(&crate::log::DoLog {
            origin,
            profile: profile.as_deref(),
            loggers: loggers.as_deref(),
            place: (&place.0, place.1),
        }),
        _ => {}
    }
}

/// `extract_int_from_rule()`: expressions are those of the request whichever
/// way the rules run.
fn integer(value: &IntValue, target: &mut dyn Target) -> Option<i64> {
    match value {
        IntValue::Constant(value) => Some(i64::from(*value)),
        IntValue::Expression(expr) => {
            let options = opt::DIR_REQ | opt::FINAL;
            let sample = expr.fetch_as(options, SmpType::Sint, as_context(target))?;
            match sample.data {
                Data::Sint(value) => Some(value),
                _ => None,
            }
        }
    }
}

/// `set-retries`: a number, or an expression which gives one of 0 to 100.
pub(crate) fn set_retries(target: &mut dyn Target, value: &IntValue, options: u32) {
    let retries = match value {
        IntValue::Constant(retries) => Some(i64::from(*retries)),
        IntValue::Expression(expr) => {
            let sample = expr.fetch_as(options, SmpType::Sint, as_context(target));
            match sample.map(|sample| sample.data) {
                Some(Data::Sint(retries @ 0..=100)) => Some(retries),
                _ => None,
            }
        }
    };
    if let Some(retries) = retries {
        target.set_retries(retries);
    }
}

/// `set-priority-class` and `set-priority-offset`: an expression which gives
/// nothing changes nothing.
pub(crate) fn set_priority(
    target: &mut dyn Target,
    class: bool,
    value: &hap_sample::expr::Expr,
    options: u32,
) {
    let sample = value.fetch_as(options, SmpType::Sint, as_context(target));
    if let Some(Data::Sint(value)) = sample.map(|sample| sample.data) {
        target.set_priority(class, value);
    }
}

/// `capture`: the slots are those of the frontend, so a rule which declares
/// one does nothing elsewhere.
fn capture(
    expr: &hap_sample::expr::Expr,
    slot: CaptureSlot,
    proxy: &[u8],
    phase: Phase,
    target: &mut dyn Target,
) {
    let index = match slot {
        CaptureSlot::New { index, .. } if target.frontend_name() == proxy => index,
        CaptureSlot::New { .. } => return,
        CaptureSlot::Id(id) => id,
    };
    if let Some(sample) = expr.fetch_as(phase.options(), SmpType::Str, as_context(target)) {
        let value = sample.data.bytes();
        as_context(target).set_capture(phase.direction(), index as usize, value);
    }
}

fn binary(expr: &hap_sample::expr::Expr, phase: Phase, target: &mut dyn Target) -> Option<Vec<u8>> {
    let sample = expr.fetch_as(phase.options(), SmpType::Bin, as_context(target))?;
    match sample.data {
        Data::Bin(data) | Data::Str(data) => Some(data),
        _ => None,
    }
}

/// `early-hint`: headers of a `103` response, which goes out once no
/// unconditional `early-hint` follows.
fn early_hint<'a>(
    name: &[u8],
    value: &hap_sample::logformat::LogFormat,
    target: &mut dyn Target,
    at: &mut Position,
    next: Option<&HttpRule>,
    size: usize,
) -> Result<Option<Verdict<'a>>, Error> {
    let version_11 = target
        .message_mut(Direction::Request)
        .request_line()
        .is_some_and(|line| line.flags.has(LineFlags::VER_11));
    if !version_11 {
        return Ok(None);
    }
    // Collect this rule and the unconditional ones that follow it.
    let value = value.render(as_log(target), size);
    let mut hint = match at.hint.take() {
        Some(hint) => hint,
        None => interim(103, b"Early Hints", target.shared().message_capacity())?,
    };
    hint.add_header(name, &value, false)
        .map_err(|_| Error::Internal)?;
    let more = next.is_some_and(|rule| {
        rule.condition.is_none() && matches!(rule.action, Action::EarlyHint { .. })
    });
    if more {
        at.hint = Some(hint);
        return Ok(None);
    }
    hint.push(Block::EndOfHeaders)
        .map_err(|_| Error::Internal)?;
    Ok(Some(Verdict::Wait(Wait::Interim(hint))))
}

/// The start of an interim response.
fn interim(status: u16, reason: &[u8], capacity: usize) -> Result<Box<Message>, Error> {
    let mut message = Box::new(Message::new(capacity));
    let flags = LineFlags::IS_RESP | LineFlags::VER_11 | LineFlags::XFER_LEN | LineFlags::BODYLESS;
    message
        .push(Block::Response(StatusLine {
            flags: LineFlags(flags),
            status,
            version: b"HTTP/1.1".into(),
            code: status.to_string().into_bytes().into(),
            reason: reason.into(),
        }))
        .map_err(|_| Error::Internal)?;
    Ok(message)
}

/// The `401` of `auth` (`http_action_auth`).
pub(crate) fn challenge(realm: &[u8], target: &mut dyn Target) -> Result<Message, Error> {
    let (status, header): (u16, &[u8]) = if target.to_proxy() {
        (407, b"proxy-authenticate")
    } else {
        (401, b"www-authenticate")
    };
    let mut message = target.error_message(status).ok_or(Error::Internal)?;
    remove_headers(&mut message, HeaderMatch::Exact(header));
    let value = [b"Basic realm=\"", realm, b"\""].concat();
    message
        .add_header(header, &value, false)
        .map_err(|_| Error::Internal)?;
    Ok(message)
}

fn as_context(target: &mut dyn Target) -> &mut dyn hap_sample::Context {
    target
}

fn as_log(target: &mut dyn Target) -> &mut dyn LogContext {
    target
}

pub(crate) fn remove_headers(message: &mut Message, name: HeaderMatch<'_>) {
    let mut after = None;
    while let Some(mut pos) = message.find_header_matching(name, after.as_ref(), true) {
        message.remove_header_value(&mut pos);
        after = Some(pos);
    }
}
