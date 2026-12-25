//! `filter spoe`: the file it names, with its own `spoe-agent`, `spoe-group`
//! and `spoe-message` sections, and the checks which tie them to each other, to
//! the proxy and to the `send-spoe-group` rules.
//! C: flt_spoe.c: parse_spoe_flt(), cfg_parse_spoe_*(), spoe_check(),
//! check_send_spoe_group()

use hap_core::msg;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::sync::Arc;

use hap_sample::Expr;
use hap_sample::acl::{AclSet, Condition};
use hap_sample::place::{place_name, val};
use hap_sample::vars::VarDesc;

mod sections;

pub(crate) use sections::SECTIONS;

use super::FilterConfig;
use crate::cond::Facts;
use crate::diag::{Diagnostics, ErrorCode};
use crate::global::{Global, System};
use crate::parse::ParseState;
use crate::parse::{self, Context};
use crate::proxy::logging::Logger;
use crate::proxy::sample::SampleState;
use crate::proxy::{Caps, Mode, Proxies, Proxy, find_backend};
use crate::sections::log_profile::LogProfiles;
use crate::sections::ring::{Rings, Sinks};
use crate::sections::{Sections, loggers};
use crate::unserved::Unserved;
use hap_lua::api::States;

/// The events a message can be sent on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    ClientSession,
    FrontendTcpRequest,
    SwitchingRules,
    BackendTcpRequest,
    FrontendHttpRequest,
    BackendHttpRequest,
    ServerSession,
    TcpResponse,
    HttpResponse,
}

impl Event {
    fn parse(word: &[u8]) -> Option<Event> {
        Some(match word {
            b"on-client-session" => Event::ClientSession,
            b"on-frontend-tcp-request" => Event::FrontendTcpRequest,
            b"on-switching-rules" => Event::SwitchingRules,
            b"on-backend-tcp-request" => Event::BackendTcpRequest,
            b"on-frontend-http-request" => Event::FrontendHttpRequest,
            b"on-backend-http-request" => Event::BackendHttpRequest,
            b"on-server-session" => Event::ServerSession,
            b"on-tcp-response" => Event::TcpResponse,
            b"on-http-response" => Event::HttpResponse,
            _ => return None,
        })
    }

    fn of_frontends(self) -> bool {
        matches!(
            self,
            Event::ClientSession
                | Event::FrontendTcpRequest
                | Event::SwitchingRules
                | Event::FrontendHttpRequest
        )
    }

    /// Where the arguments of a message sent then are evaluated, in a proxy
    /// which can do `caps`.
    fn places(self, caps: Caps) -> u32 {
        let both = |fe: u32, be: u32| {
            let fe = if caps.contains(Caps::FE) { fe } else { 0 };
            fe | if caps.contains(Caps::BE) { be } else { 0 }
        };
        match self {
            Event::ClientSession => val::FE_CON_ACC,
            Event::FrontendTcpRequest => val::FE_REQ_CNT,
            Event::SwitchingRules => val::FE_SET_BCK,
            Event::FrontendHttpRequest => val::FE_HRQ_HDR,
            Event::BackendTcpRequest => both(val::FE_REQ_CNT, val::BE_REQ_CNT),
            Event::BackendHttpRequest => both(val::FE_HRQ_HDR, val::BE_HRQ_HDR),
            Event::ServerSession => val::BE_SRV_CON,
            Event::TcpResponse => both(val::FE_RES_CNT, val::BE_RES_CNT),
            Event::HttpResponse => both(val::FE_HRS_HDR, val::BE_HRS_HDR),
        }
    }
}

/// What the `spoe-agent` section says.
#[derive(Debug, Clone)]
pub struct Agent {
    pub id: Vec<u8>,
    pub file: Vec<u8>,
    pub line: u32,
    /// `use-backend`; empty until the line is read.
    pub backend: Vec<u8>,
    /// `timeout processing` in milliseconds, 0 waiting for ever.
    pub processing: u32,
    pub var_prefix: Option<Vec<u8>>,
    pub var_on_error: Option<Vec<u8>>,
    pub var_process_time: Option<Vec<u8>>,
    pub var_total_time: Option<Vec<u8>>,
    pub pipelining: bool,
    pub force_set_var: bool,
    pub continue_on_error: bool,
    pub max_frame_size: u32,
}

/// A `spoe-message` section.
#[derive(Debug)]
pub struct Message {
    pub id: Vec<u8>,
    pub file: Vec<u8>,
    pub line: u32,
    pub event: Option<Event>,
    /// The name, if the word has one, and what is sent.
    pub args: Vec<(Option<Vec<u8>>, Expr)>,
    pub acls: AclSet,
    pub condition: Option<Condition>,
}

/// A `spoe-group` section the agent names.
#[derive(Debug)]
pub struct Group {
    pub id: Vec<u8>,
    pub file: Vec<u8>,
    pub line: u32,
    /// Positions in [`SpoeFilter::messages`].
    pub messages: Vec<usize>,
}

/// What `filter spoe` configures.
#[derive(Debug)]
pub struct SpoeFilter {
    /// The name `send-spoe-group` rules know it by.
    pub engine: Vec<u8>,
    pub agent: Agent,
    /// All messages of the file.
    pub messages: Vec<Message>,
    /// The messages sent on their events, in the order the agent names them.
    pub on_event: Vec<usize>,
    pub groups: Vec<Group>,
    pub loggers: Vec<Logger>,
    pub dontlog_normal: bool,
}

/// A `spoe-group` section as read.
#[derive(Debug)]
struct Declared {
    id: Vec<u8>,
    file: Vec<u8>,
    line: u32,
    messages: Vec<Vec<u8>>,
}

/// What the sections of an SPOE file are read into.
#[derive(Debug, Default)]
pub(crate) struct Reading {
    /// The `engine` of the filter line, whose scope is read.
    engine: Option<Vec<u8>>,
    /// The proxy being filtered, whose expressions these are.
    proxy: Option<Box<Proxy>>,
    agent: Option<Agent>,
    messages: Vec<Message>,
    message: Option<usize>,
    groups: Vec<Declared>,
    group: Option<usize>,
    /// What the agent's `messages`, `groups` and `register-var-names` name.
    wanted_messages: Vec<Vec<u8>>,
    wanted_groups: Vec<Vec<u8>>,
    var_names: Vec<Vec<u8>>,
    loggers: Vec<Logger>,
    dontlog_normal: bool,
}

/// What reading a file once the configuration has been read needs beyond
/// what the checks have at hand: a `filter-config spoe` is configured then.
pub(crate) struct Loader<'a> {
    pub facts: &'a mut Facts,
    pub unserved: &'a mut Unserved,
    pub lua: &'a mut Option<States>,
    pub state: &'a mut ParseState,
}

impl Loader<'_> {
    #[allow(clippy::too_many_arguments)]
    pub fn read(
        &mut self,
        proxy: &mut Proxy,
        words: &[&[u8]],
        sample: &mut SampleState,
        diag: &mut Diagnostics,
        global: &mut Global,
        sections: &mut Sections,
        system: &dyn System,
    ) -> Result<FilterConfig, Option<Vec<u8>>> {
        let mut env = self.state.env.clone();
        let mut proxies = Proxies::default();
        proxies.sample = std::mem::take(sample);
        let mut context = Context {
            env: &mut env,
            diag,
            discovery: false,
            file: b"",
            line: 0,
            global,
            facts: self.facts,
            system,
            proxies: &mut proxies,
            sections,
            unserved: self.unserved,
            after_other_section: true,
            lua: self.lua,
            state: self.state,
        };
        let result = filter_line(&mut context, proxy, words);
        *sample = proxies.sample;
        result
    }
}

/// Reads the arguments of a `spoe` filter, from the keyword on, and the file
/// they name. The error is missing where C says no more than that there is one.
pub(super) fn filter_line(
    context: &mut Context,
    proxy: &mut Proxy,
    words: &[&[u8]],
) -> Result<FilterConfig, Option<Vec<u8>>> {
    let keyword = words.first().copied().unwrap_or_default();
    let (mut file, mut engine) = (None, None);
    let mut rest = words.get(1..).unwrap_or_default();
    while let Some((&option, after)) = rest.split_first().filter(|(w, _)| !w.is_empty()) {
        let slot = match option {
            b"config" => &mut file,
            b"engine" => &mut engine,
            _ => return Err(Some([b"unknown keyword '", option, b"'"].concat())),
        };
        let Some(&value) = after.first().filter(|v| !v.is_empty()) else {
            let parts = [b"'", keyword, b"' : '", option, b"' option without value"];
            return Err(Some(parts.concat()));
        };
        *slot = Some(value);
        rest = &after[1..];
    }
    let Some(file) = file else {
        return Err(Some([b"'", keyword, b"' : missing config file"].concat()));
    };
    let filter = read(context, proxy, file, engine)?;
    Ok(FilterConfig::Spoe(Arc::new(filter)))
}

/// Reads the file and ties together what its sections declare.
fn read(
    context: &mut Context,
    proxy: &mut Proxy,
    file: &[u8],
    engine: Option<&[u8]>,
) -> Result<SpoeFilter, Option<Vec<u8>>> {
    context.state.spoe = Reading {
        engine: engine.map(<[u8]>::to_vec),
        ..Reading::default()
    };
    let Ok(loaded) = crate::load::load(OsStr::from_bytes(file), context.diag) else {
        // C does not put the sections of the configuration back.
        context.state.sections_lost.get_or_insert(None);
        return Err(None);
    };
    let dummy = Proxy::internal(b"", Caps::empty(), 0);
    context.state.spoe.proxy = Some(Box::new(std::mem::replace(proxy, dummy)));
    let status = parse::read_nested(context, file, &loaded.content);
    let mut reading = std::mem::take(&mut context.state.spoe);
    if let Some(read) = reading.proxy.take() {
        *proxy = *read;
    }
    let said = |parts: &[&[u8]]| Some(parts.concat());
    if status.intersects(ErrorCode::ABORT | ErrorCode::FATAL) {
        return Err(said(&[b"Error(s) found in configuration file ", file]));
    }
    let Some(agent) = reading.agent.take() else {
        return Err(said(&[b"No SPOE agent found in file ", file]));
    };
    tie(context, proxy, reading, agent).map_err(Some)
}

/// What `parse_spoe_flt()` does once the file has been read.
fn tie(
    context: &mut Context,
    proxy: &Proxy,
    mut reading: Reading,
    mut agent: Agent,
) -> Result<SpoeFilter, Vec<u8>> {
    let at = [&b" declared at "[..], &agent.file, &msg!(":{}", agent.line)].concat();
    if agent.backend.is_empty() {
        let parts = [b"No backend declared for SPOE agent '", &agent.id[..], b"'"];
        return Err([&parts.concat()[..], &at].concat());
    }
    if agent.processing == 0 {
        let tail = msg!(
            ":{}.\n   | While not properly invalid, you will certainly encounter various \
                 problems\n   | with such a configuration. To fix this, please ensure it is set \
                 to a non-zero value.",
            agent.line
        );
        let parts = [
            b"Proxy '",
            &proxy.name[..],
            b"': missing 'processing' timeout for SPOE agent '",
            &agent.id,
            b"' declare at ",
            &agent.file,
            tail.as_slice(),
        ];
        context.diag.warning(parts.concat());
    }
    if agent.var_prefix.is_none() {
        let allowed = |c: &u8| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'.';
        if !agent.id.iter().all(allowed) {
            let parts = [
                b"Invalid variable prefix '",
                &agent.id[..],
                b"' for SPOE agent '",
                &agent.id,
                b"'",
                &at,
                b". Use 'option var-prefix' to set it. Only [a-zA-Z0-9_.] chars are \
                  supported.\n",
            ];
            return Err(parts.concat());
        }
        agent.var_prefix = Some(agent.id.clone());
    }

    let prefix = agent.var_prefix.as_deref().unwrap_or_default();
    // Of the total time C names the variable of the processing time.
    let total_as = agent.var_process_time.as_deref().unwrap_or(b"(null)");
    let options = [
        (&agent.var_on_error, None),
        (&agent.var_process_time, None),
        (&agent.var_total_time, Some(total_as)),
    ];
    for (name, shown) in options {
        if let Some(name) = name {
            let shown = shown.unwrap_or(name);
            register(context, &agent.id, b"txn", prefix, name, shown)?;
        }
    }

    let mut messages = std::mem::take(&mut reading.messages);
    let mut on_event = Vec::new();
    let mut groups = Vec::new();
    if reading.wanted_messages.is_empty() && reading.wanted_groups.is_empty() {
        let parts = [
            b"Proxy '",
            &proxy.name[..],
            b"': No message/group used by SPOE agent '",
            &agent.id,
            b"'",
            &at,
            b".",
        ];
        context.diag.warning(parts.concat());
    } else {
        for wanted in &reading.wanted_messages {
            let Some(found) = messages.iter().position(|m| m.id == *wanted) else {
                let place = msg!(":{}", agent.line);
                let parts = [
                    b"SPOE agent '",
                    &agent.id[..],
                    b"' try to use undefined SPOE message '",
                    wanted,
                    b"' at ",
                    &agent.file,
                    place.as_slice(),
                ];
                return Err(parts.concat());
            };
            if attach(context, proxy, &mut messages[found])? {
                on_event.push(found);
            }
        }
        groups = group(&reading, &agent, &messages)?;
    }

    let prefix = agent.var_prefix.as_deref().unwrap_or_default();
    for name in &reading.var_names {
        register(context, &agent.id, b"proc", prefix, name, name)?;
    }
    Ok(SpoeFilter {
        engine: reading.engine.unwrap_or_else(|| agent.id.clone()),
        agent,
        messages,
        on_event,
        groups,
        loggers: reading.loggers,
        dontlog_normal: reading.dontlog_normal,
    })
}

/// Declares `<scope>.<prefix>.<name>`, which `agent` sets. A refusal names it
/// `<prefix>.<shown>`.
fn register(
    context: &mut Context,
    agent: &[u8],
    scope: &[u8],
    prefix: &[u8],
    name: &[u8],
    shown: &[u8],
) -> Result<(), Vec<u8>> {
    let mut full = [scope, b".", prefix, b".", name].concat();
    // C writes the name into its buffer for passing things around, whose size
    // is still the default one here, and checks as many bytes as it would have
    // taken: the 0 at the buffer's end is refused.
    const ROOM: usize = 16384;
    if full.len() >= ROOM {
        full.truncate(ROOM - 1);
        full.push(0);
    }
    VarDesc::parse(&full)
        .and_then(|var| {
            let sample = &mut context.proxies.sample;
            let fits = sample.vars.declare(&var, &sample.var_limits);
            fits.then_some(()).ok_or(None)
        })
        .map_err(|why| {
            msg!(
                "SPOE agent '{}': failed to register variable {}.{} ({})",
                agent,
                prefix,
                shown,
                why.unwrap_or_else(|| b"(null)".to_vec())
            )
        })
}

/// Whether a message the agent names is sent on its event in `proxy`.
fn attach(context: &mut Context, proxy: &Proxy, message: &mut Message) -> Result<bool, Vec<u8>> {
    let caps = proxy.caps;
    if caps.contains(Caps::FE) && caps.contains(Caps::BE) {
        message.event = message.event.map(|event| match event {
            Event::BackendTcpRequest => Event::FrontendTcpRequest,
            Event::BackendHttpRequest => Event::FrontendHttpRequest,
            other => other,
        });
    }
    let place = [&message.file[..], &msg!(":{}", message.line)].concat();
    let mut ignore = |parts: &[&[u8]]| {
        let head = [b"Proxy '", &proxy.name[..], b"': "].concat();
        let parts = [&head[..], &parts.concat(), b" at ", &place, b"."];
        context.diag.warning(parts.concat());
        Ok(false)
    };
    if !caps.contains(Caps::FE) && message.event.is_some_and(Event::of_frontends) {
        return ignore(&[b"frontend event used on a backend proxy"]);
    }
    let Some(event) = message.event else {
        return ignore(&[b"Ignore SPOE message '", &message.id, b"' without event"]);
    };
    let places = event.places(caps);
    for (_, expr) in &message.args {
        if expr.fetch.places() & places == 0 {
            // C names the sources read as if they were places.
            let tail = msg!(
                ": some args extract information from '{}', none of which is available here \
                 ('{}')",
                place_name(expr.fetch.use_bits),
                place_name(places)
            );
            let parts = [
                b"Ignore SPOE message '",
                &message.id[..],
                b"' at ",
                &place,
                tail.as_slice(),
            ];
            return Err(parts.concat());
        }
    }
    Ok(true)
}

/// The groups the agent names, with their messages.
fn group(reading: &Reading, agent: &Agent, messages: &[Message]) -> Result<Vec<Group>, Vec<u8>> {
    let undefined = |parts: &[&[u8]]| {
        let place = msg!(":{}", agent.line);
        let tail = [b"' at ", &agent.file[..], place.as_slice()].concat();
        [&parts.concat()[..], &tail].concat()
    };
    let mut named = Vec::new();
    for wanted in &reading.wanted_groups {
        let Some(found) = reading.groups.iter().find(|g| g.id == *wanted) else {
            return Err(undefined(&[
                b"SPOE agent '",
                &agent.id,
                b"' try to use undefined SPOE group '",
                wanted,
            ]));
        };
        named.push(found);
    }
    // The group each message is in.
    let mut owners: Vec<Option<&Declared>> = vec![None; messages.len()];
    let mut groups = Vec::new();
    for declared in named {
        let mut members = Vec::new();
        for wanted in &declared.messages {
            let Some(found) = messages.iter().position(|m| m.id == *wanted) else {
                return Err(undefined(&[
                    b"SPOE group '",
                    &declared.id,
                    b"' try to use undefined SPOE message '",
                    wanted,
                ]));
            };
            if let Some(other) = owners[found] {
                let place = msg!(":{}", other.line);
                let parts = [
                    b"SPOE message '",
                    &messages[found].id[..],
                    b"' already belongs to the SPOE group '",
                    &other.id,
                    b"' declare at ",
                    &other.file,
                    place.as_slice(),
                ];
                return Err(parts.concat());
            }
            owners[found] = Some(declared);
            members.push(found);
        }
        groups.push(Group {
            id: declared.id.clone(),
            file: declared.file.clone(),
            line: declared.line,
            messages: members,
        });
    }
    Ok(groups)
}

/// The `spoe` filters of a proxy.
pub(crate) fn filters(proxy: &Proxy) -> impl Iterator<Item = &SpoeFilter> {
    proxy.filters.all.iter().filter_map(|f| match &f.config {
        FilterConfig::Spoe(spoe) => Some(spoe.as_ref()),
        _ => None,
    })
}

/// Whether another filter of `proxy` has the engine name of the one at `at`.
fn check_engine(proxy: &Proxy, at: usize, filter: &SpoeFilter) -> Result<(), Vec<u8>> {
    let same = |(i, f): (usize, &super::Filter)| {
        i != at && matches!(&f.config, FilterConfig::Spoe(o) if o.engine == filter.engine)
    };
    if proxy.filters.all.iter().enumerate().any(same) {
        let parts = [
            b"Proxy ",
            &proxy.name[..],
            b" : duplicated name for SPOE engine '",
            &filter.engine,
            b"'.",
        ];
        return Err(parts.concat());
    }
    Ok(())
}

/// What `spoe_check()` looks at besides the proxies.
pub(crate) struct Checks<'a> {
    pub sinks: &'a Sinks,
    pub rings: &'a Rings,
    pub profiles: &'a LogProfiles,
    /// The `tcp` backends agents use, which become `spop` ones.
    pub converted: Vec<usize>,
}

/// `spoe_check()` of the filter at `at` of `proxy`.
pub(crate) fn check(
    list: &[Proxy],
    proxy: &Proxy,
    at: usize,
    filter: &SpoeFilter,
    checks: &mut Checks,
    diag: &mut Diagnostics,
) -> bool {
    if let Err(message) = check_engine(proxy, at, filter) {
        diag.alert(message);
        return false;
    }
    let agent = &filter.agent;
    let Some(target) = find_backend(list, &agent.backend) else {
        let parts = [
            b"unknown backend '",
            &agent.backend[..],
            b"' used by SPOE agent '",
            &agent.id,
            b"'",
        ];
        diag.alert(about_backend(proxy, agent, &parts));
        return false;
    };
    let other = &list[target];
    // C makes an SPOP backend of a TCP one.
    if other.mode == Mode::Tcp {
        checks.converted.push(target);
    } else if other.mode != Mode::Spop {
        let parts = [
            b"backend '",
            &other.name[..],
            b"' used by SPOE agent '",
            &agent.id,
            b"'",
        ];
        let mut message = about_backend(proxy, agent, &parts);
        message.truncate(message.len() - 1);
        message.extend_from_slice(b" must use SPOP mode.");
        diag.alert(message);
        return false;
    }
    loggers::check_agent(list, checks, &agent.id, &filter.loggers, diag)
}

/// The message about the backend of the agent: `text`, then where the agent is.
fn about_backend(proxy: &Proxy, agent: &Agent, text: &[&[u8]]) -> Vec<u8> {
    let tail = msg!(":{}", agent.line);
    let head = [b"Proxy ", &proxy.name[..], b" : "].concat();
    let parts = [
        &head[..],
        &text.concat(),
        b" declared at ",
        &agent.file,
        tail.as_slice(),
        b".",
    ];
    parts.concat()
}

/// `check_send_spoe_group()`: the group of a rule whose messages are built at
/// `places`.
pub(crate) fn check_rule(
    proxy: &Proxy,
    engine: &[u8],
    group: &[u8],
    places: u32,
) -> Result<(), Vec<u8>> {
    let Some(filter) = filters(proxy).find(|f| f.engine == engine) else {
        let parts = [
            b"unable to find SPOE engine '",
            engine,
            b"' used by the send-spoe-group '",
            group,
            b"'",
        ];
        return Err(parts.concat());
    };
    let Some(found) = filter.groups.iter().find(|g| g.id == group) else {
        let parts = [
            b"unable to find SPOE group '",
            group,
            b"' into SPOE engine '",
            engine,
            b"' configuration",
        ];
        return Err(parts.concat());
    };
    for message in found
        .messages
        .iter()
        .filter_map(|&m| filter.messages.get(m))
    {
        for (_, expr) in &message.args {
            if expr.fetch.places() & places != 0 {
                continue;
            }
            let place = msg!(":{}", message.line);
            let tail = msg!(
                ": some args extract information from '{}',none of which is available here ('{}')",
                place_name(expr.fetch.use_bits),
                place_name(places)
            );
            let parts = [
                b"Invalid SPOE message '",
                &message.id[..],
                b"' used by SPOE group '",
                &found.id,
                b"' at ",
                &message.file,
                place.as_slice(),
                tail.as_slice(),
            ];
            return Err(parts.concat());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
