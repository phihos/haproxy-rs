//! Running `tcp-request` and `tcp-response` rules.
//! C: tcp_rules.c: tcp_inspect_request, tcp_inspect_response,
//! tcp_exec_l4_rules, tcp_exec_l5_rules; tcp_act.c, vars.c: action_store
//!
//! [`run`] looks once at what there is. A condition that needs more data, or a
//! capture whose value may still change, makes it return [`Verdict::Wait`];
//! the caller waits for more and calls it again with the same [`Position`].

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use hap_config::proxy::http_rules::{
    Action, AddressPart, CaptureSlot, HttpRule, Service, VarValue,
};
use hap_lua::api::RuleKind;
use hap_sample::expr::Expr;
use hap_sample::{Context, Data, Direction, Sample, SmpType, flag, opt};

use crate::filters::{self, Step as Filtered};
use crate::http_rules::Target;
use crate::http_rules::{connection_action, set_priority, set_retries, variables_from_map};
use crate::lua::{Refusal, Step, Wake, run_action};
use crate::ocsp::{ClientCheck, Start, check_client, set_variables};
use crate::resolvers::Resolve;
use crate::stick::Source;
use crate::stream::Stream;

/// What the rules decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// An `accept` rule, or the end of the rules.
    Accept,
    /// `reject`
    Reject,
    /// The rules go on once there is more.
    Wait,
    /// `silent-drop`, with the TTL of `rst-ttl`.
    Drop(u8),
    /// `switch-mode http`
    SwitchToHttp,
    /// `tcp-response content close`
    CloseServer,
    /// A Lua action's `act.ABORT` alone: it goes on, and nothing more looks at it.
    Abandon,
    /// A Lua action's `txn:done`; `stream.script_reply` holds the reply, if there is one.
    Scripted,
    /// A Lua action failed (`act.ERROR`) or found the data wrong (`act.INVALID`).
    Broken { internal: bool },
}

/// Where the next run goes on.
#[derive(Debug, Default)]
pub struct Position {
    list: usize,
    /// The rule of the list to go on with: that of an action that waits.
    rule: usize,
    resume: bool,
    /// The Lua function which waits.
    lua: Option<Box<crate::lua::Pending>>,
    /// What it waits for; `None` when the wait is not a function's.
    pub wake: Option<Wake>,
    /// The name `do-resolve`, the rule at `rule`, is waiting for.
    pub resolve: Option<Box<Resolve>>,
    /// The request of `do-ocsp-request`, the rule at `rule`.
    pub ocsp: Option<Box<ClientCheck>>,
    /// A Lua function has run, which another look at the rules would run again.
    pub ran_script: bool,
}

impl Position {
    /// Whether the rules wait for a name or a response.
    pub fn resolving(&self) -> bool {
        self.resolve.is_some() || self.ocsp.is_some()
    }

    /// Ends when a name the rules wait for may have arrived; never if they
    /// wait for none.
    pub fn resolved(&self) -> impl Future<Output = ()> + use<> {
        let resolve = self.resolve.as_ref().map(|resolve| resolve.wake());
        let wake = resolve.or_else(|| self.ocsp.as_ref().map(|check| check.wake()));
        async move {
            match wake {
                Some(wake) => wake.notified().await,
                None => std::future::pending().await,
            }
        }
    }
}

/// What the connection rules ask of the handshake.
#[derive(Debug, Clone, Copy, Default)]
pub struct Expect {
    pub proxy: bool,
    pub netscaler_cip: bool,
}

/// How far the data a run looks at is all there will be.
#[derive(Debug, Clone, Copy)]
pub struct Finality {
    /// Conditions take what there is (`SMP_OPT_FINAL`).
    pub conditions: bool,
    /// Actions cannot wait (`ACT_OPT_FINAL`).
    pub actions: bool,
}

impl Finality {
    pub const FINAL: Finality = Finality {
        conditions: true,
        actions: true,
    };
}

/// A rule ends the stream for an error, of ours or of what it looked at (`internal` and `invalid` of
/// `tcp_inspect_request` and `tcp_inspect_response`). The termination state counts the frontend's internal
/// errors.
fn broken(
    stream: &mut Stream<'_>,
    rule: &HttpRule,
    direction: Direction,
    internal: bool,
) -> Verdict {
    match (direction, internal) {
        (Direction::Request, true) => {}
        (Direction::Request, false) => stream.front(|c| c.failed_requests += 1),
        (Direction::Response, true) => stream.both(|c| c.internal_errors += 1),
        (Direction::Response, false) => stream.both(|c| c.failed_responses += 1),
    }
    stream.interrupted(rule, Verdict::Broken { internal })
}

/// The rules of the `defaults` section and those of the proxy.
pub type Lists<'r> = [&'r [HttpRule]; 2];

/// Runs the rules of `lists` for `proxy`, whose name captures need.
pub fn run(
    lists: Lists<'_>,
    proxy: &[u8],
    direction: Direction,
    finality: Finality,
    stream: &mut Stream<'_>,
    expect: &mut Expect,
    at: &mut Position,
) -> Verdict {
    let options = match direction {
        Direction::Request => opt::DIR_REQ,
        Direction::Response => opt::DIR_RES,
    };
    let partial = if finality.conditions { opt::FINAL } else { 0 };
    at.wake = None;
    while let Some(rules) = lists.get(at.list) {
        while let Some(rule) = rules.get(at.rule) {
            if !std::mem::take(&mut at.resume)
                && let Some(condition) = &rule.condition
            {
                match condition.holds(options | partial, stream as &mut dyn Context) {
                    None => {
                        at.rule = 0;
                        return Verdict::Wait;
                    }
                    Some(false) => {
                        at.rule += 1;
                        continue;
                    }
                    Some(true) => {}
                }
            }
            stream.entities.resume();
            match &rule.action {
                Action::SendSpoeGroup { engine, group, .. } => {
                    let last = finality.actions;
                    let names = (engine.as_slice(), group.as_slice());
                    if filters::send_spoe_group(proxy, names, direction, last, stream)
                        == Filtered::Wait
                    {
                        at.resume = true;
                        return stream.rule_waits(rule);
                    }
                }
                Action::Lua { name, args } => {
                    let kind = match direction {
                        Direction::Request => RuleKind::TcpRequest,
                        Direction::Response => RuleKind::TcpResponse,
                    };
                    let refusal = finality.actions.then_some(Refusal::Unable);
                    let place = (rule.file.as_slice(), rule.line);
                    let action = (name.as_slice(), args.as_slice(), place);
                    at.ran_script = true;
                    match run_action(kind, action, proxy, stream, &mut at.lua, refusal) {
                        None => {}
                        Some(Step::Wait(wake)) => {
                            at.resume = true;
                            at.wake = Some(wake);
                            return stream.rule_waits(rule);
                        }
                        Some(Step::Stop | Step::Done) => {
                            return stream.interrupted(rule, Verdict::Accept);
                        }
                        Some(Step::Deny) => return stream.interrupted(rule, Verdict::Reject),
                        Some(Step::Failed) => {
                            return broken(stream, rule, direction, true);
                        }
                        Some(Step::Invalid) => {
                            return broken(stream, rule, direction, false);
                        }
                        Some(Step::Abandon) => return stream.interrupted(rule, Verdict::Abandon),
                        Some(Step::Answer(message)) => {
                            stream.script_reply = Some(message);
                            return stream.interrupted(rule, Verdict::Scripted);
                        }
                        Some(Step::Quit) => return stream.interrupted(rule, Verdict::Scripted),
                    }
                }
                Action::UseService(Service::Lua(name)) => {
                    let Some(service) = crate::lua::service(stream, name) else {
                        return broken(stream, rule, direction, true);
                    };
                    stream.use_service(service);
                    return stream.interrupted(rule, Verdict::Accept);
                }
                Action::SetBandwidthLimit(rule) => {
                    let options = options | opt::FINAL;
                    crate::filters::set_bandwidth_limit(proxy, rule, options, stream);
                }
                Action::Allow => return stream.interrupted(rule, Verdict::Accept),
                Action::AttachSrv { server, name } => {
                    crate::rhttp::attach_srv(stream, server, name.as_deref());
                }
                Action::Reject => return stream.interrupted(rule, Verdict::Reject),
                Action::Close => return stream.interrupted(rule, Verdict::CloseServer),
                Action::SilentDrop { rst_ttl } => {
                    return stream.interrupted(rule, Verdict::Drop(*rst_ttl));
                }
                Action::SwitchToHttp { proto } => {
                    stream.forced_mux.clone_from(proto);
                    return stream.interrupted(rule, Verdict::SwitchToHttp);
                }
                Action::ExpectProxy => expect.proxy = true,
                Action::ExpectNetscalerCip => expect.netscaler_cip = true,
                Action::Capture { expr, slot } => {
                    let index = match slot {
                        CaptureSlot::New { index, .. } if stream.frontend_name() == proxy => {
                            Some(*index)
                        }
                        CaptureSlot::New { .. } => None,
                        CaptureSlot::Id(id) => Some(*id),
                    };
                    let options = options | if finality.actions { opt::FINAL } else { 0 };
                    let sample = index.and_then(|index| {
                        let sample = expr.fetch_as(options, SmpType::Str, stream)?;
                        Some((index, sample))
                    });
                    if let Some((index, sample)) = sample {
                        if sample.flags & flag::MAY_CHANGE != 0 && !finality.actions {
                            at.resume = true;
                            return stream.rule_waits(rule);
                        }
                        let value = sample.data.bytes();
                        stream.set_capture(direction, index as usize, value);
                    }
                }
                Action::SetVar {
                    var,
                    conditions,
                    value,
                } => {
                    let data = match value {
                        VarValue::Format(format) => {
                            let size = stream.bufsize();
                            Some(Data::Str(format.render(stream, size)))
                        }
                        VarValue::Expression(expr) => {
                            let mut sample = Sample::new(options | opt::FINAL);
                            expr.process(&mut sample, stream).then_some(sample.data)
                        }
                    };
                    if let Some(data) = data {
                        stream.with_vars(&mut |scopes, limits| {
                            scopes.set(var, Some(&data), *conditions, limits);
                        });
                    }
                }
                Action::DoResolve {
                    variable,
                    resolvers,
                    prefer_ipv4,
                    name,
                } => {
                    if at.resolve.is_none() {
                        let shared = stream.shared.clone();
                        at.resolve = crate::http_rules::resolve(
                            &shared,
                            resolvers,
                            *prefer_ipv4,
                            name,
                            options,
                            stream,
                        );
                    }
                    if let Some(mut waiting) = at.resolve.take() {
                        match waiting.poll() {
                            Some(address) => {
                                crate::http_rules::set_resolved(stream, variable, address);
                            }
                            None if finality.actions => {}
                            None => {
                                at.resolve = Some(waiting);
                                at.resume = true;
                                return stream.rule_waits(rule);
                            }
                        }
                    }
                }
                Action::DoOcspRequest {
                    status_var,
                    reason_var,
                } => {
                    // With `ACT_OPT_FINAL` the rule does nothing.
                    if finality.actions {
                        at.ocsp = None;
                    } else {
                        let found = match at.ocsp.take() {
                            Some(check) => match check.poll() {
                                Some(verdict) => Ok(verdict),
                                None => Err(check),
                            },
                            None => {
                                let shared = stream.shared.clone();
                                match check_client(&shared, stream, stream.backend) {
                                    Start::Done(verdict) => Ok(verdict),
                                    Start::Wait(check) => Err(check),
                                }
                            }
                        };
                        match found {
                            Ok(verdict) => {
                                let reason = reason_var.as_deref();
                                set_variables(stream, status_var, reason, verdict);
                            }
                            Err(check) => {
                                at.ocsp = Some(check);
                                at.resume = true;
                                return stream.rule_waits(rule);
                            }
                        }
                    }
                }
                Action::SetVarsFromMap {
                    scope,
                    map,
                    value_type,
                } => {
                    let shared = stream.shared.clone();
                    variables_from_map(*scope, map, *value_type, &shared, stream);
                }
                Action::UnsetVar(var) => stream.with_vars(&mut |scopes, limits| {
                    scopes.unset(var, limits);
                }),
                Action::SetAddress { part, value } => {
                    set_address_from(stream, *part, value, options | opt::FINAL);
                }
                Action::SetRetries(value) => set_retries(stream, value, options | opt::FINAL),
                action @ (Action::SetMark { .. }
                | Action::SetTos { .. }
                | Action::SetLogLevel(_)
                | Action::DoLog { .. }) => connection_action(action, stream),
                Action::SetNice(nice) => stream.set_nice(*nice),
                Action::SetPriorityClass(value) | Action::SetPriorityOffset(value) => {
                    let class = matches!(rule.action, Action::SetPriorityClass(_));
                    set_priority(stream, class, value, options | opt::FINAL);
                }
                Action::TrackSc { .. }
                | Action::ScIncGpc { .. }
                | Action::ScAddGpc { .. }
                | Action::ScSetGpt { .. } => {
                    let source = match direction {
                        _ if stream.session_rules => Source::Session,
                        Direction::Request => Source::TcpContent,
                        Direction::Response => Source::TcpResponse,
                    };
                    if stream.table_action(&rule.action, proxy, source, finality.actions) {
                        at.resume = true;
                        return stream.rule_waits(rule);
                    }
                }
                // Nothing else is served; a start refuses it.
                _ => return stream.interrupted(rule, Verdict::Reject),
            }
            at.rule += 1;
        }
        *at = Position {
            list: at.list + 1,
            ran_script: at.ran_script,
            ..Position::default()
        };
    }
    Verdict::Accept
}

/// The `set-src`, `set-dst` and port actions of the TCP and HTTP rule sets.
pub fn set_address_from(target: &mut dyn Target, part: AddressPart, value: &Expr, options: u32) {
    let kind = match part {
        AddressPart::Source | AddressPart::Destination => SmpType::Addr,
        AddressPart::SourcePort | AddressPart::DestinationPort => SmpType::Sint,
    };
    if let Some(sample) = value.fetch_as(options, kind, target) {
        if matches!(
            part,
            AddressPart::Destination | AddressPart::DestinationPort
        ) {
            target.asks_destination();
        }
        set_address(target.client_mut(), part, &sample.data);
    }
}

/// `set-src` and `set-dst` keep the port, `set-src-port` and `set-dst-port`
/// the address, which is `0.0.0.0` if there was none
/// (`tcp_action_req_set_src` and its siblings).
fn set_address(client: &mut hap_sample::Addresses, part: AddressPart, data: &Data) {
    let slot = match part {
        AddressPart::Source | AddressPart::SourcePort => &mut client.source,
        AddressPart::Destination | AddressPart::DestinationPort => &mut client.destination,
    };
    match (part, data) {
        (AddressPart::Source | AddressPart::Destination, data) => {
            let address = match data {
                Data::Ipv4(a) => IpAddr::V4(*a),
                Data::Ipv6(a) => IpAddr::V6(*a),
                _ => return,
            };
            let port = slot.map_or(0, |a| a.port());
            *slot = Some(SocketAddr::new(address, port));
        }
        (_, Data::Sint(port)) => {
            let address = slot.map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |a| a.ip());
            *slot = Some(SocketAddr::new(address, *port as u16));
        }
        _ => {}
    }
}

impl Stream<'_> {
    /// `rule` has ended what its rules do (`last_entity`).
    fn interrupted(&mut self, rule: &HttpRule, verdict: Verdict) -> Verdict {
        self.entities.rule(rule, false);
        verdict
    }

    /// And `rule` has to wait (`waiting_entity`).
    fn rule_waits(&mut self, rule: &HttpRule) -> Verdict {
        self.entities.rule(rule, true);
        Verdict::Wait
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hap_sample::Addresses;

    fn at(text: &str) -> Option<SocketAddr> {
        Some(text.parse().expect("address"))
    }

    #[test]
    fn an_address_keeps_the_port_and_a_port_the_address() {
        let mut client = Addresses {
            source: at("10.0.0.1:1000"),
            destination: None,
        };
        let v4 = Data::Ipv4(Ipv4Addr::new(1, 2, 3, 4));
        set_address(&mut client, AddressPart::Source, &v4);
        assert_eq!(client.source, at("1.2.3.4:1000"));
        set_address(&mut client, AddressPart::SourcePort, &Data::Sint(65537));
        assert_eq!(client.source, at("1.2.3.4:1"));
        set_address(&mut client, AddressPart::DestinationPort, &Data::Sint(80));
        assert_eq!(client.destination, at("0.0.0.0:80"));
        set_address(&mut client, AddressPart::Destination, &Data::Sint(3));
        assert_eq!(client.destination, at("0.0.0.0:80"));
    }
}
