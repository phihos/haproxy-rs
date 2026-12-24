//! Running `http-request` and `http-response` rules over a message.
//! C: http_ana.c: http_req_get_intercept_rule, http_act.c, vars.c

use hap_config::proxy::http_rules::{Action, HttpRule, NameMatch, Reply, VarValue};
use hap_http::message::{Message, NameMatch as HeaderMatch};
use hap_sample::Direction;
use hap_sample::logformat::LogContext;
use hap_sample::{Data, Sample, opt};

/// What the rules decided (`HTTP_RULE_RES_*`).
#[derive(Debug)]
pub enum Verdict<'a> {
    /// Go on with the rules that follow.
    Continue,
    /// `allow`: no more rules of this kind.
    Stop,
    /// `deny`: refused with this response.
    Deny(&'a Reply),
    /// `return`: answered with this response.
    Return(&'a Reply),
    /// A rule could not be applied.
    Failed,
}

/// What rules work on: the stream, which also answers their expressions.
pub trait Target: LogContext {
    fn message_mut(&mut self, direction: Direction) -> &mut Message;
    /// `tune.bufsize`, the room a formatted value may take.
    fn format_size(&self) -> usize;
}

/// Runs `rules` in order. Every rule's condition sees what earlier ones did.
pub fn run<'a>(
    rules: &'a [HttpRule],
    direction: Direction,
    target: &mut dyn Target,
) -> Verdict<'a> {
    let dir = match direction {
        Direction::Request => opt::DIR_REQ,
        Direction::Response => opt::DIR_RES,
    };
    for rule in rules {
        if let Some(condition) = &rule.condition
            && condition.holds(dir | opt::FINAL, as_context(target)) != Some(true)
        {
            continue;
        }
        let size = target.format_size();
        match &rule.action {
            Action::Allow => return Verdict::Stop,
            Action::Deny(reply) => return Verdict::Deny(reply),
            Action::Return(reply) => return Verdict::Return(reply),
            Action::SetHeader { name, value } | Action::AddHeader { name, value } => {
                let value = value.render(as_log(target), size);
                let message = target.message_mut(direction);
                if matches!(rule.action, Action::SetHeader { .. }) {
                    remove_headers(message, HeaderMatch::Exact(name));
                }
                if message.add_header(name, &value, true).is_err() {
                    return Verdict::Failed;
                }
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
            Action::SetMethod(value) => {
                let value = value.render(as_log(target), size);
                if target
                    .message_mut(direction)
                    .replace_request_method(&value)
                    .is_err()
                {
                    return Verdict::Failed;
                }
            }
            Action::SetVar {
                var,
                conditions,
                value,
            } => {
                let data = match value {
                    VarValue::Format(format) => {
                        Some(Data::Str(format.render(as_log(target), size)))
                    }
                    VarValue::Expression(expr) => {
                        let mut sample = Sample::new(dir | opt::FINAL);
                        expr.process(&mut sample, as_context(target))
                            .then_some(sample.data)
                    }
                };
                if let Some(data) = data {
                    as_context(target).with_vars(&mut |scopes, limits| {
                        scopes.set(var, Some(&data), *conditions, limits);
                    });
                }
            }
            Action::UnsetVar(var) => as_context(target).with_vars(&mut |scopes, limits| {
                scopes.unset(var, limits);
            }),
            // The configuration refuses to start with any other action
            // (`is_served`); one that slips through fails the request.
            _ => return Verdict::Failed,
        }
    }
    Verdict::Continue
}

fn as_context(target: &mut dyn Target) -> &mut dyn hap_sample::Context {
    target
}

fn as_log(target: &mut dyn Target) -> &mut dyn LogContext {
    target
}

fn remove_headers(message: &mut Message, name: HeaderMatch<'_>) {
    let mut after = None;
    while let Some(mut pos) = message.find_header_matching(name, after.as_ref(), true) {
        message.remove_header_value(&mut pos);
        after = Some(pos);
    }
}
