//! The keywords of the `spoe-agent`, `spoe-group` and `spoe-message` sections.
//! C: flt_spoe.c: cfg_parse_spoe_agent(), cfg_parse_spoe_group(),
//! cfg_parse_spoe_message()

use hap_core::number::atol;
use hap_core::text::invalid_name_char;
use hap_core::units::{TimeError, TimeUnit, parse_time};
use hap_sample::Expr;
use hap_sample::acl::{AclSet, Condition};
use hap_sample::expr::ArgContext;

use super::{Agent, Declared, Event, Message};
use crate::diag::ErrorCode;
use crate::parse::{Context, Modifier, Section, Statement};
use crate::proxy::Proxy;
use crate::proxy::logging::parse_logger;
use crate::proxy::sample::with_env;

/// The sections which exist while an SPOE file is read, and no others.
pub(crate) static SECTIONS: &[Section] = &[
    Section {
        name: "spoe-agent",
        parse: agent_line,
        post: None,
    },
    Section {
        name: "spoe-group",
        parse: group_line,
        post: None,
    },
    Section {
        name: "spoe-message",
        parse: message_line,
        post: None,
    },
];

/// The smallest `max-frame-size` (`SPOP_MIN_FRAME_SIZE`).
const MIN_FRAME_SIZE: u32 = 256;

/// Whether the current `[scope]` hides the line from this engine.
fn skipped(context: &Context) -> bool {
    context.state.scope != context.state.spoe.engine
}

fn too_many(context: &mut Context, statement: &Statement, max: usize) -> bool {
    let extra = statement.arg(max + 1);
    if extra.is_empty() {
        return false;
    }
    let parts = [
        b" : '",
        statement.arg(0),
        b"' cannot handle unexpected argument '",
        extra,
        b"'.",
    ];
    context.alert(&parts);
    true
}

fn fail(context: &mut Context, parts: &[&[u8]]) -> ErrorCode {
    context.alert(parts);
    ErrorCode::ALERT_FATAL
}

/// The name on a section's opening line, or why there is none.
fn section_name<'s>(
    context: &mut Context,
    statement: &'s Statement,
) -> Result<&'s [u8], ErrorCode> {
    let (keyword, name) = (statement.arg(0), statement.arg(1));
    let abort = ErrorCode::ALERT | ErrorCode::ABORT;
    if name.is_empty() {
        context.alert(&[b" : missing name for ", keyword, b" section."]);
        return Err(abort);
    }
    if too_many(context, statement, 1) {
        return Err(ErrorCode::ALERT_FATAL | ErrorCode::ABORT);
    }
    if let Some(at) = invalid_name_char(name) {
        let parts = [
            b" : character '",
            &name[at..=at],
            b"' is not permitted in '",
            keyword,
            b"' name '",
            name,
            b"'.",
        ];
        context.alert(&parts);
        return Err(abort);
    }
    Ok(name)
}

/// The words of `messages` or `groups`, none of which may be in `taken` yet.
fn placeholders(
    context: &mut Context,
    statement: &Statement,
    what: &[u8],
    taken: &mut Vec<Vec<u8>>,
) -> ErrorCode {
    for word in statement.args_from(1) {
        if taken.iter().any(|t| t == word) {
            let parts = [b": ", what, b" '", word, b"' already used."];
            return fail(context, &parts);
        }
        taken.push(word.to_vec());
    }
    ErrorCode::empty()
}

/// `cfg_parse_spoe_agent()`
fn agent_line(context: &mut Context, statement: &Statement) -> ErrorCode {
    if skipped(context) {
        return ErrorCode::empty();
    }
    let keyword = statement.arg(0);
    match keyword {
        b"spoe-agent" => {
            let name = match section_name(context, statement) {
                Ok(name) => name,
                Err(code) => return code,
            };
            if context.state.spoe.agent.is_some() {
                context.alert(&[b" : another spoe-agent section previously defined."]);
                return ErrorCode::ALERT | ErrorCode::ABORT;
            }
            context.state.spoe.agent = Some(Agent {
                id: name.to_vec(),
                file: context.file.to_vec(),
                line: context.line,
                backend: Vec::new(),
                processing: 0,
                var_prefix: None,
                var_on_error: None,
                var_process_time: None,
                var_total_time: None,
                pipelining: true,
                force_set_var: false,
                continue_on_error: false,
                max_frame_size: frame_limit(context),
            });
        }
        b"use-backend" => {
            let name = statement.arg(1);
            if name.is_empty() {
                return fail(context, &[b" : '", keyword, b"' expects a backend name."]);
            }
            if too_many(context, statement, 1) {
                return ErrorCode::ALERT_FATAL;
            }
            if let Some(agent) = &mut context.state.spoe.agent {
                agent.backend = name.to_vec();
            }
        }
        b"messages" => {
            let mut taken = std::mem::take(&mut context.state.spoe.wanted_messages);
            let status = placeholders(context, statement, b"spoe-message", &mut taken);
            context.state.spoe.wanted_messages = taken;
            return status;
        }
        b"groups" => {
            let mut taken = std::mem::take(&mut context.state.spoe.wanted_groups);
            let status = placeholders(context, statement, b"spoe-group", &mut taken);
            context.state.spoe.wanted_groups = taken;
            return status;
        }
        b"timeout" => return timeout(context, statement),
        b"option" => return option(context, statement),
        b"maxconnrate" | b"maxerrrate" => {
            if statement.arg(1).is_empty() {
                let parts = [b" : '", keyword, b"' expects an integer argument."];
                return fail(context, &parts);
            }
        }
        b"max-frame-size" | b"max-waiting-frames" => {
            let value = statement.arg(1);
            if value.is_empty() {
                let parts = [b" : '", keyword, b"' expects an integer argument."];
                return fail(context, &parts);
            }
            if too_many(context, statement, 1) {
                return ErrorCode::ALERT_FATAL;
            }
            if keyword == b"max-frame-size" {
                // C keeps what `atol()` says in an `unsigned int`.
                let size = atol(value) as u32;
                let limit = frame_limit(context);
                if let Some(agent) = &mut context.state.spoe.agent {
                    agent.max_frame_size = size;
                }
                if size < MIN_FRAME_SIZE || size > limit {
                    let range = format!(
                        "' expects a positive integer argument in the range [{MIN_FRAME_SIZE}, \
                         {}].",
                        limit as i32
                    );
                    return fail(context, &[b" : '", keyword, range.as_bytes()]);
                }
            }
        }
        b"register-var-names" => {
            if statement.arg(1).is_empty() {
                let parts = [b" : '", keyword, b"' expects one or more variable names."];
                return fail(context, &parts);
            }
            let names = statement.args_from(1).map(<[u8]>::to_vec);
            context.state.spoe.var_names.extend(names);
        }
        b"log" => return log(context, statement),
        _ => {
            let parts = [
                b" : unknown keyword '",
                keyword,
                b"' in spoe-agent section.",
            ];
            return fail(context, &parts);
        }
    }
    ErrorCode::empty()
}

/// `SPOP_MAX_FRAME_SIZE`
fn frame_limit(context: &Context) -> u32 {
    context.global.tune.bufsize.wrapping_sub(4)
}

fn timeout(context: &mut Context, statement: &Statement) -> ErrorCode {
    let (what, value) = (statement.arg(1), statement.arg(2));
    if what.is_empty() {
        let message = b" : 'timeout' expects 'hello', 'idle' and 'processing'.";
        return fail(context, &[message]);
    }
    if too_many(context, statement, 2) {
        return ErrorCode::ALERT_FATAL;
    }
    match what {
        // Ignored.
        b"hello" | b"idle" => return ErrorCode::empty(),
        b"processing" => {}
        _ => {
            let parts = [b" : 'timeout' supports 'processing' (got ", what, b")."];
            return fail(context, &parts);
        }
    }
    if value.is_empty() {
        let parts = [
            b" : 'timeout ",
            what,
            b"' expects an integer value (in milliseconds).",
        ];
        return fail(context, &parts);
    }
    let parsed = parse_time(value, TimeUnit::Millis);
    if let Some(warning) = parsed.warning {
        context.diag.warning(warning);
    }
    let out_of_range = |which: &str, limit: &str| {
        let head = format!(": timer {which} in argument <");
        [
            head.as_bytes(),
            value,
            b"> to <timeout ",
            what,
            b">, ",
            limit.as_bytes(),
        ]
        .concat()
    };
    match parsed.value {
        Ok(milliseconds) => {
            if let Some(agent) = &mut context.state.spoe.agent {
                agent.processing = milliseconds;
            }
            ErrorCode::empty()
        }
        Err(TimeError::Overflow) => {
            let limit = "maximum value is 2147483647 ms (~24.8 days).";
            fail(context, &[&out_of_range("overflow", limit)])
        }
        Err(TimeError::Underflow) => {
            let limit = "minimum non-null value is 1 ms.";
            fail(context, &[&out_of_range("underflow", limit)])
        }
        Err(TimeError::Invalid(at)) => {
            let found = value.get(at..=at).unwrap_or_default();
            let parts = [
                b" : unexpected character '",
                found,
                b"' in 'timeout ",
                what,
                b"'.",
            ];
            fail(context, &parts)
        }
    }
}

fn option(context: &mut Context, statement: &Statement) -> ErrorCode {
    let (keyword, name, value) = (statement.arg(0), statement.arg(1), statement.arg(2));
    let no = statement.modifier == Modifier::No;
    if name.is_empty() {
        let parts = [b": '", keyword, b"' expects an option name."];
        return fail(context, &parts);
    }
    let flag = |context: &mut Context, set: fn(&mut Agent, bool), on: bool| {
        if let Some(agent) = &mut context.state.spoe.agent {
            set(agent, on);
        }
    };
    match name {
        b"pipelining" | b"async" | b"send-frag-payload" | b"dontlog-normal" => {
            if too_many(context, statement, 1) {
                return ErrorCode::ALERT_FATAL;
            }
            match name {
                b"pipelining" => flag(context, |a, on| a.pipelining = on, !no),
                b"dontlog-normal" => context.state.spoe.dontlog_normal = !no,
                // Ignored.
                _ => {}
            }
            return ErrorCode::empty();
        }
        _ => {}
    }
    // The others cannot be negated.
    if no {
        let parts = [b": negation is not supported for option '", name, b"'."];
        return fail(context, &parts);
    }
    let set: fn(&mut Agent, Vec<u8>) = match name {
        b"var-prefix" => |a, v| a.var_prefix = Some(v),
        b"set-on-error" => |a, v| a.var_on_error = Some(v),
        b"set-process-time" => |a, v| a.var_process_time = Some(v),
        b"set-total-time" => |a, v| a.var_total_time = Some(v),
        b"force-set-var" | b"continue-on-error" => {
            if too_many(context, statement, 1) {
                return ErrorCode::ALERT_FATAL;
            }
            if name == b"force-set-var" {
                flag(context, |a, on| a.force_set_var = on, true);
            } else {
                flag(context, |a, on| a.continue_on_error = on, true);
            }
            return ErrorCode::empty();
        }
        _ => {
            let parts = [b": option '", name, b"' is not supported."];
            return fail(context, &parts);
        }
    };
    let about = [b": '", keyword, b" ", name, b"' "].concat();
    if value.is_empty() {
        return fail(context, &[&about, b"expects a value."]);
    }
    if too_many(context, statement, 2) {
        return ErrorCode::ALERT_FATAL;
    }
    let allowed = |c: &u8| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'.';
    if !value.iter().all(allowed) {
        return fail(context, &[&about, b"only supports [a-zA-Z0-9_.] chars."]);
    }
    if let Some(agent) = &mut context.state.spoe.agent {
        set(agent, value.to_vec());
    }
    ErrorCode::empty()
}

fn log(context: &mut Context, statement: &Statement) -> ErrorCode {
    let words: Vec<&[u8]> = statement.args_from(0).collect();
    let delete = statement.modifier == Modifier::No;
    let global = context.global.loggers.clone();
    let mut loggers = std::mem::take(&mut context.state.spoe.loggers);
    let parsed = parse_logger(context, &words, &mut loggers, delete, Some(&global));
    context.state.spoe.loggers = loggers;
    match parsed {
        Ok(()) => ErrorCode::empty(),
        Err(why) => fail(context, &[b" : ", statement.arg(0), b" : ", &why]),
    }
}

/// `cfg_parse_spoe_group()`
fn group_line(context: &mut Context, statement: &Statement) -> ErrorCode {
    if skipped(context) {
        return ErrorCode::empty();
    }
    match statement.arg(0) {
        b"spoe-group" => {
            let name = match section_name(context, statement) {
                Ok(name) => name,
                Err(code) => return code,
            };
            let reading = &context.state.spoe;
            if let Some(other) = reading.groups.iter().find(|g| g.id == name) {
                let (file, line) = (other.file.clone(), other.line);
                return duplicate(context, b"spoe-group", name, &file, line);
            }
            let declared = Declared {
                id: name.to_vec(),
                file: context.file.to_vec(),
                line: context.line,
                messages: Vec::new(),
            };
            let reading = &mut context.state.spoe;
            reading.group = Some(reading.groups.len());
            reading.groups.push(declared);
        }
        b"messages" => {
            let at = context.state.spoe.group;
            let group = at.and_then(|at| context.state.spoe.groups.get_mut(at));
            let Some(mut taken) = group.map(|g| std::mem::take(&mut g.messages)) else {
                return ErrorCode::empty();
            };
            let status = placeholders(context, statement, b"spoe-message", &mut taken);
            if let Some(group) = at.and_then(|at| context.state.spoe.groups.get_mut(at)) {
                group.messages = taken;
            }
            return status;
        }
        keyword => {
            let parts = [
                b" : unknown keyword '",
                keyword,
                b"' in spoe-group section.",
            ];
            return fail(context, &parts);
        }
    }
    ErrorCode::empty()
}

fn duplicate(context: &mut Context, kind: &[u8], name: &[u8], file: &[u8], line: u32) -> ErrorCode {
    let place = format!(":{line}.");
    let parts = [
        b": ",
        kind,
        b" section '",
        name,
        b"' has the same name as another one declared at ",
        file,
        place.as_bytes(),
    ];
    fail(context, &parts)
}

/// `cfg_parse_spoe_message()`
fn message_line(context: &mut Context, statement: &Statement) -> ErrorCode {
    if skipped(context) {
        return ErrorCode::empty();
    }
    let keyword = statement.arg(0);
    if keyword == b"spoe-message" {
        let name = match section_name(context, statement) {
            Ok(name) => name,
            Err(code) => return code,
        };
        let reading = &context.state.spoe;
        if let Some(other) = reading.messages.iter().find(|m| m.id == name) {
            let (file, line) = (other.file.clone(), other.line);
            return duplicate(context, b"spoe-message", name, &file, line);
        }
        let message = Message {
            id: name.to_vec(),
            file: context.file.to_vec(),
            line: context.line,
            event: None,
            args: Vec::new(),
            acls: AclSet::default(),
            condition: None,
        };
        let reading = &mut context.state.spoe;
        reading.message = Some(reading.messages.len());
        reading.messages.push(message);
        return ErrorCode::empty();
    }
    // What a message section does not know it ignores.
    let parse: fn(&mut Context, &Statement, &mut Proxy, &mut Message) -> ErrorCode = match keyword {
        b"args" => arguments,
        b"acl" => acl,
        b"event" => event,
        _ => return ErrorCode::empty(),
    };
    let reading = &mut context.state.spoe;
    let at = reading.message.filter(|&at| at < reading.messages.len());
    let Some(at) = at else {
        return ErrorCode::empty();
    };
    let Some(mut proxy) = reading.proxy.take() else {
        return ErrorCode::empty();
    };
    let mut message = reading.messages.swap_remove(at);
    let status = parse(context, statement, &mut proxy, &mut message);
    let reading = &mut context.state.spoe;
    reading.proxy = Some(proxy);
    reading.messages.push(message);
    let last = reading.messages.len() - 1;
    reading.messages.swap(at, last);
    status
}

fn arguments(
    context: &mut Context,
    statement: &Statement,
    proxy: &mut Proxy,
    message: &mut Message,
) -> ErrorCode {
    for word in statement.args_from(1) {
        let (name, text) = match word.iter().position(|&c| c == b'=') {
            Some(at) => (Some(word[..at].to_vec()), &word[at + 1..]),
            None => (None, word),
        };
        let parsed = with_env(context, proxy, ArgContext::Spoe, |env| {
            Expr::parse(&[text], &mut 0, env)
        });
        match parsed {
            Ok(expr) => message.args.push((name, expr)),
            Err(why) => {
                let parts = [b" : '", statement.arg(0), b"': ", why.as_bytes(), b"."];
                return fail(context, &parts);
            }
        }
    }
    ErrorCode::empty()
}

/// Runs `parse` with the ACLs of the message in the place of the proxy's.
fn with_acls<T>(
    context: &mut Context,
    proxy: &mut Proxy,
    acls: &mut AclSet,
    parse: impl FnOnce(&mut hap_sample::expr::ParseEnv) -> T,
) -> T {
    std::mem::swap(&mut proxy.acls, acls);
    let result = with_env(context, proxy, ArgContext::Acl, parse);
    std::mem::swap(&mut proxy.acls, acls);
    result
}

fn acl(
    context: &mut Context,
    statement: &Statement,
    proxy: &mut Proxy,
    message: &mut Message,
) -> ErrorCode {
    let name = statement.arg(1);
    if name.is_empty() {
        // C prints the terminating NUL as the character, which ends the text.
        let message = context.located(&[b" : character '"]);
        context.diag.alert_unterminated(message);
        return ErrorCode::ALERT_FATAL;
    }
    if let Some(at) = invalid_name_char(name) {
        let parts = [
            b" : character '",
            &name[at..=at],
            b"' is not permitted in acl name '",
            name,
            b"'.",
        ];
        return fail(context, &parts);
    }
    if name.eq_ignore_ascii_case(b"or") {
        let parts = [
            b" : acl name '",
            name,
            b"' will never match. 'or' is used to express a logical disjunction within a \
              condition.",
        ];
        return fail(context, &parts);
    }
    let words: Vec<&[u8]> = statement.args_from(1).collect();
    let parsed = with_acls(context, proxy, &mut message.acls, |env| {
        AclSet::parse(&words, env).map(drop)
    });
    match parsed {
        Ok(()) => ErrorCode::empty(),
        Err(why) => {
            let parts = [
                b" : error detected while parsing ACL '",
                name,
                b"' : ",
                why.as_bytes(),
                b".",
            ];
            fail(context, &parts)
        }
    }
}

fn event(
    context: &mut Context,
    statement: &Statement,
    proxy: &mut Proxy,
    message: &mut Message,
) -> ErrorCode {
    let name = statement.arg(1);
    if name.is_empty() {
        return fail(context, &[b" : missing event name."]);
    }
    let Some(event) = Event::parse(name) else {
        return fail(context, &[b" : unknown event '", name, b"'."]);
    };
    message.event = Some(event);
    match statement.arg(2) {
        b"if" | b"unless" => {
            let words: Vec<&[u8]> = statement.args_from(2).collect();
            let built = with_acls(context, proxy, &mut message.acls, |env| {
                Condition::build(&words, env)
            });
            match built {
                Ok(condition) => message.condition = Some(condition),
                Err(why) => {
                    let parts = [
                        b" : error detected while parsing an 'event ",
                        name,
                        b"' condition : ",
                        why.as_bytes(),
                        b".",
                    ];
                    return fail(context, &parts);
                }
            }
        }
        b"" => {}
        other => {
            let parts = [
                b": 'event ",
                name,
                b"' expects either 'if' or 'unless' followed by a condition but found '",
                other,
                b"'.",
            ];
            return fail(context, &parts);
        }
    }
    ErrorCode::empty()
}
