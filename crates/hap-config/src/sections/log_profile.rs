//! `log-profile` sections: what a `log` line or a `do-log` rule writes at each
//! step of a transaction.
//! C: log.c: cfg_parse_log_profile(), log_profile_postcheck()

use hap_core::msg;
use std::collections::BTreeMap;

use hap_core::text::invalid_name_char;
use hap_sample::expr::ArgContext;
use hap_sample::logformat::{self, LogFormat, LogProxy, Node, options};
use hap_sample::place::val;

use crate::diag::{Diagnostics, ErrorCode};
use crate::parse::{Context, Section, Statement};
use crate::proxy::Proxy;
use crate::proxy::sample::with_env;

pub const SECTION: Section = Section {
    name: "log-profile",
    parse,
    post: None,
};

/// The steps of `on`, in the order they are checked in: those of the
/// transaction, `error` and `any`, then those of the rules
/// (`log_orig_register()`).
pub const STEPS: [&str; 15] = [
    "accept",
    "request",
    "connect",
    "response",
    "close",
    "error",
    "any",
    "quic-init",
    "http-req",
    "http-res",
    "http-after-res",
    "tcp-req-conn",
    "tcp-req-sess",
    "tcp-req-cont",
    "tcp-res-cont",
];

/// The steps of the rules start here.
const FIRST_EXTRA: usize = 7;

/// `on <step> ...`
#[derive(Debug, Default, Clone)]
pub struct Step {
    /// Nothing is logged at this step.
    pub drop: bool,
    /// `format`
    pub format: Option<LogFormat>,
    /// `sd`, the structured data.
    pub structured: Option<LogFormat>,
}

/// One `log-profile` section.
#[derive(Debug, Clone)]
pub struct LogProfile {
    pub name: Vec<u8>,
    pub file: Vec<u8>,
    pub line: u32,
    /// `log-tag`
    pub tag: Option<Vec<u8>>,
    /// By position in [`STEPS`].
    pub steps: BTreeMap<usize, Step>,
}

impl LogProfile {
    /// What the step `name` says, if there is a line for it.
    pub fn step(&self, name: &str) -> Option<&Step> {
        let at = STEPS.iter().position(|&s| s == name)?;
        self.steps.get(&at)
    }

    /// Checks the formats against a proxy that uses them, and says in
    /// diagnostic mode what may not work there. `checked` says that the proxy
    /// is complete, when an address of the server side cannot be asked for any
    /// more: the error is C's. C: log_profile_postcheck()
    pub(crate) fn check(
        &self,
        proxy: LogProxy<'_>,
        checked: bool,
        diag: &mut Diagnostics,
    ) -> Result<(), Vec<u8>> {
        let resolve = |_: &[u8]| None;
        let read = |_: &[u8]| Err(std::io::ErrorKind::Unsupported.into());
        let mut env = hap_sample::expr::ParseEnv::new(&resolve, &read);
        for (&at, step) in &self.steps {
            let structured = step.structured.as_ref();
            for (what, format) in [("format", &step.format), ("sd", &step.structured)] {
                let Some(format) = format else {
                    continue;
                };
                let source_address = format.clone().check(proxy, &mut env).source_address;
                if checked && source_address {
                    let backend_alias = format.nodes.iter().find_map(|node| match node {
                        Node::Alias(alias, _) if matches!(alias.name, "bi" | "bp") => {
                            Some(alias.name)
                        }
                        _ => None,
                    });
                    let (file, line) =
                        structured.map_or((&b"(null)"[..], 0), |f| (&f.file[..], f.line));
                    let message = msg!(
                        "'on {} {}' in file '{}' at line {}: error while configuring \
                         format alias '{}'",
                        STEPS[at],
                        what,
                        file,
                        line,
                        backend_alias.unwrap_or_default()
                    );
                    return Err(message);
                }
            }
        }
        for warning in env.warnings {
            let message = &warning.message;
            diag.diag_warning(message.strip_suffix(b"\n").unwrap_or(message));
        }
        Ok(())
    }
}

/// The `log-profile` sections.
#[derive(Debug, Default)]
pub struct LogProfiles {
    /// In order of declaration.
    pub list: Vec<LogProfile>,
    /// The one being read.
    current: usize,
}

impl LogProfiles {
    pub fn find(&self, name: &[u8]) -> Option<&LogProfile> {
        self.list.iter().find(|p| p.name == name)
    }
}

fn fail(context: &mut Context, message: &[&[u8]]) -> ErrorCode {
    context.alert(&[b" : ", &message.concat()]);
    ErrorCode::ALERT_FATAL
}

fn abort(context: &mut Context, message: &[&[u8]]) -> ErrorCode {
    context.alert(&[b" : ", &message.concat()]);
    ErrorCode::ALERT | ErrorCode::ABORT
}

fn parse(context: &mut Context, statement: &Statement) -> ErrorCode {
    match statement.arg(0) {
        b"log-profile" => header(context, statement),
        b"log-tag" => {
            let tag = statement.arg(1);
            if tag.is_empty() {
                return fail(context, &[b"'log-tag' expects a tag for use in syslog."]);
            }
            if let Some(profile) = current(context) {
                profile.tag = Some(tag.to_vec());
            }
            ErrorCode::empty()
        }
        b"on" => on(context, statement),
        keyword => abort(
            context,
            &[b"unknown keyword '", keyword, b"' in log-profile section."],
        ),
    }
}

fn current<'c>(context: &'c mut Context) -> Option<&'c mut LogProfile> {
    let profiles = &mut context.sections.log_profiles;
    profiles.list.get_mut(profiles.current)
}

fn header(context: &mut Context, statement: &Statement) -> ErrorCode {
    let name = statement.arg(1);
    // Without a section of its own, the lines go nowhere.
    context.sections.log_profiles.current = usize::MAX;
    if name.is_empty() {
        return abort(context, &[b"missing name for log-profile section."]);
    }
    if let Some(status) = super::too_many_args(context, statement, 1, 0) {
        return status;
    }
    if let Some(bad) = invalid_name_char(name) {
        return abort(
            context,
            &[
                b"character '",
                name.get(bad..=bad).unwrap_or_default(),
                b"' is not permitted in 'log-profile' name '",
                name,
                b"'.",
            ],
        );
    }
    let profiles = &mut context.sections.log_profiles;
    if let Some(at) = profiles.list.iter().position(|p| p.name == name) {
        profiles.current = at;
        let other = &profiles.list[at];
        let message = [
            &msg!(
                "Parsing [{}:{}]: log-profile section '",
                context.file,
                context.line
            ),
            name,
            &msg!(
                "' has the same name as another log-profile section declared at {}:{}.",
                &other.file,
                other.line
            ),
        ]
        .concat();
        context.diag.alert(message);
        return ErrorCode::ALERT_FATAL;
    }
    profiles.current = profiles.list.len();
    profiles.list.push(LogProfile {
        name: name.to_vec(),
        file: context.file.to_vec(),
        line: context.line,
        tag: None,
        steps: BTreeMap::new(),
    });
    ErrorCode::empty()
}

/// `on <step> [drop] [format <string>] [sd <string>]`
fn on(context: &mut Context, statement: &Statement) -> ErrorCode {
    let step_name = statement.arg(1);
    let Some(at) = STEPS.iter().position(|s| s.as_bytes() == step_name) else {
        let extra = STEPS[FIRST_EXTRA..]
            .iter()
            .map(|s| msg!("'{}'", s))
            .collect::<Vec<_>>()
            .join(&b", "[..]);
        let tail = msg!(
            "' expects a log step.\nexpected values are: 'accept', 'request', 'connect', \
             'response', 'close', 'error' or 'any'.\nOr one of the additional log steps: {}.",
            extra
        );
        context.alert(&[b": '", statement.arg(0), tail.as_slice()]);
        return ErrorCode::ALERT_FATAL;
    };
    // C keeps only the first line of a step of the rules; a later one is
    // checked and forgotten.
    let known = current(context).map(|p| p.steps.get(&at).cloned());
    let kept = !matches!(known, Some(Some(_)) if at >= FIRST_EXTRA);
    let mut step = match known {
        Some(Some(step)) if at < FIRST_EXTRA => step,
        _ => Step::default(),
    };
    let status = step_words(context, statement, &mut step);
    if kept && let Some(profile) = current(context) {
        profile.steps.insert(at, step);
    }
    status
}

fn step_words(context: &mut Context, statement: &Statement, step: &mut Step) -> ErrorCode {
    let (keyword, step_name) = (statement.arg(0), statement.arg(1));
    let mut at = 2;
    loop {
        let word = statement.arg(at);
        let target = match word {
            b"drop" if at == 2 => {
                step.drop = true;
                at += 1;
                continue;
            }
            b"format" => &mut step.format,
            b"sd" => &mut step.structured,
            _ => break,
        };
        step.drop = false;
        *target = None;
        let text = statement.arg(at + 1);
        if text.is_empty() {
            return fail(
                context,
                &[
                    b"'",
                    keyword,
                    b" ",
                    step_name,
                    b" ",
                    word,
                    b"' expects a logformat string.",
                ],
            );
        }
        match compile(context, text) {
            Ok(format) => *target = Some(format),
            Err(why) => {
                let message = msg!(": failed to parse logformat: {}.", why);
                // This one C writes with a capital.
                let place = msg!("Parsing [{}:{}]", context.file, context.line);
                context.diag.alert([place, message].concat());
                return ErrorCode::ALERT_FATAL;
            }
        }
        at += 2;
    }
    if at == 2 || !statement.arg(at).is_empty() {
        return fail(
            context,
            &[
                b"'",
                keyword,
                b" ",
                step_name,
                b"' expects 'drop', 'format' or 'sd'.",
            ],
        );
    }
    ErrorCode::empty()
}

/// A format of no proxy: names which need one to be resolved are refused.
fn compile(context: &mut Context, text: &[u8]) -> Result<LogFormat, Vec<u8>> {
    let mut none = Proxy::of_global();
    let forced = options::MANDATORY | options::MERGE_SPACES;
    with_env(context, &mut none, ArgContext::Log, |env| {
        env.no_late_arguments = true;
        let mut format = logformat::compile(text, env, forced, val::FE_LOG_END)?;
        // Settles the options of the nodes; what depends on a proxy is said
        // by those which use the profile.
        let anyone = LogProxy {
            without_transaction: false,
            http: true,
            defaults: true,
            kind: "",
            id: b"",
        };
        format.check(anyone, env);
        Ok(format)
    })
}
