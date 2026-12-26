//! `fcgi-app` sections, the `use-fcgi-app` line, the `fcgi-app` filter and what
//! is checked of them once everything is read. C: fcgi-app.c
//!
//! Only reading and checking: what runs later takes over [`FcgiApp`] and
//! [`FcgiFilter`], and until then a start refuses these settings.

use hap_core::msg;
use std::sync::Arc;

use hap_core::number::atol;
use hap_core::text::invalid_name_char;
use hap_sample::acl::{AclSet, Condition};
use hap_sample::expr::ArgContext;
use hap_sample::logformat::{self, LogFormat, options};
use hap_sample::place::val;
use hap_sample::regex::Regex;

use super::too_many_args;
use crate::certificates;
use crate::diag::{Diagnostics, ErrorCode};
use crate::filters::{FilterClass, FilterConfig};
use crate::parse::{Context, Modifier, Section, Statement};
use crate::proxy::keywords::{Line, Outcome, Table, alert};
use crate::proxy::logging::{Logger, parse_logger};
use crate::proxy::options::RestrictNames;
use crate::proxy::sample::{SampleState, Surroundings, with_env};
use crate::proxy::server::Server;
use crate::proxy::{Caps, Mode, Proxy};

pub const SECTION: Section = Section {
    name: "fcgi-app",
    parse,
    post: None,
};

pub(crate) const KEYWORDS: Table = &[("use-fcgi-app", use_fcgi_app)];

/// What `set-param`, `pass-header` and the defaults of an application say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleKind {
    SetParam,
    PassHeader,
    HideHeader,
}

/// One rule of an application.
#[derive(Debug, Clone)]
pub struct Rule {
    pub kind: RuleKind,
    /// `:fcgi-<name>` in lower case for parameters, the header's name in lower
    /// case otherwise.
    pub name: Vec<u8>,
    /// The log-format of a `set-param`, compiled by each proxy.
    pub value: Option<Vec<u8>>,
    pub condition: Option<Arc<Condition>>,
}

/// An `fcgi-app` section.
#[derive(Debug)]
pub struct FcgiApp {
    pub name: Vec<u8>,
    pub file: Vec<u8>,
    pub line: u32,
    pub docroot: Option<Vec<u8>>,
    pub index: Option<Vec<u8>>,
    pub path_info: Option<Arc<Regex>>,
    /// `option keep-conn`, on unless negated.
    pub keep_conn: bool,
    pub get_values: bool,
    pub mpxs_conns: bool,
    /// `option max-reqs`; [`FcgiApps::check`] limits it to 1 without
    /// multiplexing.
    pub max_reqs: u32,
    pub rules: Vec<Rule>,
    /// `log-stderr`
    pub loggers: Vec<Logger>,
    acls: AclSet,
}

impl FcgiApp {
    fn new(name: &[u8], file: &[u8], line: u32) -> FcgiApp {
        let mut app = FcgiApp {
            name: name.to_vec(),
            file: file.to_vec(),
            line,
            docroot: None,
            index: None,
            path_info: None,
            keep_conn: true,
            get_values: false,
            mpxs_conns: false,
            max_reqs: 1,
            rules: Vec::new(),
            loggers: Vec::new(),
            acls: AclSet::default(),
        };
        app.add(RuleKind::SetParam, b"REMOTE_USER", b"%[http_auth_user]");
        app.add(RuleKind::SetParam, b"AUTH_TYPE", b"%[http_auth_type]");
        // Hop-by-hop headers.
        for header in [
            "connection",
            "keep-alive",
            "authorization",
            "proxy",
            "proxy-authorization",
            "proxy-authenticate",
            "te",
            "trailers",
            "transfer-encoding",
            "upgrade",
        ] {
            app.add(RuleKind::HideHeader, header.as_bytes(), b"");
        }
        app
    }

    fn add(&mut self, kind: RuleKind, name: &[u8], value: &[u8]) {
        let value = (kind == RuleKind::SetParam).then(|| value.to_vec());
        self.push(kind, name, value, None);
    }

    fn push(
        &mut self,
        kind: RuleKind,
        name: &[u8],
        value: Option<Vec<u8>>,
        condition: Option<Arc<Condition>>,
    ) {
        let name = match kind {
            RuleKind::SetParam => {
                let translated = name.iter().map(|&c| match c {
                    c if c.is_ascii_alphanumeric() => c.to_ascii_lowercase(),
                    _ => b'_',
                });
                b":fcgi-".iter().copied().chain(translated).collect()
            }
            RuleKind::PassHeader | RuleKind::HideHeader => name.to_ascii_lowercase(),
        };
        self.rules.push(Rule {
            kind,
            name,
            value,
            condition,
        });
    }
}

/// The `fcgi-app` sections, in the order declared.
#[derive(Debug, Default)]
pub struct FcgiApps {
    pub list: Vec<FcgiApp>,
}

impl FcgiApps {
    /// The application of that name; the last one declared, should there be
    /// several.
    pub fn find(&self, name: &[u8]) -> Option<&FcgiApp> {
        self.list.iter().rev().find(|app| app.name == name)
    }

    /// `post_check_fcgi_app()`: what C only says on the way to a start, `loggers`
    /// resolving the `log-stderr` lines of an application. False ends the
    /// start.
    pub(crate) fn check(
        &self,
        diag: &mut Diagnostics,
        mut loggers: impl FnMut(&FcgiApp, &mut Diagnostics) -> bool,
    ) -> bool {
        let mut fine = true;
        for app in self.list.iter().rev() {
            let name = &app.name;
            if app.docroot.is_none() {
                diag.alert(msg!("fcgi-app '{}': no docroot configured.", name));
                return false;
            }
            if !app.mpxs_conns && !app.get_values && app.max_reqs > 1 {
                diag.warning(msg!(
                    "fcgi-app '{}': multiplexing not supported, ignore the option 'max-reqs'.",
                    name
                ));
            }
            fine &= loggers(app, diag);
        }
        fine
    }
}

/// The names of request headers of a backend with an application are
/// restricted, and what breaks the rule is removed, unless a line says
/// otherwise.
pub(crate) fn restrict_names(proxy: &mut Proxy) {
    let has_app = proxy
        .filters
        .all
        .iter()
        .any(|f| matches!(f.config, FilterConfig::Fcgi(_)));
    if has_app {
        proxy
            .options
            .restrict_names
            .get_or_insert(RestrictNames::Delete);
    }
}

/// The application a line of the section applies to.
fn current<'a>(context: &'a mut Context) -> &'a mut FcgiApp {
    let list = &mut context.sections.fcgi_apps.list;
    // C crashes on lines below a header it refused before any accepted one.
    if list.is_empty() {
        list.push(FcgiApp::new(b"", context.file, context.line));
    }
    let last = list.len() - 1;
    &mut list[last]
}

fn parse(context: &mut Context, statement: &Statement) -> ErrorCode {
    match statement.arg(0) {
        b"fcgi-app" => header(context, statement),
        b"docroot" => path(context, statement, b"<path>", |app| &mut app.docroot),
        b"index" => path(context, statement, b"<filename>", |app| &mut app.index),
        b"path-info" => path_info(context, statement),
        b"acl" => acl(context, statement),
        b"set-param" => set_param(context, statement),
        b"pass-header" => pass_header(context, statement),
        b"option" => option(context, statement),
        b"log-stderr" => log_stderr(context, statement),
        keyword => {
            context.alert(&[b": unknown keyword '", keyword, b"' in 'fcgi-app' section"]);
            ErrorCode::ALERT_FATAL
        }
    }
}

fn refuse(context: &mut Context, parts: &[&[u8]]) -> ErrorCode {
    context.alert(parts);
    ErrorCode::ALERT_FATAL
}

fn header(context: &mut Context, statement: &Statement) -> ErrorCode {
    let (keyword, name) = (statement.arg(0), statement.arg(1));
    if name.is_empty() {
        return refuse(
            context,
            &[b": '", keyword, b"' expects <name> as argument."],
        );
    }
    if let Some(status) = too_many_args(context, statement, 1, 0) {
        return status;
    }
    if let Some(bad) = invalid_name_char(name) {
        let character = name.get(bad..=bad).unwrap_or_default();
        return refuse(
            context,
            &[
                b": character '",
                character,
                b"' is not permitted in '",
                keyword,
                b"' name '",
                name,
                b"'.",
            ],
        );
    }
    let mut status = ErrorCode::empty();
    let others: Vec<(Vec<u8>, u32)> = context
        .sections
        .fcgi_apps
        .list
        .iter()
        .rev()
        .filter(|app| app.name == name)
        .map(|app| (app.file.clone(), app.line))
        .collect();
    for (file, line) in others {
        let place = msg!(":{}.", line);
        let mut message = b"Parsing [".to_vec();
        message.extend_from_slice(context.file);
        message.extend(msg!(":{}]: fcgi-app section '", context.line));
        message.extend_from_slice(name);
        message.extend_from_slice(b"' has the same name as another one declared at ");
        message.extend(file);
        message.extend(place);
        context.diag.alert(message);
        status |= ErrorCode::ALERT_FATAL;
    }
    let app = FcgiApp::new(name, context.file, context.line);
    context.sections.fcgi_apps.list.push(app);
    status
}

/// `docroot` and `index`
fn path(
    context: &mut Context,
    statement: &Statement,
    what: &[u8],
    field: fn(&mut FcgiApp) -> &mut Option<Vec<u8>>,
) -> ErrorCode {
    let (keyword, value) = (statement.arg(0), statement.arg(1));
    if value.is_empty() {
        let tail = b" as argument.";
        return refuse(context, &[b" : '", keyword, b"' expects ", what, tail]);
    }
    if let Some(status) = too_many_args(context, statement, 0, 1) {
        return status;
    }
    *field(current(context)) = Some(value.to_vec());
    ErrorCode::empty()
}

fn path_info(context: &mut Context, statement: &Statement) -> ErrorCode {
    let (keyword, value) = (statement.arg(0), statement.arg(1));
    if value.is_empty() {
        return refuse(
            context,
            &[b" : '", keyword, b"' expects <regex> as argument."],
        );
    }
    if let Some(status) = too_many_args(context, statement, 0, 1) {
        return status;
    }
    match Regex::new(value, false) {
        Ok(regex) => {
            if regex.unrunnable() {
                context
                    .unserved
                    .add_regex(value, context.file, context.line);
            }
            current(context).path_info = Some(Arc::new(regex));
            ErrorCode::empty()
        }
        Err(error) => {
            current(context).path_info = None;
            refuse(context, &[b" : '", value, b"' : ", error.as_slice(), b"."])
        }
    }
}

/// Runs `parse` with the ACLs of the current application. Its arguments are
/// never resolved, as the application belongs to no proxy.
fn with_acls<T>(
    context: &mut Context,
    parse: impl FnOnce(&mut hap_sample::expr::ParseEnv) -> T,
) -> T {
    let mut proxy = Proxy::of_global();
    proxy.acls = std::mem::take(&mut current(context).acls);
    let result = with_env(context, &mut proxy, ArgContext::Acl, parse);
    current(context).acls = proxy.acls;
    result
}

fn acl(context: &mut Context, statement: &Statement) -> ErrorCode {
    let name = statement.arg(1);
    if name.is_empty() {
        // C prints the terminating NUL as the character, which ends the text.
        let message = context.located(&[b" : character '"]);
        context.diag.alert_unterminated(message);
        return ErrorCode::ALERT_FATAL;
    }
    let bad = invalid_name_char(name).map(|at| name.get(at..=at).unwrap_or_default());
    if let Some(character) = bad {
        let tail = b"' is not permitted in acl name '";
        return refuse(context, &[b" : character '", character, tail, name, b"'."]);
    }
    if name.eq_ignore_ascii_case(b"or") {
        let tail = b"' will never match. 'or' is used to express a logical disjunction within a \
                     condition.";
        return refuse(context, &[b" : acl name '", name, tail]);
    }
    let words: Vec<&[u8]> = statement.args_from(1).collect();
    match with_acls(context, |env| AclSet::parse(&words, env).map(drop)) {
        Ok(()) => ErrorCode::empty(),
        Err(error) => refuse(
            context,
            &[
                b" : error detected while parsing ACL '",
                name,
                b"' : ",
                error.as_slice(),
                b".",
            ],
        ),
    }
}

/// The condition which starts at word `from`, if any, and the rule itself.
/// The rule is added even when the condition is wrong.
fn rule(
    context: &mut Context,
    statement: &Statement,
    kind: RuleKind,
    value: Option<Vec<u8>>,
    from: usize,
) -> ErrorCode {
    let name = statement.arg(1);
    let mut status = ErrorCode::empty();
    let mut condition = None;
    let first = statement.arg(from);
    if !first.is_empty() {
        let words: Vec<&[u8]> = statement.args_from(from + 1).collect();
        let parsed = match first {
            b"if" | b"unless" => Some(with_acls(context, |env| Condition::parse(&words, env))),
            _ => None,
        };
        match parsed {
            Some(Ok(mut parsed)) => {
                parsed.unless = first == b"unless";
                condition = Some(Arc::new(parsed));
            }
            failed => {
                // C has no message for a word which is neither.
                let error = failed
                    .and_then(Result::err)
                    .unwrap_or_else(|| b"(null)".to_vec());
                status = refuse(context, &[b" : '", name, b"' : ", error.as_slice(), b"."]);
            }
        }
    }
    current(context).push(kind, name, value, condition);
    status
}

fn set_param(context: &mut Context, statement: &Statement) -> ErrorCode {
    let value = statement.arg(2);
    if statement.arg(1).is_empty() || value.is_empty() {
        let keyword = statement.arg(0);
        let tail = b"' expects <name> and <value> as arguments.";
        return refuse(context, &[b" : '", keyword, tail]);
    }
    let value = Some(value.to_vec());
    rule(context, statement, RuleKind::SetParam, value, 3)
}

fn pass_header(context: &mut Context, statement: &Statement) -> ErrorCode {
    if statement.arg(1).is_empty() {
        let keyword = statement.arg(0);
        return refuse(
            context,
            &[b" : '", keyword, b"' expects <name> as arguments."],
        );
    }
    rule(context, statement, RuleKind::PassHeader, None, 2)
}

fn option(context: &mut Context, statement: &Statement) -> ErrorCode {
    let name = statement.arg(1);
    let set = match statement.modifier {
        Modifier::Plain => Some(true),
        Modifier::No => Some(false),
        Modifier::Default => None,
    };
    match name {
        b"" => {
            let keyword = statement.arg(0);
            refuse(context, &[b": '", keyword, b"' expects an option name."])
        }
        b"keep-conn" | b"get-values" | b"mpxs-conns" => {
            if let Some(status) = too_many_args(context, statement, 0, 1) {
                return status;
            }
            if let Some(set) = set {
                let app = current(context);
                *match name {
                    b"keep-conn" => &mut app.keep_conn,
                    b"get-values" => &mut app.get_values,
                    _ => &mut app.mpxs_conns,
                } = set;
            }
            ErrorCode::empty()
        }
        b"max-reqs" => {
            if statement.modifier != Modifier::Plain {
                let head = b": negation/default is not supported for option '";
                return refuse(context, &[head, name, b"'."]);
            }
            let value = statement.arg(2);
            if value.is_empty() {
                let tail = b"' expects an integer argument.";
                return refuse(context, &[b": option '", name, tail]);
            }
            if let Some(status) = too_many_args(context, statement, 1, 1) {
                return status;
            }
            // C keeps the low 32 bits of what atol() makes of it.
            let max = atol(value) as u32;
            current(context).max_reqs = max;
            if max == 0 {
                let tail = b"' expects a strictly positive integer argument.";
                return refuse(context, &[b": option '", name, tail]);
            }
            ErrorCode::empty()
        }
        _ => refuse(context, &[b" : unknown option '", name, b"'."]),
    }
}

fn log_stderr(context: &mut Context, statement: &Statement) -> ErrorCode {
    let words: Vec<&[u8]> = statement.args_from(0).collect();
    let delete = statement.modifier == Modifier::No;
    let global = context.global.loggers.clone();
    let mut loggers = std::mem::take(&mut current(context).loggers);
    let parsed = parse_logger(context, &words, &mut loggers, delete, Some(&global));
    current(context).loggers = loggers;
    match parsed {
        Ok(()) => ErrorCode::empty(),
        Err(error) => refuse(context, &[b" : ", words[0], b" : ", &error]),
    }
}

/// `use-fcgi-app <name>`
fn use_fcgi_app(line: &mut Line) -> Outcome {
    let quoted = [b"'", line.arg(0), b"'"].concat();
    if line.proxy.caps.contains(Caps::DEF) || !line.proxy.caps.contains(Caps::BE) {
        let tail = b" only available in backend or listen section";
        return Err(alert(&[&quoted, tail]));
    }
    let name = line.statement.arg(1);
    if name.is_empty() {
        return Err(alert(&[&quoted, b" expects <name> as argument"]));
    }
    let filters = &mut line.proxy.filters;
    let instance = filters
        .instances
        .iter()
        .find(|i| i.class == FilterClass::Fcgi);
    if let Some(instance) = instance {
        if instance.id == name {
            return Ok(());
        }
        return Err(alert(&[
            &quoted,
            b" : only one fcgi-app supported per backend",
        ]));
    }
    let (file, number) = (line.context.file, line.context.line);
    filters.add_implicit(FilterClass::Fcgi, name, file, number);
    // For a proxy with `filter` lines, the filter itself.
    let config = FilterConfig::Fcgi(Box::new(FcgiFilter::new(name)));
    filters.push_implicit(config, file, number);
    Ok(())
}

/// A rule of an application as a proxy runs it.
#[derive(Debug, Clone)]
pub struct CompiledRule {
    pub kind: RuleKind,
    pub name: Vec<u8>,
    pub value: Option<Arc<LogFormat>>,
    pub condition: Option<Arc<Condition>>,
}

/// The `fcgi-app` filter of a proxy.
#[derive(Debug, Clone)]
pub struct FcgiFilter {
    /// The application's name; [`FcgiApps::find`] has the rest.
    pub app: Vec<u8>,
    /// `set-param`, in order.
    pub params: Vec<CompiledRule>,
    /// What is passed to the application or hidden from it.
    pub headers: Vec<CompiledRule>,
}

impl FcgiFilter {
    pub(crate) fn new(app: &[u8]) -> FcgiFilter {
        FcgiFilter {
            app: app.to_vec(),
            params: Vec::new(),
            headers: Vec::new(),
        }
    }
}

/// What the checks of a proxy's filters need.
pub(crate) struct Compiler<'a> {
    pub apps: &'a FcgiApps,
    pub surroundings: Surroundings<'a>,
    pub state: &'a mut SampleState,
    pub known: certificates::Known<'a>,
}

/// `fcgi_flt_check()`: completes the `fcgi-app` filters of `proxy`. What is
/// wrong with each is returned at its position, for the caller to say among
/// the messages about the other filters.
pub(crate) fn compile(
    proxy: &mut Proxy,
    compiler: Compiler,
    diag: &mut Diagnostics,
) -> Vec<Option<Vec<u8>>> {
    let Compiler {
        apps,
        surroundings,
        state,
        mut known,
    } = compiler;
    let is_fcgi = |config: &FilterConfig| matches!(config, FilterConfig::Fcgi(_));
    let several = proxy
        .filters
        .request
        .iter()
        .filter_map(|&at| proxy.filters.all.get(at))
        .filter(|f| is_fcgi(&f.config))
        .count()
        > 1;
    let mut messages = vec![None; proxy.filters.all.len()];
    let head = [b"proxy '", &proxy.name[..], b"' : "].concat();
    for (at, message) in messages.iter_mut().enumerate() {
        let filter = &proxy.filters.all[at];
        let FilterConfig::Fcgi(config) = &filter.config else {
            continue;
        };
        let Some(app) = apps.find(&config.app) else {
            let parts = [&head[..], b"fcgi-app '", &config.app, b"' not found."];
            *message = Some(parts.concat());
            continue;
        };
        if several {
            let tail = b"only one fcgi-app supported per backend.";
            *message = Some([&head[..], tail].concat());
            continue;
        }
        let mut compiled = FcgiFilter::new(&config.app);
        let (file, line) = (filter.file.clone(), filter.line);
        let at_filter = Surroundings {
            file: &file,
            line,
            ..surroundings
        };
        for rule in &app.rules {
            let value = match &rule.value {
                None => None,
                Some(text) => {
                    let parsed = at_filter.run_loading(
                        &mut known,
                        state,
                        diag,
                        proxy,
                        ArgContext::Log,
                        |env| logformat::compile(text, env, options::HTTP, val::BE_HRQ_HDR),
                    );
                    match parsed {
                        Ok(format) => Some(Arc::new(format)),
                        Err(error) => {
                            let parts = [&head[..], error.as_slice(), b"."];
                            *message = Some(parts.concat());
                            break;
                        }
                    }
                }
            };
            let done = CompiledRule {
                kind: rule.kind,
                name: rule.name.clone(),
                value,
                condition: rule.condition.clone(),
            };
            match rule.kind {
                RuleKind::SetParam => compiled.params.push(done),
                RuleKind::PassHeader | RuleKind::HideHeader => compiled.headers.push(done),
            }
        }
        if message.is_none() {
            proxy.filters.all[at].config = FilterConfig::Fcgi(Box::new(compiled));
        }
    }
    messages
}

/// `postcheck_fcgi_proxy()`: the mode, the servers and the application of a
/// proxy have to agree.
pub(crate) fn check_proxy(proxy: &Proxy) -> Option<Vec<u8>> {
    let configured = proxy
        .filters
        .all
        .iter()
        .any(|f| matches!(f.config, FilterConfig::Fcgi(_)));
    let head = [b"proxy '", &proxy.name[..], b"': "].concat();
    if proxy.mode != Mode::Http && configured {
        let tail = b"FCGI application cannot be used in non-HTTP mode.";
        return Some([&head[..], tail].concat());
    }
    let speaks_fcgi = |s: &&Server| s.settings.mux.is_some_and(|m| m.name == "fcgi");
    let server = proxy.servers.iter().find(speaks_fcgi);
    match server {
        Some(server) if !configured => {
            let tail = b"' has no FCGI app configured.";
            Some([&head[..], b"FCGI server '", &server.name, tail].concat())
        }
        None if configured => {
            let tail = b"FCGI app configured but no FCGI server found.";
            Some([&head[..], tail].concat())
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::tests::{accepted, messages};

    const HEAD: &str = "defaults\n mode http\n timeout client 1s\n timeout server 2s\n \
                        timeout connect 3s\n";

    #[test]
    fn a_proxy_gets_the_compiled_rules() {
        let proxies = accepted(&format!(
            "{HEAD}fcgi-app a\n docroot /srv\n set-param My-Param %[path] if {{ path / }}\n \
             pass-header Authorization\nbackend b\n use-fcgi-app a\n filter compression\n \
             server s 127.0.0.1:1 proto fcgi\n"
        ));
        let filters = &proxies.list[0].filters;
        // Declared first, implied last.
        assert!(matches!(
            filters.all[filters.request[0]].config,
            FilterConfig::CompResponse
        ));
        let at = filters.response[0];
        assert_eq!(filters.request.last(), Some(&at));
        let FilterConfig::Fcgi(fcgi) = &filters.all[at].config else {
            panic!("fcgi");
        };
        let last = fcgi.params.last().unwrap();
        assert_eq!(last.name, b":fcgi-my_param");
        assert!(last.value.is_some() && last.condition.is_some());
        assert_eq!((fcgi.params.len(), fcgi.headers.len()), (3, 11));
        assert_eq!(fcgi.headers[10].name, b"authorization");
    }

    #[test]
    fn the_server_needs_the_application() {
        let text = messages(&format!(
            "{HEAD}backend b\n server s 127.0.0.1:1 proto fcgi\n"
        ));
        assert!(
            text[0].contains("proxy 'b': FCGI server 's' has no FCGI app configured."),
            "{text:?}"
        );
    }
}
