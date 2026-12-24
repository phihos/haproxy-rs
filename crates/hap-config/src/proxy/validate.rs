//! The checks that need all sections.
//! C: cfgparse.c: check_config_validity(), proxy.c: proxy_finalize()

use std::collections::HashSet;
use std::sync::Arc;

use hap_http::error_file::ErrorsSection;
use hap_sample::Objects;
use hap_sample::acl::{AclSet, Condition};
use hap_sample::expr::ArgContext;
use hap_sample::logformat::{self, LogFormat, LogProxy, Node};
use hap_sample::place::{use_, val};

use super::http_rules::{Action, Body, HttpRule, RedirectText, VarValue, checks};
use super::sample::{Surroundings, print};
use super::server;
use super::{
    Caps, HttpReply, Mode, Proxies, Proxy, SampleState, Target, errors, logging, misc, options,
    persistence,
};
use crate::diag::{Diagnostics, ErrorCode};
use crate::global::{Global, System};
use crate::sections::Sections;
use crate::sections::userlist::Userlists;

/// The names arguments may refer to.
#[derive(Default)]
struct Declared {
    frontends: HashSet<Vec<u8>>,
    backends: HashSet<Vec<u8>>,
    /// Backend and server.
    servers: HashSet<(Vec<u8>, Vec<u8>)>,
    userlists: HashSet<Vec<u8>>,
}

impl Declared {
    fn new(proxies: &[Proxy], userlists: &Userlists) -> Declared {
        let mut all = Declared::default();
        for proxy in proxies {
            if proxy.caps.contains(Caps::FE) {
                all.frontends.insert(proxy.name.clone());
            }
            if proxy.caps.contains(Caps::BE) {
                all.backends.insert(proxy.name.clone());
                for server in &proxy.servers {
                    all.servers
                        .insert((proxy.name.clone(), server.name.clone()));
                }
            }
        }
        all.userlists = userlists.lists.iter().map(|l| l.name.clone()).collect();
        all
    }
}

impl Objects for Declared {
    fn has_frontend(&self, name: &[u8]) -> bool {
        self.frontends.contains(name)
    }

    fn has_backend(&self, name: &[u8]) -> bool {
        self.backends.contains(name)
    }

    fn has_server(&self, backend: &[u8], server: &[u8]) -> bool {
        self.servers.contains(&(backend.to_vec(), server.to_vec()))
    }

    fn has_userlist(&self, name: &[u8]) -> bool {
        self.userlists.contains(name)
    }
}

struct Checks<'a> {
    declared: &'a Declared,
    userlists: &'a Userlists,
    fatal: &'a mut bool,
    global: &'a Global,
    system: &'a dyn System,
    diag: &'a mut Diagnostics,
    state: &'a mut SampleState,
    http_errors: &'a [ErrorsSection<Arc<HttpReply>>],
    /// What the checks found which does not end them.
    status: ErrorCode,
}

pub(crate) fn check(
    proxies: &mut Proxies,
    global: &mut Global,
    sections: &mut Sections,
    system: &dyn System,
    diag: &mut Diagnostics,
) -> ErrorCode {
    let mut status = ErrorCode::empty();
    let declared = Declared::new(&proxies.list, &sections.userlists);
    // C has freed a defaults section nothing refers to if it has no name, or
    // none that still leads to it.
    let kept = proxies.defaults.iter();
    for defaults in kept.filter(|d| d.referenced || (!d.hidden && !d.proxy.name.is_empty())) {
        let http_errors = &sections.http_errors;
        // Sharing its rules leaves it the capabilities of who shares them.
        let caps = defaults.shared_with | Caps::DEF;
        let errors = check_rules(
            global,
            http_errors,
            diag,
            &proxies.list,
            &defaults.proxy,
            caps,
        );
        let errors =
            errors + check_arguments(&defaults.proxy, &declared, &sections.userlists, diag);
        if errors > 0 {
            status |= ErrorCode::ALERT_FATAL;
        }
        status |= errors::check(diag, http_errors, &defaults.proxy);
    }

    status |= global.check_http_buffers(diag);
    assign_numbers(&mut proxies.list);
    // A `healthcheck` that was not found: fatal, but not the end of the checks.
    let mut fatal = false;
    for at in 0..proxies.list.len() {
        if proxies.list[at].disabled {
            continue;
        }
        let mut checks = Checks {
            declared: &declared,
            userlists: &sections.userlists,
            fatal: &mut fatal,
            global,
            system,
            diag,
            state: &mut proxies.sample,
            http_errors: &sections.http_errors,
            status: ErrorCode::empty(),
        };
        // An error ends the checks with the proxy that has it.
        if checks.finalize(&mut proxies.list, at) > 0 {
            return status | checks.status | ErrorCode::ALERT_FATAL;
        }
        status |= checks.status;
    }
    if fatal {
        status |= ErrorCode::ALERT_FATAL;
        diag.set_context(server::HTTP_CLIENT.to_vec());
    }
    let client = global.httpclient.check_resolvers(diag);
    if client.contains(ErrorCode::FATAL) {
        return status | client;
    }

    sections.mailers.remove_unused(diag);
    status |= server::check_resolvers(&proxies.list, diag);
    status |= global.check_rest(diag);
    if !status.contains(ErrorCode::FATAL) {
        status |= check_each(proxies, global, system, diag);
    }
    if !status.contains(ErrorCode::FATAL) {
        for proxy in proxies.list.iter_mut().filter(|p| !p.disabled) {
            errors::finalize(&sections.http_errors, proxy);
        }
    }
    status
}

/// What C only says on the way to a start: `-c` ends before it.
/// C: http_htx.c: post_check_errors()
pub(crate) fn post_check(proxies: &Proxies, global: &Global, diag: &mut Diagnostics) {
    let max_rewrite = usize::try_from(global.tune.max_rewrite).unwrap_or_default();
    for warning in proxies.messages.rewrite_warnings(max_rewrite) {
        diag.warning(warning);
    }
}

/// Proxies without `id` get the lowest free numbers from 2 on.
fn assign_numbers(proxies: &mut [Proxy]) {
    let mut used: Vec<u32> = proxies.iter().map(|p| p.uuid).collect();
    used.sort_unstable();
    let mut next = 2u32;
    for proxy in proxies {
        if proxy.uuid == 0 {
            while used.binary_search(&next).is_ok() {
                next += 1;
            }
            proxy.uuid = next;
            next += 1;
        }
    }
}

/// The names and groups the expressions of a proxy refer to. The groups are
/// only looked at once all names are known.
fn check_arguments(
    proxy: &Proxy,
    declared: &Declared,
    userlists: &Userlists,
    diag: &mut Diagnostics,
) -> usize {
    match resolve_arguments(proxy, declared, diag) {
        0 => check_groups(&proxy.name, &proxy.acls, userlists, diag),
        errors => errors,
    }
}

/// `acl_find_targets()`: the groups of `http_auth_group` must exist.
fn check_groups(
    proxy: &[u8],
    acls: &AclSet,
    userlists: &Userlists,
    diag: &mut Diagnostics,
) -> usize {
    let mut errors = 0;
    for acl in acls.iter() {
        for expr in acl.exprs() {
            let Some((list, patterns)) = expr.userlist_groups() else {
                continue;
            };
            let list = userlists.find(list);
            let mut say = |what: &[u8]| {
                let message = [
                    b"proxy ",
                    proxy,
                    b": acl ",
                    &acl.name,
                    b" ",
                    expr.keyword.as_bytes(),
                    b"(): ",
                    what,
                    b".",
                ];
                diag.alert(message.concat());
                errors += 1;
            };
            for groups in patterns {
                if groups.is_empty() {
                    say(b"no groups specified");
                }
                for group in groups {
                    if list.is_none_or(|l| l.group(&group).is_none()) {
                        say(&[b"invalid group '", group.as_slice(), b"'"].concat());
                    }
                }
            }
        }
    }
    errors
}

/// `smp_resolve_args()`: unknown names, and the regular expressions that did
/// not compile.
fn resolve_arguments(proxy: &Proxy, declared: &Declared, diag: &mut Diagnostics) -> usize {
    let name = String::from_utf8_lossy(&proxy.name);
    let described = hap_sample::Proxy {
        name: &name,
        defaults: proxy.caps.contains(Caps::DEF),
        frontend: proxy.caps.contains(Caps::FE),
        backend: proxy.caps.contains(Caps::BE),
    };
    let messages: Vec<String> = proxy
        .bad_regexes
        .iter()
        .filter_map(|b| b.resolve(described, declared))
        .collect();
    match messages.as_slice() {
        [] => {}
        [message] => diag.alert(message.trim_end_matches('\n')),
        messages => {
            let lines: String = messages
                .iter()
                .flat_map(|m| m.lines())
                .map(|line| format!("\n        {line}"))
                .collect();
            diag.alert(format!("multiple argument resolution errors:{lines}"));
        }
    }
    messages.len()
}

impl Checks<'_> {
    /// Returns the number of errors.
    fn finalize(&mut self, list: &mut [Proxy], at: usize) -> usize {
        let mut errors = 0;
        persistence::ignored_without_http(self.diag, &list[at]);
        logging::fall_back_to_tcp(self.diag, &mut list[at]);
        let proxy = &list[at];
        let kind = proxy.type_name();
        let name = String::from_utf8_lossy(&proxy.name).into_owned();

        if proxy.caps.contains(Caps::FE) && proxy.binds.iter().all(|b| b.listen.is_empty()) {
            self.diag.warning(format!(
                "{kind} '{name}' has no 'bind' directive. Please declare it as a backend if this \
                 was intended."
            ));
        }

        errors += self.external_check(&list[at]);
        errors += self.default_backend(list, at);
        errors += self.switching_rules(list, at);

        errors += check_rules(
            self.global,
            self.http_errors,
            self.diag,
            list,
            &list[at],
            list[at].caps,
        );
        let proxy = &mut list[at];
        let switches = |r: &HttpRule| matches!(r.action, Action::SwitchToHttp { .. });
        proxy.http_upgrade |= proxy.tcp.content.iter().any(switches);
        if proxy.default_backend.is_none()
            && proxy.switching_rules.is_empty()
            && !proxy.servers.is_empty()
            && proxy.http_upgrade
            && proxy.mode == Mode::Tcp
        {
            self.diag.warning(format!(
                "Proxy '{name}' : 'switch-mode http' configured for a {} {kind} with no backend. \
                 Incoming connections upgraded to HTTP cannot be routed to TCP servers",
                proxy.mode.name()
            ));
        }
        let (global, system) = (self.global, self.system);
        errors += logging::compile(global, system, self.state, self.diag, proxy);
        errors += check_arguments(proxy, self.declared, self.userlists, self.diag);

        let t = &proxy.timeouts;
        let http = proxy.mode == Mode::Http;
        let no_client = proxy.caps.contains(Caps::FE) && t.client == 0;
        let no_server_side = proxy.caps.contains(Caps::BE)
            && !proxy.servers.is_empty()
            && (t.connect == 0 || (t.server == 0 && (http || t.tunnel == 0)));
        if matches!(proxy.mode, Mode::Tcp | Mode::Http) && (no_client || no_server_side) {
            self.diag.warning(format!(
                "missing timeouts for {kind} '{name}'.\n   \
                 | While not properly invalid, you will certainly encounter various problems\n   \
                 | with such a configuration. To fix this, please ensure that all following\n   \
                 | timeouts are set to a non-zero value: 'client', 'connect', 'server'."
            ));
        }
        // Once inherited from the connect timeout.
        if proxy.timeouts.tarpit == 0 {
            proxy.timeouts.tarpit = proxy.timeouts.connect;
        }
        if proxy.caps.contains(Caps::BE) && proxy.timeouts.queue == 0 {
            proxy.timeouts.queue = proxy.timeouts.connect;
        }
        proxy.number_servers();
        self.status |= misc::truncate_cookie(self.global, self.diag, proxy);
        let outcome =
            server::check_servers(list, at, self.global, self.system, self.diag, self.fatal);
        errors += outcome.errors;
        if outcome.stopped {
            return errors;
        }
        let proxy = &list[at];
        let kind = proxy.type_name();
        self.status |= logging::report_unused(self.diag, proxy);
        self.status |= errors::check(self.diag, self.http_errors, proxy);

        if proxy.mode != Mode::Http && !proxy.http_upgrade {
            misc::ignored_without_http(self.diag, proxy);
            for (rules, keyword) in [
                (&proxy.http_request, "http-request"),
                (&proxy.http_response, "http-response"),
                (&proxy.http_after_response, "http-after-response"),
                (&proxy.redirects, "redirect"),
            ] {
                if !rules.is_empty() {
                    self.diag.warning(format!(
                        "'{keyword}' rules ignored for {kind} '{name}' as they require HTTP mode."
                    ));
                }
            }
            options::ignored_without_http(self.diag, &mut list[at]);
        }
        errors
    }

    /// `option external-check` needs the global keyword and a command.
    fn external_check(&mut self, proxy: &Proxy) -> usize {
        let wanted = matches!(proxy.options.check, Some(options::Check::External));
        if !wanted || !proxy.caps.contains(Caps::BE) {
            return 0;
        }
        let name = String::from_utf8_lossy(&proxy.name);
        let missing = |what: &str| {
            format!("Proxy '{name}' : 'option external-check' unable to find required '{what}'.")
        };
        let mut errors = 0;
        if self.global.external_check.is_none() {
            self.diag.alert(missing("global.external-check"));
            errors += 1;
        }
        // `external-check command` belongs to the checks, which are not there.
        self.diag.alert(missing("external-check command"));
        if !self.global.insecure_fork {
            self.diag.warning(format!(
                "Proxy '{name}' : 'insecure-fork-wanted' not enabled in the global section, \
                 'option external-check' will likely fail."
            ));
        }
        errors + 1
    }

    /// The backend called `wanted` that `list[at]` may use, or what is wrong
    /// with it. `how` ends the message about a wrong mode.
    fn backend(
        &mut self,
        list: &[Proxy],
        at: usize,
        wanted: &[u8],
        keyword: &str,
        how: &str,
    ) -> Option<usize> {
        let proxy = &list[at];
        let found = find(list, wanted);
        let lossy = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        let target = match found {
            None => {
                let head = format!(
                    "Proxy '{}': unable to find required {keyword}: '",
                    lossy(&proxy.name)
                );
                self.diag.alert([head.as_bytes(), wanted, b"'."].concat());
                return None;
            }
            Some(target) if target == at => {
                let head = format!(
                    "Proxy '{}': loop detected for {keyword}: '",
                    lossy(&proxy.name)
                );
                self.diag.alert([head.as_bytes(), wanted, b"'."].concat());
                return None;
            }
            Some(target) => target,
        };
        let other = &list[target];
        if other.mode != proxy.mode && !(proxy.mode == Mode::Tcp && other.mode == Mode::Http) {
            let describe = |p: &Proxy| {
                (
                    format!("{} {} '{}'", p.mode.name(), p.type_name(), lossy(&p.name)),
                    format!("({}:{})", lossy(&p.file), p.line),
                )
            };
            let ((this, here), (that, there)) = (describe(proxy), describe(other));
            self.diag.alert(format!(
                "{this} {here} tries to use incompatible {that} {there} {how} (see 'mode')."
            ));
            return None;
        }
        Some(target)
    }

    fn default_backend(&mut self, list: &mut [Proxy], at: usize) -> usize {
        let Some(Target::Name(wanted)) = &list[at].default_backend else {
            return 0;
        };
        let wanted = wanted.clone();
        let Some(target) = self.backend(
            list,
            at,
            &wanted,
            "default_backend",
            "as its default backend",
        ) else {
            return 1;
        };
        let http = list[target].mode == Mode::Http;
        let proxy = &mut list[at];
        proxy.default_backend = Some(Target::Proxy(target));
        proxy.http_upgrade |= http;
        if !proxy.servers.is_empty() {
            self.diag.warning(format!(
                "In proxy '{}', the 'default_backend' rule always has precedence over the \
                 servers, which will never be used.",
                String::from_utf8_lossy(&proxy.name)
            ));
        }
        0
    }

    fn switching_rules(&mut self, list: &mut [Proxy], at: usize) -> usize {
        let mut errors = 0;
        for i in 0..list[at].switching_rules.len() {
            let rule = &list[at].switching_rules[i];
            let Target::Name(wanted) = &rule.target else {
                continue;
            };
            let (wanted, file, line) = (wanted.clone(), rule.file.clone(), rule.line);
            let surroundings = Surroundings {
                system: self.system,
                gai: self.global.getaddrinfo,
                bufsize: self.global.tune.bufsize as usize,
                file: &file,
                line,
            };
            let compiled = surroundings.run(
                self.state,
                self.diag,
                &mut list[at],
                ArgContext::Ubk,
                |env| logformat::compile(&wanted, env, 0, val::FE_HRQ_HDR),
            );
            let target = match compiled {
                Err(error) => {
                    let head = format!(
                        "Parsing [{}:{line}]: failed to parse use_backend rule '",
                        String::from_utf8_lossy(&file)
                    );
                    let tail = format!("' : {error}.");
                    self.diag
                        .alert([head.as_bytes(), &wanted, tail.as_bytes()].concat());
                    errors += 1;
                    continue;
                }
                Ok(format) if !matches!(format.nodes.as_slice(), [] | [Node::Text(_)]) => {
                    list[at].http_upgrade = true;
                    list[at].switching_rules[i].target = Target::Dynamic(Box::new(format));
                    continue;
                }
                Ok(_) => self.backend(list, at, &wanted, "use_backend", "in a 'use_backend' rule"),
            };
            match target {
                Some(target) => {
                    let http = list[target].mode == Mode::Http;
                    list[at].switching_rules[i].target = Target::Proxy(target);
                    list[at].http_upgrade |= http;
                }
                None => errors += 1,
            }
            let proxy = &list[at];
            l6_ignored(
                self.diag,
                proxy,
                proxy.switching_rules[i].condition.as_ref(),
            );
        }
        errors
    }
}

/// `proxy_be_by_name()`
fn find(list: &[Proxy], name: &[u8]) -> Option<usize> {
    if let Some(number) = name.strip_prefix(b"#") {
        let number = hap_core::number::atol(number);
        return list
            .iter()
            .position(|p| i64::from(p.uuid) == number && p.caps.contains(Caps::BE));
    }
    list.iter()
        .position(|p| p.name == name && p.caps.contains(Caps::BE))
}

/// `check_action_rules()` for every rule set: returns the number of errors.
fn check_rules(
    global: &Global,
    http_errors: &[ErrorsSection<Arc<HttpReply>>],
    diag: &mut Diagnostics,
    list: &[Proxy],
    proxy: &Proxy,
    caps: Caps,
) -> usize {
    let mut errors = 0;
    let tcp = &proxy.tcp;
    let rules = tcp
        .connection
        .iter()
        .chain(&tcp.session)
        .chain(&tcp.content)
        .chain(&tcp.response)
        .chain(&proxy.http_request)
        .chain(&proxy.http_response)
        .chain(&proxy.http_after_response)
        .chain(&tcp.quic_initial);
    for rule in rules {
        if let Err(error) = checks::check(global, http_errors, diag, list, proxy, caps, rule) {
            checks::report(diag, proxy, &error);
            errors += 1;
        }
        if tcp.content.iter().any(|r| std::ptr::eq(r, rule)) {
            early_capture(diag, proxy, caps, rule);
        }
        l6_ignored(diag, proxy, rule.condition.as_ref());
    }
    errors
}

/// `check_capture()`: a `tcp-request content capture` of data that may not be
/// there yet.
fn early_capture(diag: &mut Diagnostics, proxy: &Proxy, caps: Caps, rule: &HttpRule) {
    let Action::Capture { expr, .. } = &rule.action else {
        return;
    };
    if caps.contains(Caps::FE)
        && proxy.tcp.request_inspect_delay == 0
        && expr.fetch.places() & val::FE_SES_ACC == 0
    {
        diag.warning(format!(
            "{} '{}' : a 'tcp-request capture' rule explicitly depending on request contents \
             without any 'tcp-request inspect-delay' setting. This means that this rule will \
             randomly find its contents. This can be fixed by setting the tcp-request \
             inspect-delay.",
            caps.type_name(),
            String::from_utf8_lossy(&proxy.name)
        ));
    }
}

/// `warnif_tcp_http_cond()`
fn l6_ignored(diag: &mut Diagnostics, proxy: &Proxy, condition: Option<&Condition>) {
    let Some(condition) = condition else {
        return;
    };
    if proxy.mode == Mode::Http && condition.use_bits & (use_::L6REQ | use_::L6RES) != 0 {
        diag.warning(format!(
            "Proxy '{}': L6 sample fetches ignored on HTTP proxies (declared at {}:{}).",
            String::from_utf8_lossy(&proxy.name),
            condition.file,
            condition.line
        ));
    }
}

/// The log-format strings of a rule.
fn formats(rule: &mut HttpRule) -> Vec<&mut LogFormat> {
    fn text(text: &mut Option<RedirectText>) -> Option<&mut LogFormat> {
        match text {
            Some(RedirectText::Format(format)) => Some(format),
            _ => None,
        }
    }
    match &mut rule.action {
        Action::Deny(reply) | Action::Return(reply) | Action::Tarpit(reply) => {
            let mut all: Vec<&mut LogFormat> =
                reply.headers.iter_mut().map(|(_, value)| value).collect();
            if let Body::Format(body) = &mut reply.body {
                all.push(body);
            }
            all
        }
        Action::Redirect(redirect) => text(&mut redirect.destination)
            .into_iter()
            .chain(text(&mut redirect.cookie))
            .collect(),
        Action::UpdateMap { key, value, .. } => {
            let mut all: Vec<&mut LogFormat> = vec![key];
            all.extend(value.as_deref_mut());
            all
        }
        Action::SetHeader { value, .. }
        | Action::AddHeader { value, .. }
        | Action::EarlyHint { value, .. }
        | Action::ReplaceHeader { value, .. }
        | Action::ReplaceLine { value, .. }
        | Action::SetLine { value, .. }
        | Action::SetMethod(value)
        | Action::SetVar {
            value: VarValue::Format(value),
            ..
        } => vec![value],
        _ => Vec::new(),
    }
}

/// What C checks of each proxy once all are complete: the servers, and
/// (`postcheck_logformat_proxy()`) which log-format strings need HTTP, said in
/// diagnostic mode.
fn check_each(
    proxies: &mut Proxies,
    global: &Global,
    system: &dyn System,
    diag: &mut Diagnostics,
) -> ErrorCode {
    let state = &mut proxies.sample;
    // The implicit `tcp-check connect` rule that the first backend adds to the
    // rules all backends share.
    let mut default_rules = false;
    let mut status = ErrorCode::empty();
    for proxy in proxies.list.iter_mut().filter(|p| !p.disabled) {
        let Some(sockets) = server::post_check(proxy, default_rules, diag) else {
            diag.alert("Fatal errors found in configuration.");
            return ErrorCode::ALERT_FATAL;
        };
        proxies.check_sockets += sockets;
        default_rules |= proxy.caps.contains(Caps::BE) && proxy.options.check.is_none();
        let gai = global.getaddrinfo;
        let bufsize = global.tune.bufsize as usize;
        status |= options::check_headers(system, gai, bufsize, state, diag, proxy);
        if status.contains(ErrorCode::FATAL) {
            break;
        }
        let mut request = std::mem::take(&mut proxy.http_request);
        let mut response = std::mem::take(&mut proxy.http_response);
        let mut after = std::mem::take(&mut proxy.http_after_response);
        let mut servers = std::mem::take(&mut proxy.servers);
        let mut tcp = std::mem::take(&mut proxy.tcp);
        let name = String::from_utf8_lossy(&proxy.name).into_owned();
        let described = LogProxy {
            http: proxy.mode == Mode::Http || proxy.http_upgrade,
            defaults: false,
            kind: proxy.type_name(),
            id: &name,
        };
        let surroundings = Surroundings {
            system,
            gai: global.getaddrinfo,
            bufsize: global.tune.bufsize as usize,
            file: b"",
            line: 0,
        };
        let warnings = surroundings.run(state, diag, proxy, ArgContext::Log, |env| {
            let tcp = tcp
                .connection
                .iter_mut()
                .chain(&mut tcp.session)
                .chain(&mut tcp.content)
                .chain(&mut tcp.response);
            let http = request.iter_mut().chain(&mut response).chain(&mut after);
            for rule in tcp.chain(http) {
                for format in formats(rule) {
                    format.check(described, env);
                }
            }
            for server in &mut servers {
                for tlv in &mut server.settings.tlvs {
                    if let Some(format) = &mut tlv.compiled {
                        Arc::make_mut(format).check(described, env);
                    }
                }
            }
            std::mem::take(&mut env.warnings)
        });
        print(diag, warnings);
        proxy.http_request = request;
        proxy.http_response = response;
        proxy.http_after_response = after;
        proxy.servers = servers;
        proxy.tcp = tcp;
    }
    status
}
