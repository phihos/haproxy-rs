//! Reads one configuration file line by line: scopes, conditional blocks,
//! directives, and dispatch to the section parsers (C's `parse_cfg()`).

use crate::bind::BindLine;
use crate::global::parse_master_cli;
use hap_core::msg;
use hap_core::number::is_space;
use hap_lua::api::States;

use crate::certificates;
use crate::cond::{self, Facts};
use crate::diag::{Diagnostics, ErrorCode};
use crate::env::Environment;
use crate::filters::spoe;
use crate::global::{Global, ParserEnv, System};
use crate::lexer::{self, Errors, MAX_WORDS, Parsed, Syntax};
use crate::proxy::{self, Proxies, Proxy};
use crate::registry;
use crate::sections::{Sections, loggers};
use crate::text::{c_str, cat};
use crate::unserved::{Setting, Unserved};

/// Initial size of the line buffer (`LINESIZE`), doubled as needed.
pub(crate) const LINE_SIZE: usize = 2048;
const MAX_NESTED_CONDITIONS: usize = 100;
const MAX_FATAL_ERRORS: u32 = 50;

/// Keywords that accept `no` and `default` in front.
const NEGATABLE: &[&[u8]] = &[
    b"option",
    b"log",
    b"busy-polling",
    b"set-dumpable",
    b"strict-limits",
    b"insecure-fork-wanted",
    b"numa-cpu-mapping",
];

/// A kind of section and how its lines are parsed.
pub struct Section {
    pub name: &'static str,
    /// Gets the section's opening line too.
    pub parse: fn(&mut Context, &Statement) -> ErrorCode,
    /// Runs when the section is over.
    pub post: Option<fn(&mut Context) -> ErrorCode>,
}

/// How a keyword was prefixed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Modifier {
    Plain,
    No,
    Default,
}

/// The words of one configuration line.
pub struct Statement {
    words: Vec<Vec<u8>>,
    pub modifier: Modifier,
}

impl Statement {
    /// A line of words which came from nowhere, as a command's.
    pub(crate) fn from_words(words: Vec<Vec<u8>>) -> Statement {
        Statement {
            words,
            modifier: Modifier::Plain,
        }
    }

    /// Word `i`, empty past the last one.
    pub fn arg(&self, i: usize) -> &[u8] {
        self.words.get(i).map_or(&[], Vec::as_slice)
    }

    /// The words from `i` on, up to the first empty one.
    pub fn args_from(&self, i: usize) -> impl Iterator<Item = &[u8]> {
        self.words
            .iter()
            .skip(i)
            .map(Vec::as_slice)
            .take_while(|w| !w.is_empty())
    }
}

/// What parsers work with.
pub struct Context<'a> {
    pub env: &'a mut Environment,
    pub diag: &'a mut Diagnostics,
    /// The pass which only applies what decides how to start.
    pub discovery: bool,
    pub file: &'a [u8],
    pub line: u32,
    pub global: &'a mut Global,
    /// What `enabled()` and the other predicates answer from.
    pub facts: &'a mut Facts,
    pub system: &'a dyn System,
    /// The `defaults`, `frontend`, `backend` and `listen` sections.
    pub proxies: &'a mut Proxies,
    /// The other sections.
    pub sections: &'a mut Sections,
    pub unserved: &'a mut Unserved,
    /// A section other than `global` has been opened.
    pub after_other_section: bool,
    /// The Lua states, from the first Lua line on.
    pub lua: &'a mut Option<States>,
    pub state: &'a mut ParseState,
}

/// What lasts from one line to the next beside the sections themselves, also
/// into the files the filters name.
#[derive(Default)]
pub struct ParseState {
    /// The last `[scope]` line (`cfg_scope`).
    pub scope: Option<Vec<u8>>,
    pub(crate) spoe: spoe::Reading,
    /// An SPOE file could not be opened: C leaves its sections in the place of
    /// all others, and the section name it had, which stays.
    pub(crate) sections_lost: Option<Option<&'static str>>,
    /// What `${.SECTION}` expands to (`cfg_curr_section`). C forgets it only
    /// where it reaches the end of a file: one whose reading is aborted leaves
    /// its last section to what is read next.
    section_name: Option<Vec<u8>>,
    /// C forgets the section its messages name (`cursection`), and the file
    /// that `${.FILE}` names, however a file read for a filter ends.
    pub(crate) section_lost: bool,
    file_lost: bool,
    /// The hint about empty arguments is given once.
    explained_empty_argument: bool,
    /// The environment as the files left it, for what is read after them.
    pub(crate) env: Environment,
}

impl Context<'_> {
    /// Notes that `keyword` on this line has no effect yet (see
    /// [`crate::unserved`]).
    pub fn not_served(&mut self, keyword: &[u8]) {
        if !self.discovery {
            self.unserved.add(keyword, self.file, self.line);
        }
    }

    /// `parsing [file:line]` followed by `rest`.
    pub fn located(&self, rest: &[&[u8]]) -> Vec<u8> {
        let line = self.line.to_string();
        let mut message = cat(&[b"parsing [", self.file, b":", line.as_bytes(), b"]"]);
        message.extend(rest.concat());
        message
    }

    pub fn alert(&mut self, rest: &[&[u8]]) {
        let message = self.located(rest);
        self.diag.alert(message);
    }

    pub fn warning(&mut self, rest: &[&[u8]]) {
        let message = self.located(rest);
        self.diag.warning(message);
    }
}

/// What lasts from one file and pass to the next.
pub struct Parser {
    pub facts: Facts,
    /// `-dC`: print the words of every line instead of applying it.
    pub dump: Option<Dump>,
    pub(crate) state: ParseState,
    non_global_section_seen: bool,
    /// What the `global` sections read so far have configured.
    pub global: Global,
    pub proxies: Proxies,
    pub sections: Sections,
    /// What was accepted and has no effect yet.
    pub unserved: Unserved,
    /// The Lua states, from the first Lua line on.
    pub lua: Option<States>,
    system: Box<dyn System>,
}

pub use crate::dump::Dump;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Block {
    IfTake,
    IfDrop,
    IfSkip,
    ElifTake,
    ElifDrop,
    ElifSkip,
    ElseTake,
    ElseDrop,
}

impl Block {
    fn masked(self) -> bool {
        !matches!(self, Self::IfTake | Self::ElifTake | Self::ElseTake)
    }
}

/// What to do after a line.
enum Step {
    Next,
    /// Stop reading, but still do what is done at the end of a file.
    Break,
    /// Give up on the file.
    Abort,
}

struct File<'p, 'c> {
    dump: Option<Dump>,
    /// Read for a filter: its sections are not those of the configuration.
    nested: bool,
    non_global_section_seen: &'p mut bool,
    context: Context<'c>,
    errors: ErrorCode,
    fatal: u32,
    /// Open `.if` blocks, innermost last.
    blocks: Vec<Block>,
    section: Option<&'static Section>,
    /// The section whose end has not been handled.
    previous: Option<&'static Section>,
    /// The words buffer, which only grows.
    out: Vec<u8>,
    out_size: usize,
}

impl Parser {
    pub fn new(facts: Facts, system: Box<dyn System>) -> Self {
        Self {
            facts,
            dump: None,
            state: ParseState::default(),
            non_global_section_seen: false,
            global: Global::default(),
            proxies: Proxies::default(),
            sections: Sections::default(),
            unserved: Unserved::default(),
            lua: None,
            system,
        }
    }

    /// What C's pre-checks do with the configuration before
    /// [`Parser::check_validity`]. False ends the start.
    pub fn pre_check(&mut self, diag: &mut Diagnostics) -> bool {
        let acme = !self.sections.acme.list.is_empty();
        let system = self.system.as_ref();
        proxy::load_http_client_ca(&mut self.global, system, &self.state.env, acme, diag)
    }

    /// The internal proxies of the HTTP client, which C's pre-checks make.
    fn make_http_clients(&mut self, diag: &mut Diagnostics) -> Vec<proxy::Proxy> {
        let tune = &self.global.httpclient;
        let id = tune
            .resolvers_id
            .clone()
            .unwrap_or_else(|| b"default".to_vec());
        let (disabled, gai) = (tune.resolvers_disabled, self.global.getaddrinfo);
        let mut env = std::mem::take(&mut self.state.env);
        let mut context = Context {
            env: &mut env,
            diag,
            discovery: false,
            file: b"httpclient",
            line: 0,
            global: &mut self.global,
            facts: &mut self.facts,
            system: self.system.as_ref(),
            proxies: &mut self.proxies,
            sections: &mut self.sections,
            unserved: &mut self.unserved,
            after_other_section: false,
            lua: &mut self.lua,
            state: &mut self.state,
        };
        let acme = !context.sections.acme.list.is_empty();
        let names = proxy::http_client::PROXIES.into_iter();
        let names = names.chain(acme.then_some(proxy::http_client::ACME));
        let made = names
            .map(|name| {
                // C: each proxy tries again to make a `default` section which
                // could not be made, and what that says is said again.
                let resolvers = &mut context.sections.resolvers;
                if !disabled {
                    resolvers.create_default(context.system, gai, context.diag);
                }
                let resolves = resolvers.find(&id).is_some();
                proxy::http_client::make(&mut context, name, resolves)
            })
            .collect();
        self.state.env = env;
        made
    }

    /// `check_config_validity()`: what can only be told once everything has
    /// been read. A fatal result ends the start.
    pub fn check_validity(&mut self, diag: &mut Diagnostics) -> ErrorCode {
        // An unknown user or group ends the checks before they start.
        let users = self.sections.userlists.resolve(diag);
        if !users.is_empty() {
            return users;
        }
        // C makes the pools of these buffers here. A negative size is
        // sign-extended to the one a pool cannot have.
        let tune = &self.global.tune;
        let mut overflow = false;
        for (name, size) in [("requri", tune.requri_len), ("capture", tune.cookie_len)] {
            if let Some(size) = size.map(|n| i64::from(n.get())).filter(|&n| n < 0) {
                diag.alert(format!(
                    "Failed to create pool '{name}' of size '{}': overflow detected due to \
                     too large a configured size and/or configured pool options. Aborting.",
                    size as u64
                ));
                overflow = true;
            }
        }
        if overflow {
            return ErrorCode::ALERT | ErrorCode::FATAL;
        }
        (
            self.global.hardening_trusted,
            self.global.hardening_untrusted,
        ) = self.sections.hardening.presets();
        self.sections.traces.report_unserved(&mut self.unserved);
        // C: a pre-check, which every configuration goes through.
        let gai = self.global.getaddrinfo;
        self.sections
            .resolvers
            .create_default(self.system.as_ref(), gai, diag);
        self.proxies.http_clients = self.make_http_clients(diag);
        let mut loader = spoe::Loader {
            facts: &mut self.facts,
            unserved: &mut self.unserved,
            lua: &mut self.lua,
            state: &mut self.state,
        };
        let status = proxy::check_validity(
            &mut self.proxies,
            &mut self.global,
            &mut self.sections,
            self.system.as_ref(),
            diag,
            &mut loader,
        );
        if self.global.tune.purge_defaults.servers {
            self.proxies.purge_default_servers();
        }
        // A `peers` section nothing is done with is not missed by a start.
        // A signature of such a key would be judged wrong.
        // One which a converter named has its line already.
        if let Some(name) = self.global.tls.store.jwt_unsupported() {
            let what = certificates::unsupported_key(name);
            let named = |s: &Setting| s.keyword == what;
            if !self.unserved.settings().iter().any(named)
                && !self.proxies.sample.unserved.settings().iter().any(named)
            {
                // The line of the first `bind` which has the certificate.
                let proxies = self.proxies.list.iter();
                let bind = proxies.flat_map(|p| &p.binds).find(|bind| {
                    let entries = bind.tls.instances.iter();
                    entries.map(|i| &i.entry.path).any(|path| path == name)
                });
                match bind {
                    Some(bind) => self.unserved.add(&what, &bind.file, bind.line),
                    None => self.unserved.add(&what, b"configuration", 0),
                }
            }
        }
        // ACLs and maps have compiled their patterns by now.
        for file in self.proxies.sample.patterns.files() {
            if let Some((pattern, file, line)) = file.unrunnable() {
                self.unserved.add_regex(&pattern, &file, line);
            }
        }
        for (proxy, keyword, file, line) in std::mem::take(&mut self.proxies.sample.secret_uses) {
            if !answers_secrets(&self.proxies.list, &proxy, keyword) {
                self.unserved.add(keyword.as_bytes(), &file, line);
            }
        }
        // Some expressions are only compiled by the checks.
        let expressions = std::mem::take(&mut self.proxies.sample.unserved);
        self.unserved.append(expressions);
        status
    }

    /// What C does with the state files once everything has been checked,
    /// `-c` included. False ends the start.
    pub fn check_state_files(&mut self, diag: &mut Diagnostics) -> bool {
        use crate::global::state_load;

        let system = self.system.as_ref();
        let files = &self.global.state_files;
        if let Some(name) = &files.shm_stats_file
            && state_load::shm_stats_file(system, name, diag).contains(ErrorCode::FATAL)
        {
            return false;
        }
        state_load::server_state(system, &self.global, &mut self.proxies.list, diag);
        let preload = match &files.stats_file {
            Some(name) => state_load::stats_file(system, name, self.proxies.guids(), diag),
            None => Vec::new(),
        };
        self.global.state_files.preload = preload;
        true
    }

    /// The checks C leaves for a start, which `-c` does not reach
    /// (`post_check_list`). False ends the start.
    pub fn post_check(&mut self, diag: &mut Diagnostics) -> bool {
        let ssl = self.global.check_async_tables(diag);
        // C ends with the check that fails; the applications' come first.
        let (proxies, sections) = (&self.proxies, &self.sections);
        let applications = sections.fcgi_apps.check(diag, |app, diag| {
            loggers::check_application(proxies, sections, &app.name, &app.loggers, diag)
        });
        if !applications {
            return false;
        }
        let loggers = loggers::resolve(&self.proxies, &self.sections, &self.global, diag);
        // C ends with the check that fails.
        if !loggers {
            return false;
        }
        proxy::post_check(&self.proxies, &self.global, diag);
        let sinks = self.proxies.sample.sinks.check(diag);
        if !self.lua.as_ref().is_some_and(|lua| lua.native_mailers()) {
            proxy::checks::email_without_mailers(&self.sections.mailers, diag);
        }
        if !(sinks && ssl) {
            return false;
        }
        self.sections
            .resolvers
            .prepare_tls(&mut self.global, self.system.as_ref(), diag)
    }

    /// Looks up the host names of server addresses. False ends the start.
    pub fn resolve_servers(&mut self, diag: &mut Diagnostics) -> bool {
        let gai = self.global.getaddrinfo;
        let dontfail = self.global.startup.resolve_dontfail;
        self.proxies
            .resolve_servers(self.system.as_ref(), gai, dontfail, diag)
    }

    /// Forgets the section order before the configuration is read again.
    pub fn restart(&mut self) {
        self.non_global_section_seen = false;
    }

    /// Reads a `-S` argument as a `bind` line of the master CLI. `None` after
    /// its alerts.
    pub fn master_cli_line(
        &mut self,
        spec: &[u8],
        env: &mut Environment,
        diag: &mut Diagnostics,
    ) -> Option<BindLine> {
        let mut context = Context {
            env,
            diag,
            discovery: false,
            file: b"master-socket",
            line: 0,
            global: &mut self.global,
            facts: &mut self.facts,
            system: self.system.as_ref(),
            proxies: &mut self.proxies,
            sections: &mut self.sections,
            unserved: &mut self.unserved,
            after_other_section: false,
            lua: &mut self.lua,
            state: &mut self.state,
        };
        parse_master_cli(&mut context, spec)
    }

    /// Parses the content of the file called `name`. `None` if the file could
    /// not be started on, which has been reported and ends the reading.
    pub fn parse(
        &mut self,
        name: &[u8],
        content: &[u8],
        env: &mut Environment,
        diag: &mut Diagnostics,
        discovery: bool,
    ) -> Option<ErrorCode> {
        let mut file = File {
            dump: self.dump,
            nested: false,
            non_global_section_seen: &mut self.non_global_section_seen,
            context: Context {
                env,
                diag,
                discovery,
                file: name,
                line: 0,
                global: &mut self.global,
                facts: &mut self.facts,
                system: self.system.as_ref(),
                proxies: &mut self.proxies,
                sections: &mut self.sections,
                unserved: &mut self.unserved,
                after_other_section: false,
                lua: &mut self.lua,
                state: &mut self.state,
            },
            errors: ErrorCode::empty(),
            fatal: 0,
            blocks: Vec::new(),
            section: None,
            previous: None,
            out: Vec::new(),
            out_size: 0,
        };
        let applied = file
            .context
            .global
            .default_path
            .apply(file.context.system, name, None);
        if let Err(error) = applied {
            let message = cat(&[b": failed to apply default-path: ", &error, b"."]);
            file.context.alert(&[&message]);
            return None;
        }
        file.context.state.file_lost = false;
        file.context.state.section_lost = false;
        file.run(content);
        file.context.state.scope = None;
        let errors = file.errors;
        if file
            .context
            .global
            .tls
            .store
            .options
            .passphrase_command
            .is_some()
        {
            file.context.global.tls.env = file.context.env.clone();
        }
        self.global.default_path.restore(self.system.as_ref());
        Some(errors)
    }
}

/// Reads the file a filter names, with the sections which SPOE adds
/// (`parse_cfg()` while `parse_spoe_flt()` runs).
pub(crate) fn read_nested(context: &mut Context, name: &[u8], content: &[u8]) -> ErrorCode {
    let mut non_global_section_seen = true;
    let mut file = File {
        dump: None,
        nested: true,
        non_global_section_seen: &mut non_global_section_seen,
        context: Context {
            env: &mut *context.env,
            diag: &mut *context.diag,
            discovery: false,
            file: name,
            line: 0,
            global: &mut *context.global,
            facts: &mut *context.facts,
            system: context.system,
            proxies: &mut *context.proxies,
            sections: &mut *context.sections,
            unserved: &mut *context.unserved,
            after_other_section: true,
            lua: &mut *context.lua,
            state: &mut *context.state,
        },
        errors: ErrorCode::empty(),
        fatal: 0,
        blocks: Vec::new(),
        section: None,
        previous: None,
        out: Vec::new(),
        out_size: 0,
    };
    let applied = file
        .context
        .global
        .default_path
        .apply(file.context.system, name, None);
    if let Err(error) = applied {
        let message = cat(&[b": failed to apply default-path: ", &error, b"."]);
        file.context.alert(&[&message]);
        return ErrorCode::ALERT_FATAL;
    }
    file.run(content);
    let errors = file.errors;
    context.state.scope = None;
    context.state.section_lost = true;
    context.state.file_lost = true;
    errors
}

impl File<'_, '_> {
    fn sections(&self) -> &'static [Section] {
        if self.nested || self.context.state.sections_lost.is_some() {
            spoe::SECTIONS
        } else {
            registry::sections()
        }
    }

    fn fail(&mut self, rest: &[&[u8]]) {
        self.context.alert(rest);
        self.errors |= ErrorCode::ALERT_FATAL;
    }

    /// A problem after which nothing more of the file is looked at.
    fn abort(&mut self, rest: &[&[u8]]) -> Step {
        self.fail(rest);
        self.errors |= ErrorCode::ABORT;
        Step::Abort
    }

    fn run(&mut self, content: &[u8]) {
        let mut rest = content;
        let mut buffer = Vec::new();
        let mut size = LINE_SIZE;
        // Length of a line that did not end with LF.
        let mut truncated = None;
        // Lines are collected as fgets() would, in a buffer of `size` bytes.
        while !rest.is_empty() {
            let room = (size - 1).saturating_sub(buffer.len()).min(rest.len());
            let take = rest[..room]
                .iter()
                .position(|&c| c == b'\n')
                .map_or(room, |i| i + 1);
            buffer.extend_from_slice(&rest[..take]);
            rest = &rest[take..];

            if let Some(position) = truncated.take() {
                let message = msg!(": Stray NUL character at position {}.", position + 1);
                self.fail(&[message.as_slice()]);
                break;
            }
            self.context.line += 1;
            if self.fatal >= MAX_FATAL_ERRORS {
                let message = msg!(": too many fatal errors ({}), stopping now.", self.fatal);
                self.context.alert(&[message.as_slice()]);
                break;
            }
            let length = c_str(&buffer).len();
            let complete = buffer[..length].ends_with(b"\n");
            if length == size - 1 && !complete {
                size *= 2;
                self.context.line -= 1;
                continue;
            }
            buffer.truncate(length - usize::from(complete));
            if !complete {
                truncated = Some(length);
            }
            match self.line(&buffer) {
                Step::Next => {}
                Step::Break => break,
                Step::Abort => return,
            }
            buffer.clear();
        }

        if let Some(position) = truncated {
            let message = msg!(
                ": Missing LF on last line, file might have been truncated at position {}.",
                position + 1
            );
            self.fail(&[message.as_slice()]);
        }
        // Not reached where a line aborted the file.
        self.context.state.section_name = None;
        if let Some(section) = self.section
            && !self.context.discovery
            && !self.end_section(section)
        {
            return;
        }
        if !self.blocks.is_empty() {
            self.abort(&[b": non-terminated '.if' block."]);
        }
    }

    /// Runs the post-section step. False if parsing must stop.
    fn end_section(&mut self, section: &Section) -> bool {
        let Some(post) = section.post else {
            return true;
        };
        // C looks it up by name among the sections it has.
        if !self.sections().iter().any(|s| s.name == section.name) {
            return true;
        }
        let status = post(&mut self.context);
        self.errors |= status;
        self.fatal += u32::from(status.contains(ErrorCode::FATAL));
        !self.errors.contains(ErrorCode::ABORT)
    }

    fn scope(&mut self, line: &[u8]) {
        let name_and_rest = line.get(1..).unwrap_or_default();
        let Some(end) = name_and_rest
            .iter()
            .position(|&c| c == b']')
            .filter(|&e| e > 0)
        else {
            self.fail(&[b" : empty scope name is forbidden."]);
            return;
        };
        let allowed = |c: &u8| c.is_ascii_alphanumeric() || b".:_-".contains(c);
        let bad = name_and_rest[..end].iter().find(|&c| !allowed(c));
        if let Some(&bad) = bad {
            self.context.alert(&[
                b" : character '",
                &[bad],
                b"' is not permitted in a scope name.",
            ]);
            self.errors |= ErrorCode::ALERT | ErrorCode::ABORT;
            return;
        }
        let after = name_and_rest[end + 1..].iter().find(|&&c| !is_space(c));
        if let Some(&c) = after
            && c != b'#'
        {
            self.context.alert(&[
                b" : character '",
                &[c],
                b"' is not permitted after scope declaration.",
            ]);
            self.errors |= ErrorCode::ALERT | ErrorCode::ABORT;
        } else {
            self.context.state.scope = Some(name_and_rest[..end].to_vec());
        }
    }

    /// Splits `line` into words. `None` if it was rejected.
    fn words(&mut self, line: &mut Vec<u8>, indent: usize) -> Option<Parsed> {
        loop {
            let parsed = {
                let number = self.context.line.to_string().into_bytes();
                let env = &*self.context.env;
                let file = self.context.file;
                let lost = &*self.context.state;
                let section = lost.section_name.as_deref();
                let file_lost = lost.file_lost && !self.nested;
                let lookup = |name: &[u8]| match name {
                    b".LINE" => Ok(Some(number.clone())),
                    b".FILE" => Ok((!file_lost).then(|| file.to_vec())),
                    b".SECTION" => Ok(section.map(<[u8]>::to_vec)),
                    [b'.', ..] => Err(lexer::InvalidVariable),
                    _ => Ok(env.get(name).map(<[u8]>::to_vec)),
                };
                lexer::parse_line(
                    line,
                    Some(&mut self.out),
                    self.out_size,
                    Syntax::all(),
                    &lookup,
                )
            };

            let kinds = [
                (Errors::UNMATCHED_QUOTE, "unmatched quote"),
                (
                    Errors::UNMATCHED_BRACE,
                    "unmatched brace in environment variable name",
                ),
                (
                    Errors::BAD_VARIABLE_NAME,
                    "forbidden first char in environment variable name",
                ),
                (Errors::BAD_HEX, "truncated or invalid hexadecimal sequence"),
                (
                    Errors::BAD_EXPANSION,
                    "truncated or invalid word expansion sequence",
                ),
            ];
            if let Some((_, what)) = kinds.iter().find(|(e, _)| parsed.errors.contains(*e)) {
                let at = parsed.error_at.unwrap_or_default();
                let column = lexer::sanitize_for_printing(line, at, 80);
                let message = msg!(": {} at position {}:\n  ", what, indent + at + 1);
                let caret = format!("\n  {:>w$}", "^", w = column + 1);
                self.fail(&[message.as_slice(), c_str(line), caret.as_bytes()]);
                self.fatal += 1;
                return None;
            }
            if parsed.errors.contains(Errors::TOO_LARGE) {
                self.out_size = parsed.out_len.next_multiple_of(1024);
                self.out.resize(self.out_size, 0);
                continue;
            }
            if parsed.errors.contains(Errors::TOO_MANY_WORDS) {
                let last = parsed.word(&self.out, MAX_WORDS - 1);
                let at = parsed.starts.get(MAX_WORDS - 1).copied().unwrap_or(0);
                let message = msg!(
                    ": too many words, truncating after word {}, position {}: <",
                    MAX_WORDS,
                    at + 1
                );
                let message = cat(&[message.as_slice(), last, b">."]);
                self.fail(&[&message]);
                self.fatal += 1;
                return None;
            }
            return Some(parsed);
        }
    }

    fn line(&mut self, text: &[u8]) -> Step {
        let indent = text.iter().take_while(|&&c| is_space(c)).count();
        let mut line = text[indent..].to_vec();
        if line.first() == Some(&b'[') {
            self.scope(&line);
            return Step::Next;
        }
        let Some(parsed) = self.words(&mut line, indent) else {
            return Step::Next;
        };
        let words: Vec<Vec<u8>> = (0..parsed.count.min(MAX_WORDS))
            .map(|i| parsed.word(&self.out, i).to_vec())
            .collect();
        let mut statement = Statement {
            words,
            modifier: Modifier::Plain,
        };

        if let Some(dump) = self.dump {
            self.dump(dump, &statement);
            return Step::Next;
        }
        if statement.arg(0).is_empty() {
            return Step::Next;
        }
        if let Some(step) = self.condition(&statement, &parsed) {
            return step;
        }
        if self.blocks.last().is_some_and(|b| b.masked()) {
            return Step::Next;
        }
        if statement.arg(0).starts_with(b".") && !self.context.discovery {
            return self.directive(&statement);
        }
        if !self.context.discovery
            && let Some(empty) = statement.words.iter().position(Vec::is_empty)
        {
            self.empty_argument(&mut line, indent, &parsed, empty);
            return Step::Next;
        }

        let modifier = match statement.arg(0) {
            b"no" => Modifier::No,
            b"default" => Modifier::Default,
            _ => Modifier::Plain,
        };
        if modifier != Modifier::Plain {
            statement.modifier = modifier;
            statement.words.remove(0);
            // C: lshift_args() moves the words up to the first empty one only.
            if let Some(gap) = statement.words.iter().position(Vec::is_empty) {
                statement.words.insert(gap, Vec::new());
            }
            if !NEGATABLE.contains(&statement.arg(0)) {
                self.fail(&[
                    b": negation/default currently supported only for options, log, \
                    busy-polling, set-dumpable, strict-limits, insecure-fork-wanted and \
                    numa-cpu-mapping.",
                ]);
                self.fatal += 1;
            }
        }
        self.dispatch(&statement)
    }

    fn dump(&mut self, dump: Dump, statement: &Statement) {
        let section = self
            .sections()
            .iter()
            .any(|s| s.name.as_bytes() == statement.arg(0));
        let env = ParserEnv {
            env: self.context.env,
            system: self.context.system,
            gai: self.context.global.getaddrinfo,
        };
        let number = self.context.line;
        let text = crate::dump::line(dump, number, &statement.words, section, &env);
        self.context.diag.say(text);
    }

    /// Handles `.if`, `.elif`, `.else` and `.endif`; `None` for other lines.
    fn condition(&mut self, statement: &Statement, parsed: &Parsed) -> Option<Step> {
        let keyword = statement.arg(0);
        Some(match keyword {
            b".if" => {
                if self.blocks.len() + 1 >= MAX_NESTED_CONDITIONS {
                    let message =
                        msg!(": too many nested '.if', max is {}.", MAX_NESTED_CONDITIONS);
                    return Some(self.abort(&[message.as_slice()]));
                }
                if self.blocks.last().is_some_and(|b| b.masked()) {
                    self.blocks.push(Block::IfSkip);
                    return Some(Step::Next);
                }
                match self.evaluate(parsed, ".if", 76) {
                    Ok(true) => self.blocks.push(Block::IfTake),
                    Ok(false) => self.blocks.push(Block::IfDrop),
                    Err(step) => return Some(step),
                }
                Step::Next
            }
            b".elif" => {
                let Some(&block) = self.blocks.last() else {
                    return Some(self.abort(&[b": lone '.elif' with no matching '.if'."]));
                };
                let next = match block {
                    Block::ElseTake | Block::ElseDrop => {
                        return Some(self.abort(&[b": '.elif' after '.else' is not permitted."]));
                    }
                    Block::IfTake | Block::IfSkip | Block::ElifTake | Block::ElifSkip => {
                        Block::ElifSkip
                    }
                    Block::IfDrop | Block::ElifDrop => match self.evaluate(parsed, ".elif", 74) {
                        Ok(true) => Block::ElifTake,
                        Ok(false) => Block::ElifDrop,
                        Err(step) => return Some(step),
                    },
                };
                self.blocks.pop();
                self.blocks.push(next);
                Step::Next
            }
            b".else" | b".endif" => {
                let extra = statement.arg(1);
                if !extra.is_empty() {
                    self.fail(&[
                        b": Unexpected argument '",
                        extra,
                        b"' for '",
                        keyword,
                        b"'.",
                    ]);
                    self.errors |= ErrorCode::ABORT;
                    return Some(Step::Break);
                }
                let Some(block) = self.blocks.pop() else {
                    let message = cat(&[b": lone '", keyword, b"' with no matching '.if'."]);
                    let step = self.abort(&[&message]);
                    return Some(if keyword == b".else" {
                        step
                    } else {
                        Step::Break
                    });
                };
                if keyword == b".else" {
                    let next = match block {
                        Block::ElseTake | Block::ElseDrop => {
                            self.blocks.push(block);
                            return Some(
                                self.abort(&[b": '.else' after '.else' is not permitted."]),
                            );
                        }
                        Block::IfDrop | Block::ElifDrop => Block::ElseTake,
                        _ => Block::ElseDrop,
                    };
                    self.blocks.push(next);
                }
                Step::Next
            }
            _ => return None,
        })
    }

    /// Evaluates the condition made of all words after the first.
    fn evaluate(&mut self, parsed: &Parsed, keyword: &str, width: usize) -> Result<bool, Step> {
        let end = parsed.out_len.saturating_sub(1);
        let start = match parsed.starts.get(1) {
            Some(&start) if parsed.count > 1 => start,
            _ => end,
        };
        let text = self.out.get(start..end).unwrap_or_default();
        let mut text: Vec<u8> = text
            .iter()
            .map(|&c| if c == 0 { b' ' } else { c })
            .collect();
        cond::evaluate(&text, self.context.env, self.context.facts).map_err(|error| {
            let column = lexer::sanitize_for_printing(&mut text, error.at, width);
            let found = msg!(
                " in '{}' at position {}:\n  {} ",
                keyword,
                error.at + 1,
                keyword
            );
            let caret = format!("\n  {:>w$}", "^", w = column + keyword.len() + 2);
            self.abort(&[
                b": ",
                &error.message,
                found.as_slice(),
                c_str(&text),
                caret.as_bytes(),
            ])
        })
    }

    /// `.alert`, `.warning`, `.notice` and `.diag`.
    fn directive(&mut self, statement: &Statement) -> Step {
        let (keyword, text) = (statement.arg(0), statement.arg(1));
        if !matches!(keyword, b".alert" | b".warning" | b".notice" | b".diag") {
            self.fail(&[b": unknown directive '", keyword, b"'."]);
            self.fatal += 1;
            return Step::Break;
        }
        let extra = statement.arg(2);
        if !extra.is_empty() {
            self.fail(&[
                b": Unexpected argument '",
                extra,
                b"' for '",
                keyword,
                b"'. Use quotes if the message should contain spaces.",
            ]);
            return Step::Next;
        }
        let message = self.context.located(&[b": '", text, b"'."]);
        match keyword {
            b".alert" => {
                self.context.diag.alert(message);
                self.errors |= ErrorCode::ALERT_FATAL | ErrorCode::ABORT;
                return Step::Abort;
            }
            b".warning" => {
                self.context.diag.warning(message);
                self.errors |= ErrorCode::WARN;
            }
            b".notice" => self.context.diag.notice(message),
            _ => self.context.diag.diag_warning(message),
        }
        Step::Next
    }

    fn empty_argument(&mut self, line: &mut Vec<u8>, indent: usize, parsed: &Parsed, empty: usize) {
        let (at, suggest) = match parsed.error_at {
            Some(at) => {
                let c = line.get(at).copied().unwrap_or(0);
                (at, c.is_ascii_alphanumeric() || c == b'_')
            }
            None => {
                let at = parsed.starts.get(empty).copied().unwrap_or(0);
                (if at >= c_str(line).len() { 0 } else { at }, false)
            }
        };
        let column = lexer::sanitize_for_printing(line, at, 80);
        let found = msg!(
            ": argument number {} at position {} is empty and marks the end of the argument \
             list:\n  ",
            empty,
            indent + at + 1
        );
        let mut tail = format!("\n  {:>w$}", "^", w = column + 1);
        if !std::mem::replace(&mut self.context.state.explained_empty_argument, true) {
            tail.push_str(
                "\nAborting to prevent all subsequent arguments from being silently ignored. If \
                 this is caused by an environment variable expansion, please have a look at \
                 section 2.3 of the configuration manual to find solutions to address this.",
            );
        }
        self.fail(&[found.as_slice(), c_str(line), tail.as_bytes()]);
        self.fatal += 1;

        if suggest {
            // C reads the name from the line as rewritten for printing.
            let word: Vec<u8> = line
                .iter()
                .skip(at)
                .take_while(|&&c| c.is_ascii_alphanumeric() || c == b'_')
                .copied()
                .collect();
            if !word.is_empty()
                && let Some(name) = similar_variable(&word, self.context.env)
            {
                let message = cat(&[b"Hint: maybe you meant ", name, b" instead ?"]);
                self.context.diag.notice(message);
            }
        }
    }

    fn dispatch(&mut self, statement: &Statement) -> Step {
        let keyword = statement.arg(0);
        let opened = self
            .sections()
            .iter()
            .find(|s| s.name.as_bytes() == keyword);
        if let Some(section) = opened {
            self.previous = self.section.replace(section);
            let name = match statement.arg(1) {
                [] => keyword,
                name => name,
            };
            self.context.state.section_name = Some(name.to_vec());
            self.context.state.section_lost = false;
            if section.name != "global" {
                *self.non_global_section_seen = true;
            } else if *self.non_global_section_seen {
                let message = self
                    .context
                    .located(&[b" : global section detected after a \
                    non-global one, the prevalence of their statements is unspecified"]);
                self.context.diag.diag_warning(message);
            }
        }
        if let Some(previous) = self.previous.take()
            && !self.context.discovery
            && !self.end_section(previous)
        {
            return Step::Abort;
        }

        let Some(section) = self.section else {
            // Unknown section names are left for the full pass.
            if !self.context.discovery {
                self.fail(&[b": unknown keyword '", keyword, b"' out of section."]);
                self.fatal += 1;
            }
            return Step::Next;
        };
        if self.context.discovery && !matches!(section.name, "global" | "program") {
            return Step::Next;
        }
        self.context.after_other_section = *self.non_global_section_seen;
        let status = (section.parse)(&mut self.context, statement);
        self.errors |= status;
        self.fatal += u32::from(status.contains(ErrorCode::FATAL));
        if self.errors.contains(ErrorCode::ABORT) {
            Step::Abort
        } else {
            Step::Next
        }
    }
}

/// The variable whose name looks most like `word`.
fn similar_variable<'e>(word: &[u8], env: &'e Environment) -> Option<&'e [u8]> {
    hap_core::fingerprint::best_match(word, env.names())
}

/// Whether the runtime answers `keyword`, one of `ssl_*_session_key` and
/// `ssl_*_unique_id`, for the connections which the proxy `name` can ask
/// about: those of its own lines, or of all lines if it has none. The session
/// key is not had where TLS 1.3 is allowed, the unique id not over QUIC.
fn answers_secrets(proxies: &[Proxy], name: &[u8], keyword: &str) -> bool {
    let own: Vec<&Proxy> = proxies.iter().filter(|p| p.name == name).collect();
    let all: Vec<&Proxy> = proxies.iter().collect();
    let key = keyword.ends_with("session_key");
    if keyword.starts_with("ssl_bc") {
        let tls = |p: &&Proxy| p.servers.iter().any(|s| s.settings.ssl.enabled == 1);
        let from = if own.iter().any(tls) { own } else { all };
        from.iter().flat_map(|p| p.servers.iter()).all(|s| {
            s.settings.ssl.enabled != 1
                || if key {
                    !s.settings.ssl.versions.served().1
                } else {
                    !s.settings.quic
                }
        })
    } else {
        let tls = |p: &&Proxy| p.binds.iter().any(|b| b.tls.enabled);
        let from = if own.iter().any(tls) { own } else { all };
        from.iter().flat_map(|p| &p.binds).all(|b| {
            let entries = b.tls.instances.iter().map(|i| i.entry.settings.as_deref());
            let tls13 = || {
                std::iter::once(None)
                    .chain(entries.clone())
                    .any(|entry| b.tls_versions(entry).1)
            };
            !b.tls.enabled || if key { !tls13() } else { !b.quic_transport }
        })
    }
}
