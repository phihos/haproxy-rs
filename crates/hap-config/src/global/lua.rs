//! `tune.lua.*`: the limits and switches of the Lua interpreter.

use hap_core::msg;
use std::collections::HashSet;
use std::ffi::OsStr;
use std::net::Ipv4Addr;
use std::os::unix::ffi::OsStrExt;
use std::sync::Arc;

use hap_core::number::strtol;
use hap_core::units::TimeError;
use hap_lua::api::{CertificateUpdate, Host, LoadError, PatternError, PatternOp, Settings, States};
use hap_sample::SmpType;
use hap_sample::pattern::{
    File, IndexKind, Map, Match, MatchFlags, Parser, PatternStore, Usage, lookup_name,
};

use super::internals::switch;
use super::lua_world::{MadeTasks, Parsed};
use super::ssl::TlsDefaults;
use super::tune::time;
use super::{Global, KeywordError, KeywordResult, System, alert, too_many};
use crate::certificates::{self, Files};
use crate::diag::{Diagnostics, Held};
use crate::env::Environment;
use crate::parse::{Context, Statement};
use crate::proxy::Proxy;
use hap_tls::store::{Store, check_certificate};

/// `tune.lua.log.stderr`
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum LuaStderr {
    On,
    /// Only if no logger takes the message.
    #[default]
    Auto,
    Off,
}

/// `tune.lua.bool-sample-conversion`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LuaBoolConversion {
    Normal,
    /// Booleans become integers, as before 3.1.
    Pre31Bug,
}

/// The standard libraries `tune.lua.openlibs` can choose from, in the order of
/// their bits; `base` and `coroutine` are always there.
pub const LUA_LIBRARIES: [&str; 8] = [
    "table", "io", "os", "string", "math", "utf8", "package", "debug",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LuaTune {
    /// CPU time of one run without yielding; 0 is no limit.
    pub burst_timeout_ms: u32,
    /// CPU time of a stream's coroutine; 0 is no limit.
    pub session_timeout_ms: u32,
    /// The same for tasks.
    pub task_timeout_ms: u32,
    /// The same for applets.
    pub service_timeout_ms: u32,
    /// Instructions between two forced yields; 0 chooses.
    pub forced_yield: u32,
    /// Bytes; 0 is no limit.
    pub max_memory: u64,
    pub log_to_loggers: bool,
    pub log_to_stderr: LuaStderr,
    pub bool_conversion: Option<LuaBoolConversion>,
    /// One bit for each of [`LUA_LIBRARIES`].
    pub libraries: u8,
    /// What `ssl-default-server-*` said when the first script was met: the TLS settings of the server which
    /// `Socket:connect_ssl` connects with (`hlua_init`).
    pub socket_ssl: Option<TlsDefaults>,
}

impl Default for LuaTune {
    fn default() -> Self {
        Self {
            burst_timeout_ms: 1000,
            session_timeout_ms: 4000,
            task_timeout_ms: 0,
            service_timeout_ms: 4000,
            forced_yield: 0,
            max_memory: 0,
            log_to_loggers: true,
            log_to_stderr: LuaStderr::default(),
            bool_conversion: None,
            libraries: u8::MAX,
            socket_ssl: None,
        }
    }
}

impl LuaTune {
    /// What the states take of these.
    pub fn settings(&self) -> Settings {
        Settings {
            libraries: self.libraries,
            bool_as_integer: self.bool_conversion != Some(LuaBoolConversion::Normal),
            forced_yield: self.forced_yield,
            burst_ms: self.burst_timeout_ms,
            session_ms: self.session_timeout_ms,
            service_ms: self.service_timeout_ms,
            task_ms: self.task_timeout_ms,
            max_memory: self.max_memory,
        }
    }
}

/// `core.add_acl` and its siblings on the pattern file a rule names (`pat_ref_lookup`), among those loaded.
pub fn change_pattern(
    files: &[Arc<File>],
    op: PatternOp,
    name: &[u8],
    key: &[u8],
    value: &[u8],
    buffer_size: usize,
) -> Result<(), PatternError> {
    let path = match name {
        [b'f', b'i', b'l', b'e', b'@', path @ ..] | [b'o', b'p', b't', b'@', path @ ..]
            if !path.is_empty() =>
        {
            path
        }
        _ => name,
    };
    let file = files
        .iter()
        .find(|file| !path.is_empty() && file.name == path)
        .ok_or(PatternError::Unknown)?;
    // Names are not looked up while serving.
    let resolve = |_: &[u8]| -> Option<Ipv4Addr> { None };
    let parser = Parser {
        bufsize: buffer_size,
        resolve: &resolve,
    };
    // A value the matching method cannot read is dropped without a word.
    match op {
        PatternOp::DelAcl | PatternOp::DelMap => {
            file.delete_key(key);
        }
        PatternOp::AddAcl => {
            let _ = file.add_new(key, parser);
        }
        PatternOp::SetMap => {
            let _ = file.set_key(key, value, parser);
        }
    }
    Ok(())
}

/// What `CertCache.set` works on in the body of a script.
struct Certificates<'a> {
    store: &'a mut Store,
    /// For the pass phrase command.
    env: Environment,
    /// Those `bind` lines have been read with.
    bound: HashSet<&'a [u8]>,
    /// Those a script has replaced.
    replaced: Vec<Vec<u8>>,
    /// Set by the first that succeeds.
    locked: bool,
}

impl Certificates<'_> {
    /// `hlua_ckch_set()` while there is nothing to make anew but what a
    /// `bind` line must have.
    fn set(
        &mut self,
        system: &dyn System,
        diag: &mut Diagnostics,
        update: &CertificateUpdate,
    ) -> Result<(), Vec<u8>> {
        if self.locked {
            return Err(b"CertCache already under lock".to_vec());
        }
        let Some(path) = &update.filename else {
            return Err(b"No filename specified!".to_vec());
        };
        let Some(mut parts) = self.store.parts(path) else {
            return Err(
                b"Can't replace a certificate which is not referenced by the configuration!"
                    .to_vec(),
            );
        };
        let mut reports = Vec::new();
        let env = Files {
            system,
            ca_dir: certificates::CA_DIR,
            env: &self.env,
        };
        let loaded = self
            .store
            .load_fields(&env, path, &update.fields, &mut parts, &mut reports);
        for report in &reports {
            diag.warning(certificates::message(&report.message));
        }
        loaded?;
        if self.bound.contains(path.as_slice()) {
            let Some(data) = parts.complete() else {
                let what: &[u8] = if parts.key.is_none() {
                    b"SSL private key"
                } else {
                    b"SSL certificate"
                };
                return Err([
                    b"unable to load ",
                    what,
                    b" into SSL Context '",
                    path,
                    b"': passed a null parameter.\n",
                ]
                .concat());
            };
            check_certificate(&data, path, self.store.options.security_level)?;
        }
        self.store.replace(path, parts);
        self.replaced.push(path.clone());
        self.locked = true;
        Ok(())
    }
}

/// What scripts ask for while the configuration is read and until the threads start.
pub struct Loader<'a> {
    diag: &'a mut Diagnostics,
    system: &'a dyn System,
    tune: &'a LuaTune,
    /// Whether a `log` line of `global` has been read.
    has_loggers: bool,
    debug: bool,
    buffer_size: usize,
    /// The pattern files loaded so far, which `Map.new` adds to.
    patterns: &'a mut PatternStore,
    /// The certificates, while the configuration is read.
    certificates: Option<Certificates<'a>>,
}

impl<'a> Loader<'a> {
    pub fn new(
        diag: &'a mut Diagnostics,
        system: &'a dyn System,
        global: &'a Global,
        patterns: &'a mut PatternStore,
    ) -> Loader<'a> {
        Loader {
            certificates: None,
            patterns,
            diag,
            system,
            tune: &global.lua,
            has_loggers: !global.loggers.is_empty(),
            debug: global.startup.debug,
            buffer_size: global.tune.bufsize as usize,
        }
    }
}

impl Loader<'_> {
    /// Takes what the diagnostics have kept while they were held, so that what is said from now on comes first.
    pub fn take_output(&mut self) -> Held {
        self.diag.take_held()
    }

    pub fn say_output(&mut self, output: Held) {
        self.diag.say_held(output);
    }

    /// The lines logged for the loggers since this was last asked.
    pub fn take_held(&mut self) -> Vec<(u8, Vec<u8>)> {
        std::mem::take(&mut self.diag.held_logs)
    }
}

impl Host for Loader<'_> {
    fn set_certificate(&mut self, update: &CertificateUpdate) -> Result<(), Vec<u8>> {
        match &mut self.certificates {
            Some(certificates) => certificates.set(self.system, self.diag, update),
            None => Err(
                b"CertCache.set at this point is not served yet by this implementation".to_vec(),
            ),
        }
    }

    fn pattern_file(&mut self, name: &[u8]) -> Option<Arc<File>> {
        lookup_name(self.patterns.files(), name).cloned()
    }

    fn bufsize(&mut self) -> usize {
        self.buffer_size
    }

    fn pattern(
        &mut self,
        op: PatternOp,
        file: &[u8],
        key: &[u8],
        value: &[u8],
    ) -> Result<(), PatternError> {
        change_pattern(
            self.patterns.files(),
            op,
            file,
            key,
            value,
            self.buffer_size,
        )
    }

    fn load_map(
        &mut self,
        name: &[u8],
        method: Match,
        (script, line): (&str, u32),
    ) -> Result<Arc<Map>, Vec<u8>> {
        let system = self.system;
        let read = |path: &[u8]| system.read_file(OsStr::from_bytes(path).as_ref());
        let file = self.patterns.load(name, true, &read)?;
        let usage = Usage {
            map: true,
            acl: false,
        };
        file.used_by(usage, name, script.as_bytes(), line);
        let resolve = |_: &[u8]| -> Option<Ipv4Addr> { None };
        let parser = Parser {
            bufsize: self.buffer_size,
            resolve: &resolve,
        };
        let kind = IndexKind {
            method,
            flags: MatchFlags {
                ignore_case: false,
                no_dns: true,
                ..MatchFlags::default()
            },
            values: Some(SmpType::Str),
        };
        let index = file
            .index(kind, parser)
            .map_err(|e| msg!("{} at line {} of file '{}'", e.message, e.line, name))?;
        Ok(Arc::new(Map { file, index }))
    }

    fn log(&mut self, _: bool, level: u8, message: &[u8]) {
        if self.tune.log_to_loggers && self.has_loggers {
            let line = cut_line(message, self.buffer_size);
            self.diag.held_logs.push((level, line.to_vec()));
        }
        if let Some(line) = stderr_line(
            self.tune,
            self.has_loggers,
            self.debug,
            level,
            message,
            self.buffer_size,
        ) {
            let line = line.stamped(&self.system.log_stamp());
            self.diag.print_err(line);
        }
    }

    fn warning(&mut self, message: &[u8]) {
        self.diag.warning(message);
    }

    fn now(&mut self) -> (i64, u32) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        (now.as_secs() as i64, now.subsec_micros())
    }
}

/// A line of `hlua_sendlog` for standard error, without its time stamp.
pub struct StderrLine {
    level: u8,
    message: Vec<u8>,
}

impl StderrLine {
    /// `[info] 357/201212 (pid) : message`; `stamp` is the middle part.
    pub fn stamped(&self, stamp: &str) -> Vec<u8> {
        const LEVELS: [&str; 8] = [
            "emerg", "alert", "crit", "err", "warning", "notice", "info", "debug",
        ];
        let level = LEVELS[usize::from(self.level.min(7))];
        let head = msg!("[{}] {} : ", level, stamp);
        [head.as_slice(), &self.message, b"\n"].concat()
    }
}

/// The message as `hlua_sendlog` cuts it to the size of a buffer.
pub fn cut_line(message: &[u8], buffer_size: usize) -> Vec<u8> {
    let mut line = message.to_vec();
    if line.len() >= buffer_size {
        line.truncate(buffer_size - 1);
        let at = line.len().saturating_sub(4);
        line.truncate(at);
        line.extend_from_slice(b" ...");
    }
    line
}

/// Whether `hlua_sendlog` writes a message to standard error too: `has_loggers` is about those of the proxy, or
/// of `global` outside of one.
pub fn stderr_line(
    tune: &LuaTune,
    has_loggers: bool,
    debug: bool,
    level: u8,
    message: &[u8],
    buffer_size: usize,
) -> Option<StderrLine> {
    let wanted = match tune.log_to_stderr {
        LuaStderr::On => true,
        LuaStderr::Auto => !(tune.log_to_loggers && has_loggers),
        LuaStderr::Off => false,
    };
    (wanted && (level != 7 || debug)).then(|| StderrLine {
        level,
        message: cut_line(message, buffer_size),
    })
}

/// `hlua_init()`: the states exist from the first Lua line on.
fn states<'a>(context: &'a mut Context) -> Result<&'a mut States, KeywordError> {
    context.system.lua_environment(context.env);
    let settings = context.global.lua.settings();
    let states = match context.lua.take() {
        Some(mut states) => {
            states.set_settings(settings);
            states
        }
        None => {
            context.global.lua.socket_ssl = Some(context.global.ssl.server.clone());
            States::new(settings, context.system.lua_platform())
                .map_err(|e| alert(&[e.message()]))?
        }
    };
    Ok(context.lua.insert(states))
}

/// Says once, before the first script, that the conversion of booleans should be chosen.
fn warn_about_booleans(context: &mut Context) {
    let loaded = context.lua.as_ref().is_some_and(States::loaded);
    if !loaded && context.global.lua.bool_conversion.is_none() {
        context.diag.warning(
            "hlua: please set \"tune.lua.bool-sample-conversion\" tunable to either \"normal\" or \
             \"pre-3.1-bug\" explicitly to avoid ambiguities. This must be set before any \"lua-load\" or \
             \"lua-load-per-thread\" directive. Defaulting to \"pre-3.1-bug\".",
        );
    }
}

fn run_script(context: &mut Context, words: &[Vec<u8>], per_thread: bool) -> KeywordResult {
    warn_about_booleans(context);
    states(context)?;
    let Some(states) = context.lua.as_mut() else {
        return Ok(());
    };
    let worker_id = context.env.get(b"HAPROXY_WORKER_ID").unwrap_or_default();
    let warnings = context.diag.warnings();
    // Three for each name server and one for a `ring` with servers.
    let resolvers = context.sections.resolvers.list.iter();
    let nameservers: usize = resolvers.map(|r| r.nameservers.len()).sum();
    let rings = context.sections.rings.list.iter();
    let rings = rings.filter(|r| !r.proxy.servers.is_empty()).count();
    let woken = states.queued_tasks() + rings;
    let made = MadeTasks {
        others: woken + 3 * nameservers,
        woken,
    };
    let (list, global) = (&context.proxies.list, &*context.global);
    let (world, changes) = Parsed::of(list, global, worker_id, warnings, made);
    states.set_world(world);
    let mut store = std::mem::take(&mut context.global.tls.store);
    let mut loader = Loader::new(
        context.diag,
        context.system,
        context.global,
        &mut context.proxies.sample.patterns,
    );
    let binds = context.proxies.list.iter().flat_map(|proxy| &proxy.binds);
    let bound = binds.flat_map(|bind| &bind.tls.instances);
    loader.certificates = Some(Certificates {
        store: &mut store,
        env: context.env.clone(),
        bound: bound.map(|i| i.entry.path.as_slice()).collect(),
        replaced: Vec::new(),
        locked: context.global.tls.locked,
    });
    let loaded = if per_thread {
        states.load_per_thread(words, &mut loader)
    } else {
        states.load(words, &mut loader)
    };
    let done = loader.certificates.take();
    let done = done.map(|c| (c.replaced, c.locked));
    drop(loader);
    context.global.tls.store = store;
    let (replaced, locked) = done.unwrap_or_default();
    context.global.tls.locked |= locked;
    let (proxies, store) = (&mut context.proxies.list, &context.global.tls.store);
    let unsignable = take_replaced(proxies, store, &replaced);
    changes.apply(context.proxies);
    context.proxies.sample.keywords = Arc::new(states.keywords().clone());
    let names = states.filter_names();
    context.proxies.sample.lua_filters = names
        .into_iter()
        .filter_map(|name| {
            let info = states.filter(&name)?;
            Some((name, info))
        })
        .collect();
    loaded.map_err(|LoadError::Message(message)| alert(&[&message]))?;
    if unsignable {
        context.not_served(b"bind crt with a key that rustls cannot sign with");
    }
    Ok(())
}

/// Gives the `bind` lines read so far what a script has put in place of
/// their certificates. Says whether one of them now has a key no handshake
/// could be signed with.
fn take_replaced(proxies: &mut [Proxy], store: &Store, replaced: &[Vec<u8>]) -> bool {
    let mut unsignable = false;
    if replaced.is_empty() {
        return unsignable;
    }
    let binds = proxies.iter_mut().flat_map(|p| &mut p.binds);
    for instance in binds.flat_map(|bind| &mut bind.tls.instances) {
        if replaced.contains(&instance.entry.path) {
            let data = store.certificate(&instance.entry.path).cloned();
            unsignable |= data.as_ref().is_some_and(|d| !d.key.can_sign());
            Arc::make_mut(&mut instance.entry).certificate = data;
        }
    }
    unsignable
}

fn words(statement: &Statement) -> Vec<Vec<u8>> {
    statement.args_from(1).map(<[u8]>::to_vec).collect()
}

/// `lua-load <file> [args...]`
pub(super) fn load(context: &mut Context, statement: &Statement) -> KeywordResult {
    if statement.arg(1).is_empty() {
        return Err(alert(&[
            b"'",
            statement.arg(0),
            b"' expects a file name as parameter.",
        ]));
    }
    run_script(context, &words(statement), false)
}

/// `lua-load-per-thread <file> [args...]`
pub(super) fn load_per_thread(context: &mut Context, statement: &Statement) -> KeywordResult {
    if statement.arg(1).is_empty() {
        return Err(alert(&[
            b"'",
            statement.arg(0),
            b"' expects a file as parameter.",
        ]));
    }
    let mut words = words(statement);
    // The other threads load the file later, from wherever the process is then.
    if words[0].first() != Some(&b'/') {
        let Ok(directory) = context.system.current_dir() else {
            return Err(alert(&[b"failed to retrieve cur path"]));
        };
        words[0] = [directory.as_os_str().as_encoded_bytes(), b"/", &words[0]].concat();
    }
    run_script(context, &words, true)
}

/// `lua-prepend-path <path> [path|cpath]`
pub(super) fn prepend_path(context: &mut Context, statement: &Statement) -> KeywordResult {
    states(context)?;
    too_many(statement, 2)?;
    let (keyword, path) = (statement.arg(0), statement.arg(1));
    if path.is_empty() {
        return Err(alert(&[
            b"'",
            keyword,
            b"' expects to receive a <path> as argument",
        ]));
    }
    let kind = match statement.arg(2) {
        b"" | b"path" => "path",
        b"cpath" => "cpath",
        _ => {
            return Err(alert(&[
                b"'",
                keyword,
                b"' expects <type> to either be 'path' or 'cpath'",
            ]));
        }
    };
    let Some(states) = context.lua.as_mut() else {
        return Ok(());
    };
    if let Err(message) = states.prepend_path(kind, path) {
        // C ends the process at once.
        context
            .diag
            .print_err([b"lua-prepend-path: ", &message[..], b".\n"].concat());
        context.system.exit(1);
    }
    Ok(())
}

/// The four timeouts. C: hlua_read_timeout: further words are ignored.
pub(super) fn timeout(context: &mut Context, statement: &Statement) -> KeywordResult {
    let (keyword, value) = (statement.arg(0), statement.arg(1));
    let millis = time(context, value).map_err(|error| {
        let (kind, limit) = match error {
            TimeError::Overflow => ("overflow", "maximum value is 2147483647 ms or ~24.8 days"),
            TimeError::Underflow => ("underflow", "minimum non-null value is 1 ms"),
            TimeError::Invalid(_) => return alert(&[keyword, b": invalid timeout"]),
        };
        alert(&[
            &msg!("timer {} in argument <", kind),
            value,
            b"> to <",
            keyword,
            &msg!("> ({})", limit),
        ])
    })?;
    let lua = &mut context.global.lua;
    match keyword {
        b"tune.lua.session-timeout" => lua.session_timeout_ms = millis,
        b"tune.lua.task-timeout" => lua.task_timeout_ms = millis,
        b"tune.lua.service-timeout" => lua.service_timeout_ms = millis,
        _ => lua.burst_timeout_ms = millis,
    }
    Ok(())
}

/// `strtoll()` which must consume the whole word; the offset of what is left
/// otherwise. An empty word is 0.
fn integer(text: &[u8]) -> (i64, Option<usize>) {
    let (value, used) = strtol(text, 10);
    (value, (used != text.len()).then_some(used))
}

pub(super) fn forced_yield(context: &mut Context, statement: &Statement) -> KeywordResult {
    let (number, left) = integer(statement.arg(1));
    context.global.lua.forced_yield = number as u32;
    match left {
        None => Ok(()),
        Some(_) => Err(alert(&[statement.arg(0), b": invalid number"])),
    }
}

pub(super) fn max_memory(context: &mut Context, statement: &Statement) -> KeywordResult {
    let (keyword, value) = (statement.arg(0), statement.arg(1));
    if value.is_empty() {
        return Err(alert(&[
            b"'",
            keyword,
            b"' expects an integer argument (Lua memory size in MB).",
        ]));
    }
    let (megabytes, left) = integer(value);
    context.global.lua.max_memory = megabytes.wrapping_mul(1024 * 1024) as u64;
    match left {
        None => Ok(()),
        Some(at) => Err(alert(&[
            keyword,
            b": invalid number ",
            value,
            b" (error at '",
            &value[at..=at],
            b"')",
        ])),
    }
}

fn expects_either(statement: &Statement, choices: &str) -> KeywordError {
    alert(&[
        b"'",
        statement.arg(0),
        b"' expects either ",
        choices.as_bytes(),
        b" but got '",
        statement.arg(1),
        b"'.",
    ])
}

pub(super) fn log_loggers(context: &mut Context, statement: &Statement) -> KeywordResult {
    context.global.lua.log_to_loggers = switch(statement, true)?;
    Ok(())
}

pub(super) fn log_stderr(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    context.global.lua.log_to_stderr = match statement.arg(1) {
        b"on" => LuaStderr::On,
        b"auto" => LuaStderr::Auto,
        b"off" => LuaStderr::Off,
        _ => return Err(expects_either(statement, "'on', 'auto', or 'off'")),
    };
    Ok(())
}

pub(super) fn bool_conversion(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let conversion = match statement.arg(1) {
        b"normal" => LuaBoolConversion::Normal,
        b"pre-3.1-bug" => LuaBoolConversion::Pre31Bug,
        _ => return Err(expects_either(statement, "'normal' or 'pre-3.1-bug'")),
    };
    if context.lua.as_ref().is_some_and(States::loaded) {
        context.warning(&[
            b" : ignored as some Lua was loaded already. \"tune.lua.bool-sample-conversion\" must be set before \
              any \"lua-load\" or \"lua-load-per-thread\" directive for it to be considered.",
        ]);
    } else {
        context.global.lua.bool_conversion = Some(conversion);
    }
    Ok(())
}

pub(super) fn openlibs(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let (keyword, value) = (statement.arg(0), statement.arg(1));
    if value.is_empty() {
        return Err(alert(&[
            b"'",
            keyword,
            b"' expects 'all', 'none', or a comma-separated list of libraries: ",
            LUA_LIBRARIES.join(",").as_bytes(),
        ]));
    }
    if context.lua.as_ref().is_some_and(States::loaded) {
        return Err(alert(&[
            b"'",
            keyword,
            b"' must be set before any \"lua-load\" or \"lua-load-per-thread\" directive.",
        ]));
    }
    let mut libraries = 0u8;
    let mut none = false;
    for word in value.split(|&c| c == b',').filter(|word| !word.is_empty()) {
        match word {
            // It replaces what was named before, rather than adding to it.
            b"all" => libraries = u8::MAX,
            b"none" => none = true,
            _ => {
                let Some(at) = LUA_LIBRARIES.iter().position(|n| n.as_bytes() == word) else {
                    return Err(alert(&[
                        b"'",
                        keyword,
                        b"': unknown library '",
                        word,
                        b"', expected one of: all,none,",
                        LUA_LIBRARIES.join(",").as_bytes(),
                    ]));
                };
                libraries |= 1 << at;
            }
        }
    }
    if none && libraries != 0 {
        return Err(alert(&[
            b"'",
            keyword,
            b"': 'none' cannot be combined with other libraries.",
        ]));
    }
    if libraries != u8::MAX && context.lua.is_some() {
        return Err(alert(&[
            b"'",
            keyword,
            b"' must appear before any 'lua-load', 'lua-load-per-thread' or 'lua-prepend-path' directive",
        ]));
    }
    context.global.lua.libraries = libraries;
    Ok(())
}
