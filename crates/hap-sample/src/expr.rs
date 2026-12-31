//! Sample expressions: a fetch and its converters.
//! C: sample.c: sample_parse_expr, sample_parse_expr_cnv, sample_process

use crate::acl::AclSet;
use crate::args::{self, Arg, ArgType, Spec};
use crate::context::Context;
use crate::late::Late;
use crate::pattern::{Parser, PatternStore, Reader, Resolver};
use crate::registry::{Conv, Fetch, Keywords, LUA_PREFIX};
use crate::sample::{Cast, Sample, SmpType};
use crate::vars::{VarDesc, VarLimits, Vars};
use hap_core::msg;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock};

pub use crate::late::BadRegex;

/// C's `BUFSIZE`.
const BUILT_IN_BUFSIZE: usize = 16384;

/// Where arguments are used (`ARGC_*`), which late error messages name.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ArgContext {
    #[default]
    Acl,
    Stk,
    Trk,
    Log,
    LogSd,
    Hrq,
    Hrs,
    Uif,
    Rdr,
    Cap,
    Srv,
    Spoe,
    Ubk,
    Usrv,
    Herr,
    Opt,
    Tco,
    Tse,
    Trq,
    Trs,
    Tck,
    Cfg,
    Cli,
    Otel,
}

impl ArgContext {
    pub(crate) fn place(self) -> &'static str {
        match self {
            ArgContext::Acl => "in",
            ArgContext::Stk => "in stick rule in",
            ArgContext::Trk => "in tracking rule in",
            ArgContext::Log => "in log-format string in",
            ArgContext::LogSd => "in log-format-sd string in",
            ArgContext::Hrq => "in http-request expression in",
            ArgContext::Hrs => "in http-response response in",
            ArgContext::Uif => "in unique-id-format string in",
            ArgContext::Rdr => "in redirect format string in",
            ArgContext::Cap => "in capture rule in",
            ArgContext::Srv => "in server directive in",
            ArgContext::Spoe => "in spoe-message directive in",
            ArgContext::Ubk => "in use_backend expression in",
            ArgContext::Usrv => "in use-server or balance expression in",
            ArgContext::Herr => "in http-error directive in",
            ArgContext::Opt => "in option directive in",
            ArgContext::Tco => "in tcp-request connection expression in",
            ArgContext::Tse => "in tcp-request session expression in",
            ArgContext::Trq => "in tcp-request content expression in",
            ArgContext::Trs => "in tcp-response content expression in",
            ArgContext::Tck => "in tcp-check expression in",
            ArgContext::Cfg => "in configuration expression in",
            ArgContext::Cli => "in CLI expression in",
            ArgContext::Otel => "in otel-scope directive in",
        }
    }
}

/// A warning for the configuration's diagnostics. `diag` ones are only shown in
/// diagnostic mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Warning {
    pub diag: bool,
    pub message: Vec<u8>,
}

/// The proxy whose line is parsed.
#[derive(Debug, Clone)]
pub struct Own {
    pub name: Vec<u8>,
    pub frontend: bool,
    pub backend: bool,
}

/// What a `jwt_*` converter knows of certificates while it is parsed, which
/// the caller keeps.
pub trait JwtCertificates {
    /// `jwt_tree_get_pkey()`
    fn key(&self, name: &[u8]) -> JwtKey;
    /// `jwt_tree_load_cert()`
    fn load(&mut self, name: &[u8]);
}

/// Whether there is a private key to decrypt with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JwtKey {
    /// No certificate and no public key has the name.
    Unknown,
    /// Known, without the key or without `jwt on`.
    Unavailable,
    Private,
}

/// Whether anything of the configuration can ask for `ssl_fc_unique_id`, which
/// every handshake would otherwise compute for nobody.
static UNIQUE_ID_ASKED: AtomicBool = AtomicBool::new(false);

/// Has handshakes keep what `ssl_fc_unique_id` answers with: for the fetch
/// where it is written, and for whoever can name it later (scripts).
pub fn ask_unique_id() {
    UNIQUE_ID_ASKED.store(true, Ordering::Relaxed);
}

/// Whether anything of the configuration can ask what `TCP_INFO` said of a
/// connection which is over, which would be asked of the system as each closes.
static TCP_INFO_ASKED: AtomicBool = AtomicBool::new(false);

/// [`ask_unique_id`] for `fc_rtt` and its siblings.
pub fn ask_tcp_info() {
    TCP_INFO_ASKED.store(true, Ordering::Relaxed);
}

/// Whether [`ask_tcp_info`] was called.
pub fn tcp_info_asked() -> bool {
    TCP_INFO_ASKED.load(Ordering::Relaxed)
}

/// Whether [`ask_unique_id`] was called.
pub fn unique_id_asked() -> bool {
    UNIQUE_ID_ASKED.load(Ordering::Relaxed)
}

/// What parsing needs to know and what it leaves behind.
pub struct ParseEnv<'a> {
    pub file: Vec<u8>,
    pub line: u32,
    pub context: ArgContext,
    /// `expose-deprecated-directives`.
    pub deprecated_allowed: bool,
    /// The process serves already (C: no `MODE_STARTING`): a map is not
    /// read any more.
    pub running: bool,
    /// The certificates `jwt_*` converters name; none are known without.
    pub certificates: Option<&'a mut dyn JwtCertificates>,
    /// `tune.bufsize`.
    pub bufsize: usize,
    /// Looks up the names in address patterns.
    pub resolve: Resolver<'a>,
    /// Reads pattern and map files.
    pub read_file: Reader<'a>,
    pub warnings: Vec<Warning>,
    /// The arguments to resolve when everything is read, in C's order: names,
    /// and the regular expressions that did not compile.
    pub bad_regexes: Vec<BadRegex>,
    /// The proxy of the line, which an empty name means; `None` in a
    /// `defaults` section, where the proxy running the rule is meant.
    pub own: Option<Own>,
    pub patterns: PatternStore,
    /// The `proc` variables of the process, which a line that names one adds
    /// to as far as `var_limits` allows.
    pub vars: Vars,
    pub var_limits: VarLimits,
    /// Where they are declared instead once the process serves; false when there is no room.
    pub process: Option<&'a mut dyn FnMut(&VarDesc) -> bool>,
    /// The ACLs of the current proxy.
    pub acls: AclSet,
    /// What is used that the runtime cannot answer yet.
    pub unanswered: Vec<&'static str>,
    /// The fetches in use of which the runtime can answer only some
    /// connections; the caller knows which ones there are.
    pub connection_secrets: Vec<&'static str>,
    /// The keywords scripts have registered so far.
    pub keywords_of_scripts: Arc<Keywords>,
    /// The sinks the `debug` converter names, with the line of each.
    pub sinks: Vec<(Vec<u8>, u32)>,
    /// What is parsed belongs to no proxy which could resolve a name or a
    /// regular expression later (C passes no argument list).
    pub no_late_arguments: bool,
    /// No proxy section has been read that `when(acl,...)` could look in
    /// (C: `curproxy` is NULL).
    pub no_proxy: bool,
    /// The keywords being parsed, for late messages.
    keywords: (&'static str, &'static str),
}

static NO_KEYWORDS: LazyLock<Arc<Keywords>> = LazyLock::new(Arc::default);

impl<'a> ParseEnv<'a> {
    /// An empty environment. All that touches the system is the caller's.
    /// How long a decoded argument or binary pattern may get (`make_arg_list`,
    /// `pat_parse_bin`): `tune.bufsize`
    /// once the process serves. Before, C's trash buffers still have the size
    /// built in, whatever the configuration says.
    fn argument_limit(&self) -> usize {
        if self.running {
            self.bufsize
        } else {
            BUILT_IN_BUFSIZE
        }
    }

    pub fn new(resolve: Resolver<'a>, read_file: Reader<'a>) -> ParseEnv<'a> {
        ParseEnv {
            file: Vec::new(),
            line: 0,
            context: ArgContext::default(),
            deprecated_allowed: false,
            running: false,
            certificates: None,
            bufsize: BUILT_IN_BUFSIZE,
            resolve,
            read_file,
            warnings: Vec::new(),
            bad_regexes: Vec::new(),
            own: None,
            patterns: PatternStore::default(),
            vars: Vars::default(),
            var_limits: VarLimits::default(),
            process: None,
            acls: AclSet::default(),
            unanswered: Vec::new(),
            connection_secrets: Vec::new(),
            // One for all of them: an environment is made for each call of a script.
            keywords_of_scripts: NO_KEYWORDS.clone(),
            sinks: Vec::new(),
            no_late_arguments: false,
            no_proxy: false,
            keywords: ("", ""),
        }
    }

    pub(crate) fn parser(&self) -> Parser<'a> {
        Parser {
            bufsize: self.argument_limit(),
            resolve: self.resolve,
        }
    }

    pub(crate) fn warn(&mut self, message: Vec<u8>) {
        self.warnings.push(Warning {
            diag: false,
            message,
        });
    }

    pub(crate) fn diag(&mut self, message: Vec<u8>) {
        self.warnings.push(Warning {
            diag: true,
            message,
        });
    }

    /// Records what using `keyword` asks of the runtime.
    pub(crate) fn note_use(&mut self, keyword: &str) {
        match keyword {
            "ssl_fc_unique_id" => ask_unique_id(),
            "bc_rtt" | "bc_rttvar" | "bc_unacked" | "bc_sacked" | "bc_lost" | "bc_retrans"
            | "bc_fackets" | "bc_reordering" | "fc_rtt" | "fc_rttvar" | "fc_unacked"
            | "fc_sacked" | "fc_lost" | "fc_retrans" | "fc_fackets" | "fc_reordering" => {
                ask_tcp_info();
            }
            _ => {}
        }
        self.connection_secrets.extend(
            [
                "ssl_bc_session_key",
                "ssl_bc_unique_id",
                "ssl_fc_session_key",
                "ssl_fc_unique_id",
            ]
            .into_iter()
            .filter(|&name| name == keyword),
        );
    }

    /// Names the keyword in the late messages of the arguments recorded since
    /// there were `from` of them (an ACL keyword instead of its fetch).
    pub(crate) fn rename_late(&mut self, from: usize, fetch: &'static str) {
        for late in self.bad_regexes.iter_mut().skip(from) {
            late.set_fetch(fetch);
        }
    }

    pub(crate) fn set_keywords(&mut self, fetch: &'static str, conv: &'static str) {
        self.keywords = (fetch, conv);
    }

    /// The first of `args` which would have to be resolved later, where that
    /// cannot be: its position and what C says.
    fn refused(&self, spec: Spec, args: &[Arg]) -> Option<(usize, Vec<u8>)> {
        if !self.no_late_arguments {
            return None;
        }
        let late =
            |kind: &ArgType| *kind == ArgType::Reg || (kind.is_name() && *kind != ArgType::Id);
        let (at, kind) = (0..args.len())
            .zip(spec.types)
            .find(|(_, kind)| late(kind))?;
        let message = msg!(
            "unresolved argument of type '{}' at position {} not allowed",
            kind.name(),
            at + 1
        );
        Some((at, message))
    }

    /// Compiles the regex argument `at`, or keeps the error for later.
    pub(crate) fn compile_regex(&mut self, args: &mut [Arg], at: usize, ignore_case: bool) {
        let Some(Arg::RegexSource(source)) = args.get(at) else {
            return;
        };
        let shown = source.clone();
        let compiled = if source.is_empty() {
            Err(None)
        } else {
            crate::regex::Regex::new(source, ignore_case).map_err(Some)
        };
        match compiled {
            Ok(r) => args[at] = Arg::Regex(std::sync::Arc::new(r)),
            Err(error) => self.late(
                at,
                Late::Regex {
                    source: shown,
                    error,
                },
            ),
        }
    }

    /// Remembers an argument of the keyword being parsed for later.
    fn late(&mut self, at: usize, what: Late) {
        self.bad_regexes.push(BadRegex::new(
            self.context,
            self.keywords,
            (self.file.clone(), self.line),
            at,
            what,
        ));
    }

    /// Writes the line's own proxy where a frontend, a backend or the backend
    /// of a server is left out. One which lacks that side keeps the empty
    /// name, for the late message. C: smp_resolve_args
    fn own_names(&self, spec: Spec, args: &mut [Arg]) {
        let Some(own) = &self.own else {
            return;
        };
        for (arg, &kind) in args.iter_mut().zip(spec.types) {
            let Arg::Str(name) = arg else {
                continue;
            };
            match kind {
                ArgType::Fe if name.is_empty() && own.frontend => name.clone_from(&own.name),
                ArgType::Be if name.is_empty() && own.backend => name.clone_from(&own.name),
                ArgType::Tab if name.is_empty() => name.clone_from(&own.name),
                ArgType::Srv if own.backend && !name.is_empty() && !name.contains(&b'/') => {
                    *name = [&own.name[..], b"/", name].concat();
                }
                _ => {}
            }
        }
    }

    /// Remembers the names among `args`, which are looked up when the
    /// configuration is complete.
    fn names(&mut self, spec: Spec, args: &[Arg]) {
        for (at, (arg, &kind)) in args.iter().zip(spec.types).enumerate() {
            if let Arg::Str(name) = arg
                && kind.is_name()
                && kind != ArgType::Id
            {
                self.late(
                    at,
                    Late::Name {
                        kind,
                        name: name.clone(),
                    },
                );
            }
        }
    }
}

/// `is_idchar()`: what keywords are made of.
pub fn is_keyword_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-' | b'+' | b':')
}

pub(crate) fn keyword_len(text: &[u8]) -> usize {
    text.iter().take_while(|&&c| is_keyword_char(c)).count()
}

#[derive(Debug, Clone)]
pub struct Converter {
    pub conv: &'static Conv,
    pub args: Vec<Arg>,
}

/// A parsed expression.
#[derive(Debug, Clone)]
pub struct Expr {
    pub fetch: &'static Fetch,
    pub args: Vec<Arg>,
    pub convs: Vec<Converter>,
}

impl std::fmt::Debug for Fetch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name)
    }
}

impl std::fmt::Debug for Conv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name)
    }
}

/// The words of a line and the one being parsed.
pub(crate) struct Words<'w, 'a> {
    pub words: &'w [&'a [u8]],
    pub index: usize,
    /// Converters may follow as further words (the old syntax).
    pub spaced: bool,
    /// Trailing text ends the expression instead of being an error.
    pub partial: bool,
}

impl Expr {
    /// Parses the expression starting at `words[*index]`. Further words that
    /// name converters belong to it; `*index` is left at the last one looked at
    /// as in C.
    pub fn parse(words: &[&[u8]], index: &mut usize, env: &mut ParseEnv) -> Result<Expr, Vec<u8>> {
        let mut w = Words {
            words,
            index: *index,
            spaced: true,
            partial: false,
        };
        let out = Expr::parse_words(&mut w, env);
        *index = w.index;
        out.map(|(e, _)| e)
    }

    /// Parses an expression at the start of `text` and returns how much of it
    /// was used.
    pub fn parse_prefix(text: &[u8], env: &mut ParseEnv) -> Result<(Expr, usize), Vec<u8>> {
        let words = [text];
        let mut w = Words {
            words: &words,
            index: 0,
            spaced: true,
            partial: true,
        };
        Expr::parse_words(&mut w, env)
    }

    fn parse_words(w: &mut Words<'_, '_>, env: &mut ParseEnv) -> Result<(Expr, usize), Vec<u8>> {
        let text = w.words.get(w.index).copied().unwrap_or_default();
        let len = keyword_len(text);
        if len == 0 {
            return Err("missing fetch method".into());
        }
        let name = &text[..len];
        let Some(fetch) = env.keywords_of_scripts.find_fetch(name) else {
            return Err(msg!("unknown fetch method '{}'", name));
        };
        let (args, end) =
            Expr::fetch_args(fetch, &text[len..], env).map_err(|e| e.message(name))?;
        let mut expr = Expr {
            fetch,
            args,
            convs: Vec::new(),
        };
        let end = expr.parse_converters(w, len + end, env)?;
        Ok((expr, end))
    }

    /// Parses and checks the arguments of a fetch.
    pub(crate) fn fetch_args(
        fetch: &'static Fetch,
        text: &[u8],
        env: &mut ParseEnv,
    ) -> Result<(Vec<Arg>, usize), FetchArgError> {
        env.note_use(fetch.name);
        env.set_keywords(fetch.name, "");
        let mut warnings = Vec::new();
        let parsed = args::parse(text, fetch.args, env.argument_limit(), &mut warnings);
        warnings.into_iter().for_each(|w| env.warn(w));
        let parsed = parsed.map_err(|mut e| {
            if let Some(late) = env.refused(fetch.args, &e.accepted) {
                return FetchArgError::Syntax(late.1);
            }
            env.own_names(fetch.args, &mut e.accepted);
            env.names(fetch.args, &e.accepted);
            FetchArgError::Syntax(e.message)
        })?;
        let mut list = parsed.args;
        if let Some(late) = env.refused(fetch.args, &list) {
            return Err(FetchArgError::Syntax(late.1));
        }
        env.own_names(fetch.args, &mut list);
        let queued = env.bad_regexes.len();
        env.names(fetch.args, &list);
        if parsed.allocated
            && let Some(check) = fetch.check
        {
            // C frees the list of a refused keyword, and with it what was
            // queued from it
            check(&mut list, env).map_err(|e| {
                env.bad_regexes.truncate(queued);
                FetchArgError::Check(e)
            })?;
        }
        Ok((list, parsed.end))
    }

    /// Parses the converters that follow the fetch, from offset `pos` of the
    /// current word (`sample_parse_expr_cnv`). Returns where it stopped.
    pub(crate) fn parse_converters(
        &mut self,
        w: &mut Words<'_, '_>,
        mut pos: usize,
        env: &mut ParseEnv,
    ) -> Result<usize, Vec<u8>> {
        let mut previous = self.fetch.output;
        let mut last: Option<&'static str> = None;
        let mut text = w.words.get(w.index).copied().unwrap_or_default();
        let at = |text: &[u8], i: usize| text.get(i).copied().unwrap_or(0);
        loop {
            if at(text, pos) != 0 && at(text, pos) != b',' {
                if w.partial {
                    break;
                }
                return Err(match last {
                    Some(name) => msg!("missing comma after converter '{}'", name),
                    None => "missing comma after fetch keyword".into(),
                });
            }
            while at(text, pos) == b',' {
                pos += 1;
            }
            let mut new_word = false;
            if at(text, pos) == 0 {
                if !w.spaced {
                    break;
                }
                w.index += 1;
                match w.words.get(w.index) {
                    Some(next) if !next.is_empty() => text = next,
                    _ => break,
                }
                pos = 0;
                new_word = true;
            }
            let len = keyword_len(text.get(pos..).unwrap_or_default());
            let name = &text[pos..pos + len];
            let Some(conv) = env.keywords_of_scripts.find_conv(name) else {
                // A word of its own that is no converter is not ours.
                if w.spaced && (new_word || pos == 0) {
                    break;
                }
                return Err(msg!("unknown converter '{}'", name));
            };
            last = Some(conv.name);
            let cast = previous.cast_to(conv.input);
            if cast == Cast::No {
                return Err(msg!("converter '{}' cannot be applied", conv.name));
            }
            if conv.output != SmpType::Same {
                previous = conv.output;
            } else if cast != Cast::Same {
                previous = conv.input;
            }
            pos += len;
            env.set_keywords(self.fetch.name, conv.name);
            let refusal = |at: usize, why: &[u8]| {
                msg!(
                    "invalid arg {} in converter '{}' : {}",
                    at + 1,
                    conv.name,
                    why
                )
            };
            let mut warnings = Vec::new();
            let given = text.get(pos..).unwrap_or_default();
            let parsed = args::parse(given, conv.args, env.argument_limit(), &mut warnings);
            warnings.into_iter().for_each(|w| env.warn(w));
            let parsed = parsed.map_err(|e| {
                if let Some((at, why)) = env.refused(conv.args, &e.accepted) {
                    return refusal(at, &why);
                }
                env.names(conv.args, &e.accepted);
                refusal(e.at_arg, &e.message)
            })?;
            if let Some((at, why)) = env.refused(conv.args, &parsed.args) {
                return Err(refusal(at, &why));
            }
            pos += parsed.end;
            let mut list = parsed.args;
            env.own_names(conv.args, &mut list);
            let queued = env.bad_regexes.len();
            env.names(conv.args, &list);
            if let Some(check) = conv.check {
                check(&mut list, env).map_err(|e| {
                    env.bad_regexes.truncate(queued);
                    msg!("invalid args in converter '{}' : {}", conv.name, e)
                })?;
            }
            env.note_use(conv.name);
            self.convs.push(Converter { conv, args: list });
        }
        Ok(pos)
    }

    /// The most accurate type of the result (`smp_expr_output_type`).
    pub fn output_type(&self) -> SmpType {
        let mut current = SmpType::Any;
        let mut next = SmpType::Any;
        let mut found = false;
        for c in self.convs.iter().rev() {
            if c.conv.output != SmpType::Same {
                current = c.conv.output;
                found = true;
                break;
            } else if current.cast_to(next) != Cast::Same {
                return next;
            }
            next = c.conv.input;
        }
        if !found {
            current = self.fetch.output;
        }
        if current.cast_to(next) != Cast::Same {
            next
        } else {
            current
        }
    }

    /// Runs the converters over a fetched sample (`sample_process_cnv`).
    pub fn convert(&self, smp: &mut Sample, ctx: &mut dyn Context) -> bool {
        self.convs.iter().all(|c| {
            smp.data.convert(c.conv.input)
                && match c.conv.raw.strip_prefix(LUA_PREFIX.as_bytes()) {
                    Some(name) => ctx.lua_conv(name, &c.args, smp),
                    None => (c.conv.run)(&c.args, smp, ctx),
                }
        })
    }

    /// Fetches and converts into `smp`, whose options say how (`sample_process`).
    /// On failure its flags still tell whether to try again later.
    pub fn process(&self, smp: &mut Sample, ctx: &mut dyn Context) -> bool {
        let fetched = match self.fetch.raw.strip_prefix(LUA_PREFIX.as_bytes()) {
            Some(name) => ctx.lua_fetch(name, &self.args, smp),
            None => (self.fetch.run)(&self.args, smp, ctx),
        };
        fetched && self.convert(smp, ctx)
    }

    /// The value as type `to` (`sample_fetch_as_type`). A result with
    /// `MAY_CHANGE` set is only a hint to wait and has no usable value.
    pub fn fetch_as(&self, opt: u32, to: SmpType, ctx: &mut dyn Context) -> Option<Sample> {
        use crate::sample::{flag, opt as option};
        let mut smp = Sample::new(opt);
        if !self.process(&mut smp, ctx) {
            let wait = smp.flags & flag::MAY_CHANGE != 0 && opt & option::FINAL == 0;
            return wait.then_some(smp);
        }
        if !smp.data.convert(to) {
            return None;
        }
        smp.flags &= !flag::MAY_CHANGE;
        Some(smp)
    }
}

pub(crate) enum FetchArgError {
    Syntax(Vec<u8>),
    Check(Vec<u8>),
}

impl FetchArgError {
    fn message(self, name: &[u8]) -> Vec<u8> {
        match self {
            FetchArgError::Syntax(e) => msg!("fetch method '{}' : {}", name, e),
            FetchArgError::Check(e) => msg!("invalid args in fetch method '{}' : {}", name, e),
        }
    }
}
