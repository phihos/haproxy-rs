//! The TLS keywords of the `global` section.
//! C: cfgparse-ssl.c: cfg_kws, ssl_sock.c: global_ssl

use std::ffi::OsStr;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::Arc;

use hap_core::number::{atol, strtol};
use hap_core::units::{TimeError, TimeUnit, parse_time};
use hap_tls::algorithms;
use hap_tls::algorithms::DhParameters;
use hap_tls::store::ExtraFiles;

use super::{Global, Keyword, KeywordError, KeywordResult, alert, keyword, too_many, warning};
use crate::diag::Diagnostics;
use crate::parse::{Context, Statement};
use crate::proxy::server::TlsVersions;
use crate::text::os_error;
use crate::tls;

/// What `ssl-default-bind-*` or `ssl-default-server-*` give the lines with
/// TLS that do not say otherwise.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TlsDefaults {
    pub ciphers: Option<Vec<u8>>,
    pub ciphersuites: Option<Vec<u8>>,
    pub curves: Option<Vec<u8>>,
    pub sigalgs: Option<Vec<u8>>,
    pub client_sigalgs: Option<Vec<u8>>,
    pub versions: TlsVersions,
    pub no_tickets: bool,
    /// `bind` lines only.
    pub prefer_client_ciphers: bool,
    /// `bind` lines only.
    pub strict_sni: bool,
}

/// The TLS settings of the `global` section that are not those of the
/// certificate store. None of them does anything before there is TLS, and a
/// line with TLS refuses the start by itself.
#[derive(Debug, Clone)]
pub struct SslGlobal {
    /// `ssl-propquery`
    pub property_query: Option<Vec<u8>>,
    pub bind: TlsDefaults,
    pub server: TlsDefaults,
    pub ca_base: Option<Vec<u8>>,
    pub crt_base: Option<Vec<u8>>,
    pub key_base: Option<Vec<u8>>,
    /// The `issuers-chain-path` already read.
    issuers_chain_path: Option<Vec<u8>>,
    /// `renegotiate` or `no-renegotiate` of `ssl-default-server-options`.
    pub renegotiate: Option<bool>,
    pub skip_self_issued_ca: bool,
    pub mode_async: bool,
    /// `maxsslconn`; 0 is no limit.
    pub max_connections: u32,
    pub cache_size: u32,
    /// `tune.ssl.lifetime` in seconds.
    pub lifetime_s: u32,
    pub force_private_cache: bool,
    pub max_record: u32,
    pub hard_max_record: u32,
    pub ctx_cache_size: u32,
    pub capture_buffer_size: u32,
    /// A capture buffer size has been given.
    capture_configured: bool,
    pub ktls_unsafe: bool,
    pub keylog: bool,
    /// The log file name that C can be told to write as it once did.
    pub bogus_keylogfile: bool,
    /// TLS 1.3 `KeyUpdate`s per second and connection; 0 is no limit.
    pub keyupdate_rate_limit: u32,
    pub certificate_compression: bool,
    /// `tune.ssl.default-dh-param`; 0 is none.
    pub default_dh_param: u32,
    /// Of `ssl-dh-param-file`.
    pub dh_parameters: Option<Arc<DhParameters>>,
}

impl Default for SslGlobal {
    fn default() -> Self {
        Self {
            property_query: None,
            bind: TlsDefaults::default(),
            server: TlsDefaults::default(),
            ca_base: None,
            crt_base: None,
            key_base: None,
            issuers_chain_path: None,
            renegotiate: None,
            skip_self_issued_ca: false,
            mode_async: false,
            max_connections: 0,
            cache_size: 20000,
            lifetime_s: 0,
            force_private_cache: false,
            max_record: 0,
            hard_max_record: 0,
            ctx_cache_size: 1000,
            capture_buffer_size: 0,
            capture_configured: false,
            ktls_unsafe: false,
            keylog: false,
            bogus_keylogfile: false,
            keyupdate_rate_limit: 100,
            certificate_compression: true,
            default_dh_param: 0,
            dh_parameters: None,
        }
    }
}

/// In C's order.
pub(super) const KEYWORDS: &[Keyword] = &[
    Keyword {
        discovery: true,
        experimental: true,
        ..keyword("ssl-workaround-bogus-keylogfile", bogus_keylogfile)
    },
    keyword("ca-base", path_base),
    keyword("crt-base", path_base),
    keyword("key-base", path_base),
    keyword("issuers-chain-path", issuers_chain_path),
    keyword("maxsslconn", number),
    keyword("ssl-default-bind-options", bind_options),
    keyword("ssl-default-server-options", server_options),
    keyword("ssl-dh-param-file", dh_param_file),
    keyword("ssl-mode-async", mode_async),
    keyword("ssl-engine", engine),
    keyword("ssl-propquery", propquery),
    keyword("ssl-provider", provider),
    keyword("ssl-provider-path", provider_path),
    keyword("ssl-security-level", security_level),
    keyword("ssl-skip-self-issued-ca", skip_self_issued_ca),
    keyword("tune.ssl.cachesize", number),
    keyword("tune.ssl.certificate-compression", certificate_compression),
    keyword("tune.ssl.default-dh-param", default_dh_param),
    keyword("tune.ssl.force-private-cache", force_private_cache),
    keyword("tune.ssl.lifetime", lifetime),
    keyword("tune.ssl.maxrecord", number),
    keyword("tune.ssl.hard-maxrecord", number),
    keyword("tune.ssl.ssl-ctx-cache-size", number),
    keyword("tune.ssl.capture-cipherlist-size", capture_buffer),
    keyword("tune.ssl.capture-buffer-size", capture_buffer),
    keyword("tune.ssl.ktls-unsafe", ktls_unsafe),
    keyword("tune.ssl.keylog", keylog),
    keyword("tune.ssl.keyupdate-rate-limit", keyupdate_rate_limit),
    keyword("ssl-default-bind-ciphers", list),
    keyword("ssl-default-server-ciphers", list),
    keyword("ssl-default-bind-curves", list),
    keyword("ssl-default-server-curves", list),
    keyword("ssl-default-bind-sigalgs", list),
    keyword("ssl-default-server-sigalgs", list),
    keyword("ssl-default-bind-client-sigalgs", list),
    keyword("ssl-default-server-client-sigalgs", list),
    keyword("ssl-default-bind-ciphersuites", list),
    keyword("ssl-default-server-ciphersuites", list),
    keyword("ssl-load-extra-files", load_extra_files),
    keyword("ssl-load-extra-del-ext", load_extra_del_ext),
    keyword("ssl-passphrase-cmd", passphrase_cmd),
];

impl Global {
    /// `cfgparse_ssl_post_check()`. False ends the start.
    pub(crate) fn check_async_tables(&self, diag: &mut Diagnostics) -> bool {
        let apart = self.no_effect.fd_tables_per_thread_group && self.thread_groups.len() > 1;
        if self.ssl.mode_async && apart {
            diag.alert("tune.fd.tables per-thread-group is incompatible with ssl-mode-async");
            return false;
        }
        true
    }
}

fn path(name: &[u8]) -> &Path {
    Path::new(OsStr::from_bytes(name))
}

fn name(statement: &Statement) -> &[u8] {
    statement.arg(0)
}

/// `global statement '<keyword>' <what>`
fn statement_alert(statement: &Statement, what: &str) -> KeywordError {
    alert(&[
        b"global statement '",
        name(statement),
        b"' ",
        what.as_bytes(),
    ])
}

/// The one word after the keyword.
fn one<'s>(statement: &'s Statement, what: &str) -> Result<&'s [u8], KeywordError> {
    too_many(statement, 1)?;
    match statement.arg(1) {
        [] => Err(statement_alert(statement, what)),
        value => Ok(value),
    }
}

/// The `ssl-default-{bind,server}-<list>` keywords.
fn list(context: &mut Context, statement: &Statement) -> KeywordResult {
    let keyword = name(statement);
    let what = if keyword.ends_with(b"-ciphers") || keyword.ends_with(b"-ciphersuites") {
        "expects a cipher suite as an argument."
    } else if keyword.ends_with(b"-client-sigalgs") {
        "expects signature algorithms as an arguments."
    } else {
        "expects a curves suite as an arguments."
    };
    let value = one(statement, what)?.to_vec();
    let ssl = &mut context.global.ssl;
    let (defaults, list) = match keyword.strip_prefix(b"ssl-default-bind-") {
        Some(list) => (&mut ssl.bind, list),
        None => {
            let list = keyword.strip_prefix(b"ssl-default-server-");
            (&mut ssl.server, list.unwrap_or_default())
        }
    };
    let slot = match list {
        b"ciphers" => &mut defaults.ciphers,
        b"ciphersuites" => &mut defaults.ciphersuites,
        b"curves" => &mut defaults.curves,
        b"sigalgs" => &mut defaults.sigalgs,
        _ => &mut defaults.client_sigalgs,
    };
    *slot = Some(value);
    Ok(())
}

/// `ssl-min-ver <v>` and `ssl-max-ver <v>` among the default options.
fn version_limit(statement: &Statement, at: usize, versions: &mut TlsVersions) -> KeywordResult {
    let keyword = name(statement);
    let (word, value) = (statement.arg(at), statement.arg(at + 1));
    let why: Vec<u8> = if value.is_empty() {
        [b"'", word, b"' : missing the ssl/tls version"].concat()
    } else if let Some(version) = tls::version(value) {
        if word == b"ssl-min-ver" {
            versions.min = version;
        } else {
            versions.max = version;
        }
        return Ok(());
    } else {
        [b"'", value, b"' : unknown ssl/tls version"].concat()
    };
    Err(alert(&[&why, b" on global statement '", keyword, b"'."]))
}

fn unknown_option(statement: &Statement, option: &[u8]) -> KeywordError {
    alert(&[
        b"unknown option '",
        option,
        b"' on global statement '",
        name(statement),
        b"'.",
    ])
}

fn bind_options(context: &mut Context, statement: &Statement) -> KeywordResult {
    if statement.arg(1).is_empty() {
        return Err(statement_alert(
            statement,
            "expects an option as an argument.",
        ));
    }
    let defaults = &mut context.global.ssl.bind;
    let mut at = 1;
    while !statement.arg(at).is_empty() {
        match statement.arg(at) {
            b"no-tls-tickets" => defaults.no_tickets = true,
            b"tls-tickets" => defaults.no_tickets = false,
            b"prefer-client-ciphers" => defaults.prefer_client_ciphers = true,
            b"strict-sni" => defaults.strict_sni = true,
            b"no-strict-sni" => defaults.strict_sni = false,
            b"ssl-min-ver" | b"ssl-max-ver" => {
                version_limit(statement, at, &mut defaults.versions)?;
                at += 1;
            }
            option => {
                if !tls::version_option(option, &mut defaults.versions) {
                    return Err(unknown_option(statement, option));
                }
            }
        }
        at += 1;
    }
    Ok(())
}

fn server_options(context: &mut Context, statement: &Statement) -> KeywordResult {
    if statement.arg(1).is_empty() {
        return Err(statement_alert(
            statement,
            "expects an option as an argument.",
        ));
    }
    let ssl = &mut context.global.ssl;
    let mut at = 1;
    while !statement.arg(at).is_empty() {
        match statement.arg(at) {
            b"no-tls-tickets" => ssl.server.no_tickets = true,
            b"ssl-min-ver" | b"ssl-max-ver" => {
                version_limit(statement, at, &mut ssl.server.versions)?;
                at += 1;
            }
            b"renegotiate" => ssl.renegotiate = Some(true),
            b"no-renegotiate" => ssl.renegotiate = Some(false),
            option => {
                if !tls::version_option(option, &mut ssl.server.versions) {
                    return Err(unknown_option(statement, option));
                }
            }
        }
        at += 1;
    }
    Ok(())
}

/// `ca-base`, `crt-base` and `key-base`
fn path_base(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let keyword = name(statement);
    let ssl = &mut context.global.ssl;
    let slot = match keyword {
        b"ca-base" => &mut ssl.ca_base,
        b"crt-base" => &mut ssl.crt_base,
        _ => &mut ssl.key_base,
    };
    if slot.is_some() {
        return Err(alert(&[b"'", keyword, b"' already specified."]));
    }
    if statement.arg(1).is_empty() {
        return Err(statement_alert(
            statement,
            "expects a directory path as an argument.",
        ));
    }
    *slot = Some(statement.arg(1).to_vec());
    Ok(())
}

/// `ssl_load_global_issuers_from_path()`. C's messages end in a newline.
fn issuers_chain_path(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let keyword = name(statement);
    let mut directory = statement.arg(1);
    let not_a_path = || statement_alert(statement, "expects a directory path as an argument.\n");
    if directory.is_empty() {
        return Err(not_a_path());
    }
    match context.system.is_dir(path(directory)) {
        Err(_) => return Err(not_a_path()),
        Ok(false) => {
            return Err(alert(&[
                b"global statement '",
                keyword,
                b"': ",
                directory,
                b" is not a directory.\n",
            ]));
        }
        Ok(true) => {}
    }
    while let Some(shorter) = directory.strip_suffix(b"/") {
        directory = shorter;
    }
    if context.global.ssl.issuers_chain_path.as_deref() == Some(directory) {
        return Ok(());
    }
    context.global.ssl.issuers_chain_path = Some(directory.to_vec());
    context.global.tls.store.clear_issuer_chains();
    let mut names = context.system.read_dir(path(directory)).map_err(|error| {
        let why = os_error(&error);
        alert(&[
            b"global statement '",
            keyword,
            b"': unable to scan directory '",
            directory,
            b"' : ",
            why.as_bytes(),
            b".\n",
        ])
    })?;
    names.sort();
    for entry in names {
        let file = [directory, b"/", &entry].concat();
        match context.system.is_file(path(&file)) {
            Err(error) => {
                let why = os_error(&error);
                let message = [
                    b"unable to stat certificate from file '",
                    &file[..],
                    b"' : ",
                    why.as_bytes(),
                    b".",
                ];
                context.diag.warning(message.concat());
            }
            Ok(false) => {}
            Ok(true) => {
                let Ok(content) = read(context, &file) else {
                    continue;
                };
                if let Some(warned) = context.global.tls.store.add_issuer_chain(&file, &content) {
                    context.diag.warning(crate::certificates::message(&warned));
                }
            }
        }
    }
    Ok(())
}

fn read(context: &Context, file: &[u8]) -> io::Result<Vec<u8>> {
    hap_tls::pem::read_file(context.system.open(path(file))?)
}

/// The keywords whose value is a count.
fn number(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let value = count(statement)?;
    let ssl = &mut context.global.ssl;
    let slot = match name(statement) {
        b"maxsslconn" => &mut ssl.max_connections,
        b"tune.ssl.cachesize" => &mut ssl.cache_size,
        b"tune.ssl.maxrecord" => &mut ssl.max_record,
        b"tune.ssl.hard-maxrecord" => &mut ssl.hard_max_record,
        b"tune.ssl.ssl-ctx-cache-size" => &mut ssl.ctx_cache_size,
        _ => &mut ssl.capture_buffer_size,
    };
    *slot = value;
    Ok(())
}

/// `atoi()` of the word after the keyword, which must not be negative.
fn count(statement: &Statement) -> Result<u32, KeywordError> {
    let keyword = name(statement);
    let text = statement.arg(1);
    if text.is_empty() {
        return Err(alert(&[b"'", keyword, b"' expects an integer argument."]));
    }
    u32::try_from(atol(text) as i32)
        .map_err(|_| alert(&[b"'", keyword, b"' expects a positive numeric value."]))
}

/// `tune.ssl.capture-buffer-size` and its old name.
fn capture_buffer(context: &mut Context, statement: &Statement) -> KeywordResult {
    if name(statement) == b"tune.ssl.capture-cipherlist-size" {
        let line = context.line.to_string();
        let message = [
            b"parsing [",
            context.file,
            b":",
            line.as_bytes(),
            b"]: '",
            name(statement),
            b"' is deprecated and will be removed in version 2.7. Please use \
              'tune.ssl.capture-buffer-size' instead.",
        ];
        context.diag.warning(message.concat());
    }
    number(context, statement)?;
    if std::mem::replace(&mut context.global.ssl.capture_configured, true) {
        return Err(alert(&[b"'", name(statement), b"' is already configured."]));
    }
    Ok(())
}

/// `on` or `off`
fn switch(statement: &Statement, on: &[u8]) -> Result<bool, KeywordError> {
    too_many(statement, 1)?;
    match statement.arg(1) {
        value if value == on => Ok(true),
        b"off" => Ok(false),
        value => Err(alert(&[
            b"'",
            name(statement),
            b"' expects either '",
            on,
            b"' or 'off' but got '",
            value,
            b"'.",
        ])),
    }
}

fn keylog(context: &mut Context, statement: &Statement) -> KeywordResult {
    context.global.ssl.keylog = switch(statement, b"on")?;
    Ok(())
}

fn bogus_keylogfile(context: &mut Context, statement: &Statement) -> KeywordResult {
    context.global.ssl.bogus_keylogfile = switch(statement, b"on")?;
    Ok(())
}

fn certificate_compression(context: &mut Context, statement: &Statement) -> KeywordResult {
    context.global.ssl.certificate_compression = switch(statement, b"auto")?;
    Ok(())
}

fn keyupdate_rate_limit(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let keyword = name(statement);
    if statement.arg(1).is_empty() {
        return Err(alert(&[
            b"'",
            keyword,
            b"' expects a number (KeyUpdates/s, 0 to disable).",
        ]));
    }
    context.global.ssl.keyupdate_rate_limit = u32::try_from(atol(statement.arg(1)) as i32)
        .map_err(|_| alert(&[b"'", keyword, b"' expects a positive number."]))?;
    Ok(())
}

fn ktls_unsafe(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 0)?;
    context.global.ssl.ktls_unsafe = true;
    Ok(())
}

fn force_private_cache(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 0)?;
    context.global.ssl.force_private_cache = true;
    Ok(())
}

fn lifetime(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let (keyword, value) = (name(statement), statement.arg(1));
    if value.is_empty() {
        return Err(alert(&[
            b"'",
            keyword,
            b"' expects ssl sessions <lifetime> in seconds as argument.",
        ]));
    }
    let parsed = parse_time(value, TimeUnit::Seconds);
    let range = |what: &str, limit: &str| {
        alert(&[
            what.as_bytes(),
            b" in argument '",
            value,
            b"' to <",
            keyword,
            b"> ",
            limit.as_bytes(),
        ])
    };
    context.global.ssl.lifetime_s =
        parsed
            .value(|w| context.diag.warning(w))
            .map_err(|error| match error {
                TimeError::Overflow => range(
                    "timer overflow",
                    "(maximum value is 2147483647 s or ~68 years).",
                ),
                TimeError::Underflow => {
                    range("timer underflow", "(minimum non-null value is 1 s).")
                }
                TimeError::Invalid(at) => alert(&[
                    b"unexpected character '",
                    value.get(at..at + 1).unwrap_or_default(),
                    b"' in argument to <",
                    keyword,
                    b">.",
                ]),
            })?;
    Ok(())
}

fn default_dh_param(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let keyword = name(statement);
    if statement.arg(1).is_empty() {
        return Err(alert(&[b"'", keyword, b"' expects an integer argument."]));
    }
    // C keeps it unsigned, which a negative number passes.
    let bits = atol(statement.arg(1)) as u32;
    if bits < 1024 {
        return Err(alert(&[b"'", keyword, b"' expects a value >= 1024."]));
    }
    context.global.ssl.default_dh_param = bits;
    Ok(())
}

fn dh_param_file(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let (keyword, file) = (name(statement), statement.arg(1));
    if file.is_empty() {
        return Err(alert(&[
            b"'",
            keyword,
            b"' expects a file path as an argument.",
        ]));
    }
    let parameters = read(context, file)
        .ok()
        .and_then(|content| algorithms::dh_parameters(&content));
    let Some(parameters) = parameters else {
        return Err(alert(&[
            b"'",
            keyword,
            b"': unable to load DH parameters from file <",
            file,
            b">.",
        ]));
    };
    context.global.ssl.dh_parameters = Some(Arc::new(parameters));
    Ok(())
}

fn mode_async(context: &mut Context, _: &Statement) -> KeywordResult {
    context.global.ssl.mode_async = true;
    Ok(())
}

/// The reference's OpenSSL has no engines.
fn engine(_: &mut Context, statement: &Statement) -> KeywordResult {
    Err(alert(&[
        b"'",
        name(statement),
        b"' is not supported (built without USE_ENGINE or with -DOPENSSL_NO_ENGINE).",
    ]))
}

/// What C says when a function gives no reason.
fn unexplained() -> KeywordError {
    alert(&[b"(null)"])
}

fn propquery(context: &mut Context, statement: &Statement) -> KeywordResult {
    if statement.arg(1).is_empty() {
        return Err(statement_alert(
            statement,
            "expects a property string as an argument.",
        ));
    }
    algorithms::property_query(statement.arg(1)).ok_or_else(unexplained)?;
    context.global.ssl.property_query = Some(statement.arg(1).to_vec());
    Ok(())
}

/// The reference's OpenSSL has these providers built in and no modules.
fn provider(context: &mut Context, statement: &Statement) -> KeywordResult {
    let provider = statement.arg(1);
    if provider.is_empty() {
        return Err(statement_alert(
            statement,
            "expects a valid engine provider name as an argument.",
        ));
    }
    if !matches!(provider, b"default" | b"base" | b"null") {
        let message = [b"ssl-provider ", provider, b": unknown provider"];
        context.diag.alert(message.concat());
        return Err(unexplained());
    }
    Ok(())
}

fn provider_path(_: &mut Context, statement: &Statement) -> KeywordResult {
    if statement.arg(1).is_empty() {
        return Err(statement_alert(
            statement,
            "expects a directory path as an argument.",
        ));
    }
    Ok(())
}

fn security_level(context: &mut Context, statement: &Statement) -> KeywordResult {
    let (keyword, value) = (name(statement), statement.arg(1));
    // These messages are their own, and then the keyword fails too.
    let complain = |context: &mut Context, rest: &[&[u8]]| {
        let message = [&[b" : '", keyword, b"' : "], rest].concat();
        context.alert(&message);
        Err(unexplained())
    };
    if value.is_empty() {
        return complain(context, &[b"missing value"]);
    }
    let (number, end) = strtol(value, 10);
    if end != value.len() {
        return complain(
            context,
            &[b"expects an integer argument, found '", value, b"'"],
        );
    }
    // C keeps the low half.
    let Some(level) = u8::try_from(number as i32).ok().filter(|&l| l <= 5) else {
        return complain(context, &[b"expects a value between 0 and 5"]);
    };
    context.global.tls.store.options.security_level = level;
    Ok(())
}

fn skip_self_issued_ca(context: &mut Context, _: &Statement) -> KeywordResult {
    context.global.ssl.skip_self_issued_ca = true;
    Ok(())
}

fn load_extra_files(context: &mut Context, statement: &Statement) -> KeywordResult {
    let keyword = name(statement);
    let expected = || {
        alert(&[
            b"'",
            keyword,
            b"' expects one or multiple arguments (none, all, bundle, sctl, ocsp, issuer).",
        ])
    };
    let alone = || alert(&[b"'", keyword, b"' 'none' and 'all' can be only used alone"]);
    if statement.arg(1).is_empty() {
        return Err(expected());
    }
    let mut files = ExtraFiles::NONE;
    let mut at = 1;
    while !statement.arg(at).is_empty() {
        match statement.arg(at) {
            b"bundle" => files.bundle = true,
            b"sctl" => files.sctl = true,
            b"ocsp" => files.ocsp = true,
            b"issuer" => files.issuer = true,
            b"key" => files.key = true,
            word @ (b"none" | b"all") => {
                if files != ExtraFiles::NONE {
                    return Err(alone());
                }
                if word == b"all" {
                    files = ExtraFiles::ALL;
                }
                if !statement.arg(at + 1).is_empty() {
                    return Err(alone());
                }
            }
            _ => return Err(expected()),
        }
        at += 1;
    }
    context.global.tls.store.options.extra_files = files;
    Ok(())
}

fn load_extra_del_ext(context: &mut Context, _: &Statement) -> KeywordResult {
    context.global.tls.store.options.extra_files_noext = true;
    Ok(())
}

fn passphrase_cmd(context: &mut Context, statement: &Statement) -> KeywordResult {
    if statement.arg(1).is_empty() {
        // C's 1 makes this a warning.
        return Err(warning(&[
            b"global statement '",
            name(statement),
            b"' expects a command line to a passphrase-providing tool (script/binary...) and \
              its arguments.",
        ]));
    }
    let command = (1..)
        .map(|at| statement.arg(at))
        .take_while(|word| !word.is_empty())
        .map(<[u8]>::to_vec)
        .collect();
    context.global.tls.store.options.passphrase_command = Some(command);
    Ok(())
}
