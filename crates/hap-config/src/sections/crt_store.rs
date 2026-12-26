//! `crt-store` sections: certificates which are loaded as their lines are
//! read and are known under `@<store>/<name>`, an alias or their path to the
//! lines which name certificates.
//! C: ssl_ckch.c: cfg_parse_crtstore(), crtstore_parse_load()

use hap_core::fingerprint::best_match;
use hap_tls::store::{Bases, CertificateOptions, Refused};

use crate::certificates::{self, Files};
use crate::diag::ErrorCode;
use crate::parse::{Context, Section, Statement};
use crate::text::cat;

pub const SECTION: Section = Section {
    name: "crt-store",
    parse,
    post: Some(close),
};

/// The keywords, in C's registration order.
pub const KEYWORDS: [&str; 3] = ["crt-base", "key-base", "load"];

/// `PATH_MAX`
const PATH_MAX: usize = 4096;

/// Where the section being read stands; nothing of it outlives the section.
#[derive(Debug, Default)]
pub struct CrtStore {
    /// Empty for a section without a name.
    name: Vec<u8>,
    crt_base: Option<Vec<u8>>,
    key_base: Option<Vec<u8>>,
    /// A certificate has been loaded, after which the bases stay.
    loaded: bool,
}

/// A fatal error, which ends the reading of the configuration.
const FAILED: ErrorCode = ErrorCode::ALERT_FATAL.union(ErrorCode::ABORT);

fn refuse(context: &mut Context, parts: &[&[u8]]) -> ErrorCode {
    let mut message = vec![&b" : "[..]];
    message.extend(parts);
    context.alert(&message);
    FAILED
}

fn parse(context: &mut Context, statement: &Statement) -> ErrorCode {
    match statement.arg(0) {
        b"crt-store" => header(context, statement),
        keyword @ (b"crt-base" | b"key-base") => path_base(context, statement, keyword),
        b"load" => load(context, statement),
        keyword => unknown(context, keyword),
    }
}

fn header(context: &mut Context, statement: &Statement) -> ErrorCode {
    let name = statement.arg(1);
    if name.len() >= PATH_MAX {
        return refuse(context, &[b"'crt-store' <name> argument is too long."]);
    }
    if !statement.arg(2).is_empty() {
        return refuse(
            context,
            &[b"'crt-store' section only supports a <name> argument."],
        );
    }
    context.sections.crt_store = CrtStore {
        name: name.to_vec(),
        crt_base: context.global.ssl.crt_base.clone(),
        key_base: context.global.ssl.key_base.clone(),
        loaded: false,
    };
    ErrorCode::empty()
}

fn close(context: &mut Context) -> ErrorCode {
    context.sections.crt_store = CrtStore::default();
    ErrorCode::empty()
}

fn unknown(context: &mut Context, keyword: &[u8]) -> ErrorCode {
    let words = KEYWORDS.iter().chain(crate::global::ALL_SECTIONS.iter());
    let mut message = cat(&[b"unknown keyword '", keyword, b"' in 'crt-store' section"]);
    if let Some(best) = best_match(keyword, words.map(|w| w.as_bytes())) {
        message.extend(cat(&[b"; did you mean '", best, b"' maybe ?"]));
    }
    context.alert(&[b" : ", &message]);
    ErrorCode::ALERT_FATAL.union(ErrorCode::ABORT)
}

/// The messages C's keyword functions write have the place in them, so that
/// their alert has it twice.
fn refuse_keyword(context: &mut Context, message: &[u8]) -> ErrorCode {
    let message = context.located(&[b" : ", message]);
    refuse(context, &[&message])
}

fn path_base(context: &mut Context, statement: &Statement, keyword: &[u8]) -> ErrorCode {
    let value = statement.arg(1);
    if value.is_empty() {
        let message = cat(&[b"'", keyword, b"' requires a <path> argument."]);
        return refuse_keyword(context, &message);
    }
    let store = &mut context.sections.crt_store;
    if store.loaded {
        let message = cat(&[
            b"'",
            keyword,
            b"' can't be used after a load line, use it at the beginning of the section.",
        ]);
        return refuse_keyword(context, &message);
    }
    let base = if keyword == b"crt-base" {
        &mut store.crt_base
    } else {
        &mut store.key_base
    };
    *base = Some(value.to_vec());
    ErrorCode::empty()
}

/// What the words of a `load` line say.
struct Line {
    options: CertificateOptions,
    /// `alias`, with the name of the store.
    alias: Option<Vec<u8>>,
    /// The last thing warned about, which leads an error too.
    warning: Vec<u8>,
}

fn too_long(word: &[u8], value: &[u8]) -> Vec<u8> {
    cat(&[
        b"cannot parse '",
        word,
        b"' value '",
        value,
        b"', too long, max len is 4096.\n",
    ])
}

fn words(context: &mut Context, statement: &Statement) -> Result<Line, ErrorCode> {
    let mut line = Line {
        options: CertificateOptions::default(),
        alias: None,
        warning: Vec::new(),
    };
    let mut at = 1;
    while !statement.arg(at).is_empty() {
        let word = statement.arg(at);
        let value = statement.arg(at + 1);
        if word == b"alias" {
            if value.starts_with(b"/") {
                let message = cat(&[
                    b"cannot parse '",
                    word,
                    b"' value '",
                    value,
                    b"', '/' is forbidden as the first character.\n",
                ]);
                return Err(refuse_keyword(context, &message));
            }
            let alias = cat(&[b"@", &context.sections.crt_store.name, b"/", value]);
            if alias.len() >= PATH_MAX {
                return Err(refuse_keyword(context, &too_long(word, value)));
            }
            line.alias = Some(alias);
        } else {
            match line.options.keyword(word, Some(value)) {
                Ok(Some(warning)) => line.warning = warning,
                Ok(None) => {}
                Err(Refused::Value(message)) => {
                    return Err(refuse_keyword(context, &message));
                }
                Err(Refused::Unknown) => {
                    let message = cat(&[
                        b"'load ",
                        word,
                        b"' in section 'crt-store': unknown keyword '",
                        word,
                        b"'.",
                    ]);
                    return Err(refuse_keyword(context, &message));
                }
            }
        }
        at += 2;
    }
    Ok(line)
}

/// The name the certificate is kept under.
fn name_of(context: &mut Context, line: &Line, file: &[u8]) -> Result<Vec<u8>, ErrorCode> {
    if let Some(alias) = &line.alias {
        return Ok(alias.clone());
    }
    let store = &context.sections.crt_store.name;
    if !store.is_empty() {
        let slash: &[u8] = if file.starts_with(b"/") { b"" } else { b"/" };
        let name = cat(&[b"@", store, slash, file]);
        if name.len() >= PATH_MAX {
            return Err(refuse_keyword(context, &too_long(b"", b"")));
        }
        return Ok(name);
    }
    // Without a store's name, the global `crt-base`, not that of the section.
    let Some(base) = &context.global.ssl.crt_base else {
        return Ok(file.to_vec());
    };
    if file.starts_with(b"/") {
        return Ok(file.to_vec());
    }
    let name = cat(&[base, b"/", file]);
    if name.len() >= PATH_MAX {
        return Err(refuse(context, &[b"'", &name, b"' : path too long"]));
    }
    Ok(name)
}

/// `load`
fn load(context: &mut Context, statement: &Statement) -> ErrorCode {
    let line = match words(context, statement) {
        Ok(line) => line,
        Err(status) => return status,
    };
    let Some(file) = line.options.certificate.clone() else {
        return refuse_keyword(
            context,
            b"'load' in section 'crt-store': mandatory 'crt' parameter not found.",
        );
    };
    context.sections.crt_store.loaded = true;
    let name = match name_of(context, &line, &file) {
        Ok(name) => name,
        Err(status) => return status,
    };

    let files = Files {
        system: context.system,
        ca_dir: certificates::CA_DIR,
        env: context.env,
    };
    let section = &context.sections.crt_store;
    let bases = Bases {
        crt: section.crt_base.as_deref(),
        key: section.key_base.as_deref(),
    };
    let store = &mut context.global.tls.store;
    let mut notices = Vec::new();
    let mut reports = Vec::new();
    let unsupported = store.jwt_unsupported().is_some();
    let added = store.crt_store_load(
        &files,
        &name,
        &line.options,
        bases,
        &mut notices,
        &mut reports,
    );
    for notice in notices {
        context.diag.notice(certificates::message(&notice));
    }
    certificates::say(context.diag, reports);
    // A start is refused for it, at this line.
    if let (false, Some(name)) = (unsupported, context.global.tls.store.jwt_unsupported()) {
        let what = certificates::unsupported_key(name);
        context
            .proxies
            .sample
            .unserved
            .add(&what, context.file, context.line);
    }
    match added {
        Ok(true) => {}
        Ok(false) => {
            let message = cat(&[
                b"'load' in section 'crt-store': store '",
                &name,
                b"' was already defined.",
            ]);
            return refuse_keyword(context, &message);
        }
        Err(why) => {
            // Some of C's readers write over what had been said.
            let replaced = [&b"Error "[..], b"keyword ", b"unsupported curves "]
                .iter()
                .any(|start| why.starts_with(start));
            let before: &[u8] = if replaced { b"" } else { &line.warning };
            return refuse(context, &[before, &why]);
        }
    }
    if let Some(acme) = &line.options.acme {
        context.sections.acme.used(acme, context.file, context.line);
    }
    for word in line.options.unserved() {
        context.not_served(word.as_bytes());
    }
    if line.warning.is_empty() {
        return ErrorCode::empty();
    }
    context.warning(&[b" : ", &line.warning]);
    ErrorCode::WARN
}
