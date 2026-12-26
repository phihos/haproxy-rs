//! `ssl-f-use` lines: certificates of a frontend, which become the `crt-list`
//! `@<name>` of its TLS `bind` lines once the section is over.
//! C: cfgparse-ssl.c: proxy_parse_ssl_f_use(),
//! post_section_frontend_crt_init()

use std::sync::Arc;

use hap_tls::store::{CertificateOptions, Refused};

use super::certificates::{Limits, bracket_keyword, instantiate_list};
use super::{BindLine, BindTls, Error, Options};
use crate::certificates::CrtList;
use crate::diag::ErrorCode;
use crate::parse::{Context, Statement};
use crate::proxy::Proxy;

/// One line.
#[derive(Debug)]
pub(crate) struct FUse {
    file: Vec<u8>,
    line: u32,
    /// `crt`, completed with `crt-base`.
    path: Option<Vec<u8>>,
    /// The keywords of `crt-list` lines, if there are any.
    settings: Option<BindTls>,
    options: CertificateOptions,
}

/// `PATH_MAX`
const MAX_PATH: usize = 4096;

/// Reads the words of a line. The error is the message of the line.
pub(crate) fn parse_f_use(context: &mut Context, statement: &Statement) -> Result<FUse, Vec<u8>> {
    let mut found = FUse {
        file: context.file.to_vec(),
        line: context.line,
        path: None,
        settings: None,
        options: CertificateOptions::default(),
    };
    let mut at = 1;
    while !statement.arg(at).is_empty() {
        let word = statement.arg(at);
        let value = statement.arg(at + 1);
        if word == b"crt" {
            if found.path.is_some() {
                return Err(b"'crt' already specified, aborting.".to_vec());
            }
            let base = context.global.ssl.crt_base.as_ref();
            let path = match base {
                Some(base) if !value.starts_with(b"@") && !value.starts_with(b"/") => {
                    [base, &b"/"[..], value].concat()
                }
                _ => value.to_vec(),
            };
            // C: `char path[MAXPATHLEN+1]`; the list cuts a path one byte
            // longer than a path can be.
            if path != value && path.len() > MAX_PATH + 1 {
                let message = [b": '", value, b"' : path too long"].concat();
                return Err(context.located(&[&message]));
            }
            let mut path = path;
            if path != value {
                path.truncate(MAX_PATH);
            }
            found.path = Some(path);
            at += 2;
        } else if let Some((skip, parse)) = bracket_keyword(word) {
            let mut line = BindLine {
                file: found.file.clone(),
                line: found.line,
                tls: found.settings.take().unwrap_or_default(),
                ..BindLine::default()
            };
            let certificates = std::mem::take(&mut context.global.tls);
            let mut options = Options::new(context, &[], certificates);
            let outcome = parse(&mut options, &mut line, word, value);
            options.effects().apply(context);
            found.settings = Some(line.tls);
            match outcome {
                // Only what ends the line is shown: the rest is dropped.
                Ok(()) | Err(Error::Warning(_) | Error::Alert(_)) => {}
                Err(Error::Fatal(message)) => return Err(message),
                Err(Error::Unexplained) => return Err(b"(null)".to_vec()),
            }
            at += 1 + skip;
        } else {
            match found.options.keyword(word, Some(value)) {
                Ok(_) => at += 2,
                Err(Refused::Unknown) => {
                    return Err([b"unknown crt keyword '", word, b"'"].concat());
                }
                Err(Refused::Value(message)) => return Err(context.located(&[b" : ", &message])),
            }
        }
    }
    Ok(found)
}

/// Loads the certificates of the lines and gives them to the TLS lines of
/// `proxy`. The last line comes first, as C keeps them.
pub(crate) fn finish_f_use(context: &mut Context, proxy: &mut Proxy) -> ErrorCode {
    let lines = std::mem::take(&mut context.proxies.f_use);
    let name = [b"@", &proxy.name[..]].concat();
    let mut entries = Vec::new();
    let mut said = Vec::new();
    for node in lines.into_iter().rev() {
        let place = |context: &mut Context, message: &[u8]| {
            let line = node.line.to_string();
            let head = [b"parsing [", &node.file[..], b":", line.as_bytes(), b"] : "];
            let message = [&head.concat()[..], message].concat();
            match message.strip_suffix(b"\n") {
                Some(message) => context.diag.alert(message),
                None => context.diag.alert_unterminated(message),
            }
            ErrorCode::ALERT_FATAL
        };
        let Some(path) = &node.path else {
            let why = b"Trying to load a certificate but no 'crt' keyword specified.\n";
            return place(context, &[&said[..], why].concat());
        };
        let certificates = std::mem::take(&mut context.global.tls);
        let mut options = Options::new(context, &[], certificates);
        let files = options.files();
        let mut reports = Vec::new();
        let loaded = options.certificates.store.crt_list_line(
            &files,
            &node.file,
            node.line,
            path,
            node.settings.clone(),
            node.options.clone(),
            &mut said,
            &mut reports,
        );
        options.say(reports);
        options.effects().apply(context);
        match loaded {
            Ok(found) => entries.extend(found),
            Err(why) => return place(context, &why),
        }
    }
    if context.global.tls.lists.contains_key(&name) {
        let line = proxy.line.to_string();
        context.diag.alert_unterminated(
            [
                b"parsing [",
                &proxy.file[..],
                b":",
                line.as_bytes(),
                b"] : Couldn't create the crt-list '",
                &name,
                b"', this name is already used by another crt-list!",
            ]
            .concat(),
        );
        return ErrorCode::ALERT_FATAL;
    }
    let entries = Arc::new(entries);
    let list = CrtList {
        entries: entries.clone(),
        lines: 0,
        directory: false,
    };
    context.global.tls.lists.insert(name.clone(), list);
    let limits = Limits::of_use(context.global);
    // C collects the warnings of all the lines and shows them only with an
    // error.
    for bind in proxy.binds.iter_mut().filter(|b| b.tls.enabled) {
        let mut reports = Vec::new();
        let store = &mut context.global.tls.store;
        let loaded = instantiate_list(
            store,
            bind,
            &name,
            &entries,
            &mut said,
            &limits,
            &mut reports,
        );
        for report in reports {
            let message = crate::certificates::message(&report.message);
            if report.alert {
                context.diag.alert(message);
            } else {
                context.diag.warning(message);
            }
        }
        for setting in bind.unserved() {
            context.not_served(setting.as_bytes());
        }
        if let Err(why) = loaded {
            match why.strip_suffix(b"\n") {
                Some(why) => context.diag.alert(why),
                None => context.diag.alert_unterminated(why),
            }
            return ErrorCode::ALERT_FATAL;
        }
    }
    ErrorCode::empty()
}
