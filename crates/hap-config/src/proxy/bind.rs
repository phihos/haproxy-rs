//! The `bind` keyword of a proxy.
//! C: cfgparse-listen.c: proxy_parse_bind(), listener.c: bind_parse_args_list()

use super::Caps;
use super::keywords::{Failure, Line, Outcome, Table, alert};
use crate::bind::{BindLine, Error, Options, find_option, finish_line, parse_listeners};
use crate::parse::{Context, Statement};

/// The keywords of this module.
pub(super) const KEYWORDS: Table = &[("bind", bind)];

/// `indent_msg()`: a message of several lines starts on a new one, each line
/// indented; a single one only loses its newline.
pub(crate) fn indented(message: &[u8]) -> Vec<u8> {
    let body = message.strip_suffix(b"\n").unwrap_or(message);
    if !body.contains(&b'\n') {
        return body.to_vec();
    }
    let start = message.iter().take_while(|&&c| c == b'\n').count();
    let lines = message[start..]
        .strip_suffix(b"\n")
        .unwrap_or(&message[start..]);
    lines
        .split(|&c| c == b'\n')
        .flat_map(|line| [b"\n  ", line].concat())
        .collect()
}

/// `bind <address> [option ...]`
pub(super) fn bind(line: &mut Line) -> Outcome {
    if line.proxy.caps.contains(Caps::DEF) {
        return Err(alert(&[
            b"'",
            line.arg(0),
            b"' not allowed in 'defaults' section.",
        ]));
    }
    line.warn_without(Caps::FE, "");
    let statement = line.statement;
    let (keyword, argument) = (statement.arg(0), statement.arg(1));
    if argument.is_empty() {
        return Err(alert(&[
            b"'",
            keyword,
            b"' expects {<path>|[addr1]:port1[-end1]}{,[addr]:port[-end]}... as arguments.",
        ]));
    }
    let unix = line.context.global.unix_bind.clone();
    let listen =
        parse_listeners(line.context, argument, unix.prefix.as_deref()).map_err(|error| {
            let error = error.strip_suffix(b"\n").unwrap_or(&error);
            alert(&[b"'", keyword, b"' : ", error])
        })?;
    let mut bind = BindLine {
        file: line.context.file.to_vec(),
        line: line.context.line,
        argument: argument.to_vec(),
        listen,
        mode: unix.mode,
        uid: unix.uid,
        gid: unix.gid,
        shards: line.context.global.tune.default_shards.into(),
        ..BindLine::default()
    };

    let words = [b"'", keyword, b" ", argument, b"' in section '"].concat();
    let section = line.section.as_bytes();
    let about = [&words, section, b"'"].concat();
    let mut failed = apply_options(
        line.context,
        statement,
        2,
        &about,
        &mut bind,
        &line.proxy.binds,
    );
    failed = failed || !finish_line(&mut bind, line.context, &about);
    for setting in bind.unserved() {
        line.context.not_served(setting.as_bytes());
    }
    // The line stays even so: later messages depend on its listeners.
    line.proxy.binds.push(bind);
    if failed {
        Err(Failure::Reported)
    } else {
        Ok(())
    }
}

/// The options of a `bind` line, from the word `first` on, which is the third
/// of such a line (`bind_parse_args_list()`). True if the line cannot be used. `others` are the lines before it.
pub(crate) fn apply_options(
    context: &mut Context,
    statement: &Statement,
    first: usize,
    about: &[u8],
    bind: &mut BindLine,
    others: &[BindLine],
) -> bool {
    let mut at = first;
    let mut failed = false;
    while !statement.arg(at).is_empty() && !failed {
        let word = statement.arg(at);
        match find_option(word) {
            Ok(option) if bind.reverse() && !option.for_reverse() => {
                let message = [b"'", word, b"' option is not accepted for reverse HTTP"].concat();
                context.diag.alert(message);
                failed = true;
            }
            Ok(option) => {
                let certificates = std::mem::take(&mut context.global.tls);
                let mut options = Options::new(context, others, certificates);
                let value = statement.arg(at + 1);
                let applied = option.apply(&mut options, bind, word, value);
                options.effects().apply(context);
                let error = match applied {
                    Ok(()) => None,
                    Err(Error::Fatal(error)) => {
                        failed = true;
                        Some(error)
                    }
                    Err(Error::Alert(error)) => Some(error),
                    Err(Error::Warning(warning)) => {
                        context.warning(&[b" : ", about, b" : ", &indented(&warning)]);
                        None
                    }
                    Err(Error::Unexplained) => {
                        failed = true;
                        Some([b"error encountered while processing '", word, b"'."].concat())
                    }
                };
                if let Some(error) = error {
                    context.alert(&[b" : ", about, b" : ", &indented(&error)]);
                }
                at += 1 + option.values;
            }
            Err(best) => {
                let mut message = [b": unknown keyword '", word, b"'"].concat();
                match best {
                    Some(best) => {
                        message.extend([b"; did you mean '", best, b"' maybe ?"].concat());
                    }
                    None => message.push(b'.'),
                }
                context.alert(&[b" : ", about, &message]);
                failed = true;
            }
        }
    }
    failed
}
