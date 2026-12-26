//! `stats socket` lines.
//! C: cli.c: cli_parse_global()

use crate::bind::{AccessLevel, BindLine, Error, Options, find_option, parse_listeners};
use crate::parse::{Context, Statement};
use crate::text::cat;

/// The CLI frontend that `global` declares.
#[derive(Debug, Clone)]
pub struct Stats {
    /// `stats socket` lines, in order.
    pub sockets: Vec<BindLine>,
    /// A `socket`, `timeout` or `maxconn` line declared the frontend.
    pub frontend: bool,
    /// How many proxies were declared before the frontend, whose place among
    /// them decides the order of messages.
    pub declared_after: usize,
    pub client_timeout_ms: u32,
    pub max_conn: i32,
    pub calculate_max_counters: bool,
}

impl Default for Stats {
    fn default() -> Self {
        Self {
            sockets: Vec::new(),
            frontend: false,
            declared_after: 0,
            client_timeout_ms: 10_000,
            max_conn: 10,
            calculate_max_counters: true,
        }
    }
}

/// `stats socket <address> [keyword ...]`
pub(super) fn parse_socket(
    context: &mut Context,
    statement: &Statement,
) -> Result<BindLine, Vec<u8>> {
    let argument = statement.arg(2);
    let listen = parse_listeners(context, argument, None).map_err(|error| {
        let line = context.line.to_string();
        cat(&[
            b"parsing [",
            context.file,
            b":",
            line.as_bytes(),
            b"] : 'stats socket' : ",
            &error,
            b"\n",
        ])
    })?;
    let mut bind = BindLine {
        file: context.file.to_vec(),
        line: context.line,
        argument: argument.to_vec(),
        listen,
        shards: context.global.tune.default_shards.into(),
        ..BindLine::default()
    };
    let mut at = 3;
    while !statement.arg(at).is_empty() {
        let word = statement.arg(at);
        let option = find_option(word).map_err(|best| {
            let mut message = cat(&[b"'stats socket' : unknown keyword '", word, b"'."]);
            if let Some(best) = best {
                message.extend(cat(&[b" Did you mean '", best, b"' maybe ?"]));
            }
            message
        })?;
        let certificates = std::mem::take(&mut context.global.tls);
        let mut options = Options::new(context, &context.global.stats.sockets, certificates);
        let applied = option.apply(&mut options, &mut bind, word, statement.arg(at + 1));
        options.effects().apply(context);
        applied.map_err(|error| match error {
            Error::Fatal(error) | Error::Alert(error) | Error::Warning(error) => {
                cat(&[b"'stats socket' : '", &error, b"'"])
            }
            Error::Unexplained => cat(&[
                b"'stats socket' : error encountered while processing '",
                word,
                b"'",
            ]),
        })?;
        at += 1 + option.values;
    }
    if bind.tls.enabled {
        context.not_served(b"stats socket ssl");
    }
    for setting in bind.unserved() {
        context.not_served(setting.as_bytes());
    }
    Ok(bind)
}

/// `mworker_cli_master_proxy_new_listener()`: a `-S` argument, an address and
/// `bind` options with commas for spaces. `None` after its alerts.
pub(crate) fn parse_master_cli(context: &mut Context, spec: &[u8]) -> Option<BindLine> {
    let mut args: Vec<&[u8]> = Vec::new();
    let mut rest = spec;
    loop {
        // Commas after the first one of a run are skipped.
        match rest.iter().position(|&c| c == b',') {
            Some(at) => {
                args.push(&rest[..at]);
                rest = &rest[at..];
                let commas = rest.iter().take_while(|&&c| c == b',').count();
                rest = &rest[commas..];
            }
            None => {
                args.push(rest);
                break;
            }
        }
    }
    let address = args[0];
    let listen = match parse_listeners(context, address, None) {
        Ok(listen) => listen,
        Err(error) => {
            context
                .diag
                .alert("Cannot create the listener of the master CLI");
            context
                .diag
                .alert(error.strip_suffix(b"\n").unwrap_or(&error));
            return None;
        }
    };
    let mut bind = BindLine {
        file: context.file.to_vec(),
        line: context.line,
        argument: address.to_vec(),
        listen,
        level: AccessLevel::Admin,
        ..BindLine::default()
    };
    let word = |at: usize| args.get(at).copied().unwrap_or_default();
    let name = cat(&[b"'", address, b" ", word(1), b"' : "]);
    let mut at = 1;
    while !word(at).is_empty() {
        let option = match find_option(word(at)) {
            Ok(option) => option,
            Err(best) => {
                let mut message = cat(&[&name, b"unknown keyword '", word(at), b"'."]);
                if let Some(best) = best {
                    message.extend(cat(&[b" Did you mean '", best, b"' maybe ?"]));
                }
                context.diag.alert(message);
                return None;
            }
        };
        let certificates = std::mem::take(&mut context.global.tls);
        let mut options = Options::new(context, &[], certificates);
        let applied = option.apply(&mut options, &mut bind, word(at), word(at + 1));
        options.effects().apply(context);
        if let Err(error) = applied {
            let message = match error {
                Error::Fatal(error) | Error::Alert(error) | Error::Warning(error) => {
                    cat(&[&name, b"'", &error, b"'"])
                }
                Error::Unexplained => cat(&[
                    &name,
                    b"error encountered while processing '",
                    word(at),
                    b"'",
                ]),
            };
            context.diag.alert(message);
            return None;
        }
        at += 1 + option.values;
    }
    Some(bind)
}
