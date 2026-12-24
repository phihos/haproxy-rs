//! `stats socket` lines.
//! C: cli.c: cli_parse_global()

use crate::bind::{BindLine, Options, find_option, parse_listeners};
use crate::parse::{Context, Statement};
use crate::text::cat;

/// The CLI frontend that `global` declares.
#[derive(Debug, Clone)]
pub struct Stats {
    /// `stats socket` lines, in order.
    pub sockets: Vec<BindLine>,
    /// A `socket`, `timeout` or `maxconn` line declared the frontend.
    pub frontend: bool,
    pub client_timeout_ms: u32,
    pub max_conn: i32,
    pub calculate_max_counters: bool,
}

impl Default for Stats {
    fn default() -> Self {
        Self {
            sockets: Vec::new(),
            frontend: false,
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
        let options = Options {
            system: context.system,
            others: &context.global.stats.sockets,
            time_warning: Default::default(),
        };
        let applied = option.apply(&options, &mut bind, word, statement.arg(at + 1));
        if let Some(warning) = options.time_warning.take() {
            let warning = warning.strip_suffix(b"\n").unwrap_or(&warning);
            context.diag.warning(warning);
        }
        applied.map_err(|error| cat(&[b"'stats socket' : '", &error, b"'"]))?;
        at += 1 + option.values;
    }
    Ok(bind)
}
