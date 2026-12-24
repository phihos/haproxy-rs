//! The `global` section.

use hap_core::fingerprint::best_match;

use crate::diag::ErrorCode;
use crate::parse::{Context, Section, Statement};
use crate::registry;
use crate::text::cat;

pub const SECTION: Section = Section {
    name: "global",
    parse,
    post: None,
};

/// A keyword of the `global` section.
pub struct Keyword {
    pub name: &'static str,
    /// Also applied in the discovery pass, which decides how to start.
    pub discovery: bool,
    pub parse: fn(&mut Context, &Statement) -> Result<(), KeywordError>,
}

/// What a keyword has to complain about; the location is added for it.
pub enum KeywordError {
    Alert(Vec<u8>),
    Warning(Vec<u8>),
}

/// In C's registration order, which decides between equally good suggestions.
pub const KEYWORDS: &[Keyword] = &[
    Keyword {
        name: "presetenv",
        discovery: true,
        parse: set_variable,
    },
    Keyword {
        name: "resetenv",
        discovery: true,
        parse: reset_variables,
    },
    Keyword {
        name: "setenv",
        discovery: true,
        parse: set_variable,
    },
    Keyword {
        name: "unsetenv",
        discovery: true,
        parse: unset_variables,
    },
];

fn parse(context: &mut Context, statement: &Statement) -> ErrorCode {
    let name = statement.arg(0);
    if name == b"global" {
        if statement.arg(1).is_empty() {
            return ErrorCode::empty();
        }
        context.alert(&[
            b" : 'global' cannot handle unexpected argument '",
            statement.arg(1),
            b"'.",
        ]);
        return ErrorCode::ALERT_FATAL;
    }

    if let Some(keyword) = KEYWORDS.iter().find(|k| k.name.as_bytes() == name) {
        if context.discovery && !keyword.discovery {
            return ErrorCode::empty();
        }
        return match (keyword.parse)(context, statement) {
            Ok(()) => ErrorCode::empty(),
            Err(KeywordError::Alert(message)) => {
                context.alert(&[b" : ", &message]);
                ErrorCode::ALERT_FATAL
            }
            Err(KeywordError::Warning(message)) => {
                context.warning(&[b" : ", &message]);
                ErrorCode::WARN
            }
        };
    }

    if context.discovery {
        return ErrorCode::empty();
    }
    let keywords = KEYWORDS.iter().map(|k| k.name.as_bytes());
    let sections = registry::sections().iter().map(|s| s.name.as_bytes());
    match best_match(name, keywords.chain(sections)) {
        Some(best) => context.alert(&[
            b" : unknown keyword '",
            name,
            b"' in 'global' section; did you mean '",
            best,
            b"' maybe ?",
        ]),
        None => context.alert(&[b" : unknown keyword '", name, b"' in 'global' section"]),
    }
    ErrorCode::ALERT_FATAL
}

fn alert(parts: &[&[u8]]) -> KeywordError {
    KeywordError::Alert(cat(parts))
}

/// `setenv` overwrites, `presetenv` only sets what is not set yet.
fn set_variable(context: &mut Context, statement: &Statement) -> Result<(), KeywordError> {
    let (keyword, name, value) = (statement.arg(0), statement.arg(1), statement.arg(2));
    let extra = statement.arg(3);
    if !extra.is_empty() {
        return Err(alert(&[
            b"'",
            keyword,
            b"' cannot handle unexpected argument '",
            extra,
            b"'.",
        ]));
    }
    if name.is_empty() {
        return Err(alert(&[
            b"'",
            keyword,
            b"' expects environment variable name.\n.",
        ]));
    }
    if value.is_empty() {
        return Err(alert(&[
            b"'",
            keyword,
            b"' expects environment variable value for '",
            name,
            b"'.\n.",
        ]));
    }
    context
        .env
        .set(name, value, keyword == b"setenv")
        .map_err(|_| {
            alert(&[
                b"'",
                keyword,
                b"' failed on variable '",
                name,
                b"' : Invalid argument.\n",
            ])
        })
}

fn unset_variables(context: &mut Context, statement: &Statement) -> Result<(), KeywordError> {
    let keyword = statement.arg(0);
    if statement.arg(1).is_empty() {
        return Err(alert(&[
            b"'",
            keyword,
            b"' expects at least one variable name.\n",
        ]));
    }
    for name in statement.args_from(1) {
        context.env.unset(name).map_err(|_| {
            alert(&[
                b"'",
                keyword,
                b"' failed on variable '",
                name,
                b"' : Invalid argument.\n",
            ])
        })?;
    }
    Ok(())
}

fn reset_variables(context: &mut Context, statement: &Statement) -> Result<(), KeywordError> {
    let keep: Vec<&[u8]> = statement.args_from(1).collect();
    context.env.reset(&keep);
    Ok(())
}
