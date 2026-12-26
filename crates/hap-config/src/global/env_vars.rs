//! `setenv`, `presetenv`, `unsetenv` and `resetenv`.

use super::{KeywordError, KeywordResult, alert, too_many};
use crate::env::Unremovable;
use crate::parse::{Context, Statement};
use crate::text::cat;

/// `setenv` overwrites, `presetenv` only sets what is not set yet.
pub(super) fn set(context: &mut Context, statement: &Statement) -> KeywordResult {
    let (keyword, name, value) = (statement.arg(0), statement.arg(1), statement.arg(2));
    too_many(statement, 2)?;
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
        .map_err(|_| failed(keyword, name))
}

pub(super) fn unset(context: &mut Context, statement: &Statement) -> KeywordResult {
    let keyword = statement.arg(0);
    if statement.arg(1).is_empty() {
        return Err(alert(&[
            b"'",
            keyword,
            b"' expects at least one variable name.\n",
        ]));
    }
    for name in statement.args_from(1) {
        context.env.unset(name).map_err(|_| failed(keyword, name))?;
    }
    Ok(())
}

pub(super) fn reset(context: &mut Context, statement: &Statement) -> KeywordResult {
    let keep: Vec<&[u8]> = statement.args_from(1).collect();
    context.env.reset(&keep).map_err(|unremovable| {
        let (what, entry, after): (&[u8], _, &[u8]) = match &unremovable {
            Unremovable::Invalid(entry) => (b"unset invalid variable '", entry, b"'.\n"),
            Unremovable::Refused(entry) => (b"unset variable '", entry, b"' : Invalid argument.\n"),
        };
        let keyword = statement.arg(0);
        KeywordError::Alert(cat(&[b"'", keyword, b"' failed to ", what, entry, after]))
    })
}

fn failed(keyword: &[u8], name: &[u8]) -> KeywordError {
    KeywordError::Alert(cat(&[
        b"'",
        keyword,
        b"' failed on variable '",
        name,
        b"' : Invalid argument.\n",
    ]))
}
