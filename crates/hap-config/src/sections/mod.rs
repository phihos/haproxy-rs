//! The sections other than `global` and the proxies, one module each.

pub mod cache;
pub mod hardening;
pub mod healthcheck;
pub mod http_errors;
pub mod mailers;
pub mod namespaces;
pub mod traces;
pub mod userlist;

use crate::diag::ErrorCode;
use crate::parse::{Context, Statement};

/// What these sections configure.
#[derive(Debug, Default)]
pub struct Sections {
    pub caches: cache::Caches,
    pub hardening: hardening::Profiles,
    pub http_errors: http_errors::HttpErrors,
    pub mailers: mailers::Mailers,
    pub namespaces: namespaces::Namespaces,
    pub traces: traces::Traces,
    pub userlists: userlist::Userlists,
}

/// `'<words>' cannot handle unexpected argument '<word>'.` if there is more
/// than `max` arguments after word `index` (`alertif_too_many_args_idx()`).
fn too_many_args(
    context: &mut Context,
    statement: &Statement,
    max: usize,
    index: usize,
) -> Option<ErrorCode> {
    let extra = statement.arg(index + max + 1);
    if extra.is_empty() {
        return None;
    }
    let words: Vec<&[u8]> = (0..=index).map(|i| statement.arg(i)).collect();
    context.alert(&[
        b" : '",
        &words.join(&b' '),
        b"' cannot handle unexpected argument '",
        extra,
        b"'.",
    ]);
    Some(ErrorCode::ALERT_FATAL)
}

#[cfg(test)]
mod tests;
