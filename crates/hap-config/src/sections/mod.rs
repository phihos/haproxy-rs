//! The sections other than `global` and the proxies, one module each.

pub mod acme;
pub mod cache;
pub mod crt_store;
pub mod fcgi_app;
pub mod hardening;
pub mod healthcheck;
pub mod http_errors;
pub mod log_forward;
pub mod log_profile;
pub mod loggers;
pub mod mailers;
pub mod namespaces;
pub mod peers;
pub mod resolvers;
pub mod ring;
pub mod traces;
pub mod userlist;

use crate::diag::ErrorCode;
use crate::parse::{Context, Statement};

/// What these sections configure.
#[derive(Debug, Default)]
pub struct Sections {
    pub peers: peers::PeersSections,
    pub resolvers: resolvers::ResolversSections,
    pub acme: acme::Acme,
    pub caches: cache::Caches,
    pub crt_store: crt_store::CrtStore,
    pub fcgi_apps: fcgi_app::FcgiApps,
    pub hardening: hardening::Profiles,
    pub http_errors: http_errors::HttpErrors,
    pub log_forwards: log_forward::LogForwards,
    pub log_profiles: log_profile::LogProfiles,
    pub loggers: loggers::LoggerSections,
    pub rings: ring::Rings,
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
mod log_tests;
#[cfg(test)]
mod tests;
