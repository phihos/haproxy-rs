//! The parameters of the query string (`promex_parse_uri`): `scope`, `metrics`, `extra-counters`,
//! `no-maint` and `desc-labels`.

use std::collections::HashMap;

use hap_core::hash::xxh32;

pub(super) const GLOBAL: u8 = 1;
pub(super) const FRONTEND: u8 = 2;
pub(super) const LISTENER: u8 = 4;
pub(super) const BACKEND: u8 = 8;
pub(super) const SERVER: u8 = 16;
pub(super) const MODULE: u8 = 32;
const ALL: u8 = GLOBAL | FRONTEND | LISTENER | BACKEND | SERVER | MODULE;

/// What has metrics of its own besides the proxies, in the order of registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Module {
    StickTable,
    Resolver,
}

impl Module {
    pub(super) const ALL: [Module; 2] = [Module::StickTable, Module::Resolver];

    pub(super) fn name(self) -> &'static str {
        match self {
            Module::StickTable => "sticktable",
            Module::Resolver => "resolver",
        }
    }
}

/// The query string asks for something there is not.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct BadRequest;

#[derive(Debug, Default)]
pub(super) struct Query {
    pub scopes: u8,
    /// The modules `scope` names, in its order.
    pub modules: Vec<Module>,
    pub extra_counters: bool,
    pub no_maintenance: bool,
    pub description_labels: bool,
    /// The names `metrics` gives, by their hash: true to leave one out.
    filters: HashMap<u32, bool>,
    /// A name has been asked for, so that no other is shown.
    only_named: bool,
}

/// `url_decode(.., 1)` of a C string: `None` for what it refuses.
fn decode(text: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len());
    let mut rest = text;
    while let [byte, tail @ ..] = rest {
        rest = tail;
        match byte {
            b'+' => out.push(b' '),
            b'%' => {
                let hex = |b: &u8| (*b as char).to_digit(16);
                let [high, low, tail @ ..] = tail else {
                    return None;
                };
                let value = (hex(high)? * 16 + hex(low)?) as u8;
                if value == 0 {
                    return None;
                }
                out.push(value);
                rest = tail;
            }
            _ => out.push(*byte),
        }
    }
    Some(out)
}

/// The query of the request's `uri`: what follows the first `?`.
pub(super) fn parse(uri: &[u8]) -> Result<Query, BadRequest> {
    let mut query = Query::default();
    let mut scopes_named = false;
    let mut rest = match uri.iter().position(|&b| b == b'?') {
        Some(at) => &uri[at + 1..],
        None => &[],
    };
    // C reads a string.
    if let Some(end) = rest.iter().position(|&b| b == 0) {
        rest = &rest[..end];
    }
    let delimiter = |b: &u8| matches!(b, b'=' | b'&' | b'#');
    while !rest.is_empty() && rest[0] != b'#' {
        let end = rest.iter().position(delimiter).unwrap_or(rest.len());
        let key = &rest[..end];
        let found = rest.get(end).copied();
        rest = rest.get(end + 1..).unwrap_or_default();
        let key = decode(key).ok_or(BadRequest)?;
        let value = match found {
            Some(b'=') => {
                let end = rest.iter().position(delimiter).unwrap_or(rest.len());
                let value = &rest[..end];
                let found = rest.get(end).copied();
                rest = match found {
                    Some(b'=') => return Err(BadRequest),
                    Some(b'#') => &[],
                    _ => rest.get(end + 1..).unwrap_or_default(),
                };
                Some(decode(value).ok_or(BadRequest)?)
            }
            Some(b'#') => {
                rest = &[];
                None
            }
            _ => None,
        };
        match key.as_slice() {
            b"scope" => {
                scopes_named = true;
                query.scope(&value.ok_or(BadRequest)?)?;
            }
            b"metrics" => query.metrics(&value.ok_or(BadRequest)?),
            b"extra-counters" => query.extra_counters = true,
            b"no-maint" => query.no_maintenance = true,
            b"desc-labels" => query.description_labels = true,
            _ => {}
        }
    }
    if !scopes_named {
        query.scopes |= ALL;
    }
    Ok(query)
}

impl Query {
    fn scope(&mut self, value: &[u8]) -> Result<(), BadRequest> {
        match value {
            b"" => self.scopes &= !ALL,
            b"*" => self.scopes |= ALL,
            b"global" => self.scopes |= GLOBAL,
            b"server" => self.scopes |= SERVER,
            b"backend" => self.scopes |= BACKEND,
            b"frontend" => self.scopes |= FRONTEND,
            b"listener" => self.scopes |= LISTENER,
            _ => {
                // What begins with the name of a module asks for it.
                let named = Module::ALL
                    .into_iter()
                    .find(|m| value.starts_with(m.name().as_bytes()));
                if let Some(module) = named {
                    self.modules.push(module);
                    self.scopes |= MODULE;
                }
                if self.scopes & MODULE == 0 {
                    return Err(BadRequest);
                }
            }
        }
        Ok(())
    }

    fn metrics(&mut self, value: &[u8]) {
        for name in value.split(|&b| b == b',') {
            let (name, exclude) = match name {
                [] => continue,
                [b'-', name @ ..] => (name, true),
                _ => (name, false),
            };
            if name.is_empty() {
                continue;
            }
            self.only_named |= !exclude;
            self.filters.insert(xxh32(name, 0), exclude);
        }
    }

    /// Whether the metric `prefix` and `name` make is to be left out
    /// (`promex_filter_metric`).
    pub(super) fn filtered(&self, prefix: &str, name: &str) -> bool {
        if self.filters.is_empty() {
            return false;
        }
        let whole = [prefix.as_bytes(), name.as_bytes()].concat();
        match self.filters.get(&xxh32(&whole, 0)) {
            Some(&exclude) => exclude,
            None => self.only_named,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scopes(uri: &str) -> Result<u8, BadRequest> {
        parse(uri.as_bytes()).map(|q| q.scopes)
    }

    #[test]
    fn scopes_are_taken_in_order() {
        assert_eq!(scopes("/m"), Ok(ALL));
        assert_eq!(scopes("/m?scope="), Ok(0));
        assert_eq!(scopes("/m?scope=*&scope="), Ok(0));
        assert_eq!(scopes("/m?scope=&scope=global"), Ok(GLOBAL));
        assert_eq!(
            scopes("/m?scope=frontend&scope=back%65nd"),
            Ok(FRONTEND | BACKEND)
        );
        assert_eq!(scopes("/m?sco%70e=server#&scope=x"), Ok(SERVER));
        assert_eq!(scopes("/m?scope"), Err(BadRequest));
        assert_eq!(scopes("/m?scope=bogus"), Err(BadRequest));
        assert_eq!(scopes("/m?scope=%00"), Err(BadRequest));
        assert_eq!(scopes("/m?x=%4"), Err(BadRequest));
        assert_eq!(scopes("/m?x=a=b"), Err(BadRequest));
        assert_eq!(scopes("/m?x&y&&=z"), Ok(ALL));
    }

    #[test]
    fn a_module_named_lets_unknown_scopes_pass() {
        let query = parse(b"/m?scope=resolvers&scope=bogus&scope=sticktable").unwrap();
        assert_eq!(query.modules, [Module::Resolver, Module::StickTable]);
        assert_eq!(query.scopes, MODULE);
        assert_eq!(scopes("/m?scope=*&scope=bogus"), Ok(ALL));
        assert_eq!(scopes("/m?scope=bogus&scope=*"), Err(BadRequest));
    }

    #[test]
    fn metrics_are_named_or_left_out() {
        let query = parse(b"/m?metrics=-a_b").unwrap();
        assert!(query.filtered("a_", "b"));
        assert!(!query.filtered("a_", "c"));
        let query = parse(b"/m?metrics=a_b%2Cx,,-&metrics=-x").unwrap();
        assert!(!query.filtered("a_", "b"));
        assert!(query.filtered("", "x"));
        assert!(query.filtered("", "y"));
        assert_eq!(parse(b"/m?metrics").unwrap_err(), BadRequest);
    }
}
