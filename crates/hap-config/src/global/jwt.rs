//! The global settings of the JWT converters: `jwt.allow_none_alg` (jwt.c) and
//! the algorithms and encodings `jwt_decrypt_*` takes (jwe.c).

use super::{KeywordError, KeywordResult, alert};
use crate::parse::{Context, Statement};

/// `jwe_algs_dflt`: the name and whether it is taken by default.
pub const ALGORITHMS: &[(&str, bool)] = &[
    // Disabled as RFC 8725 section 3.2 suggests.
    ("RSA1_5", false),
    ("RSA-OAEP", true),
    ("RSA-OAEP-256", true),
    ("A128KW", true),
    ("A192KW", true),
    ("A256KW", true),
    ("dir", true),
    ("ECDH-ES", true),
    ("ECDH-ES+A128KW", true),
    ("ECDH-ES+A192KW", true),
    ("ECDH-ES+A256KW", true),
    ("A128GCMKW", true),
    ("A192GCMKW", true),
    ("A256GCMKW", true),
    ("PBES2-HS256+A128KW", false),
    ("PBES2-HS384+A192KW", false),
    ("PBES2-HS512+A256KW", false),
];

/// `jwe_encodings_dflt`
pub const ENCODINGS: &[(&str, bool)] = &[
    ("A128CBC-HS256", true),
    ("A192CBC-HS384", true),
    ("A256CBC-HS512", true),
    ("A128GCM", true),
    ("A192GCM", true),
    ("A256GCM", true),
];

/// What the JWT converters are told. They are not answered yet, so a start
/// with one is refused and these have no effect so far.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JwtSettings {
    /// `jwt_verify` takes tokens signed with `none`.
    pub allow_none_alg: bool,
    /// By the order of [`ALGORITHMS`].
    pub algorithms: Vec<bool>,
    /// By the order of [`ENCODINGS`].
    pub encodings: Vec<bool>,
}

impl Default for JwtSettings {
    fn default() -> Self {
        let defaults = |table: &[(&str, bool)]| table.iter().map(|e| e.1).collect();
        Self {
            allow_none_alg: false,
            algorithms: defaults(ALGORITHMS),
            encodings: defaults(ENCODINGS),
        }
    }
}

pub(super) fn allow_none_alg(context: &mut Context, statement: &Statement) -> KeywordResult {
    if !statement.arg(1).is_empty() {
        // C puts the location into its message a second time.
        let mut message = context.located(&[b": keyword '", statement.arg(0)]);
        message.extend_from_slice(b"' in 'global' section does not take any arguments.\n");
        return Err(KeywordError::Alert(message));
    }
    context.global.jwt.allow_none_alg = true;
    Ok(())
}

/// `jwe_parse_global_alg_enc_list()`: only what is listed stays enabled.
pub(super) fn decrypt_list(context: &mut Context, statement: &Statement) -> KeywordResult {
    let jwt = &mut context.global.jwt;
    let (table, enabled) = if statement.arg(0) == b"jwt.decrypt_alg_list" {
        (ALGORITHMS, &mut jwt.algorithms)
    } else {
        (ENCODINGS, &mut jwt.encodings)
    };
    enabled.fill(false);
    let mut rest = statement.arg(1);
    while !rest.is_empty() {
        let (word, after) = match rest.iter().position(|&c| c == b':') {
            Some(at) => (&rest[..at], &rest[at + 1..]),
            None => (rest, &rest[rest.len()..]),
        };
        rest = after;
        let (word, value) = match word.strip_prefix(b"!") {
            Some(word) => (word, false),
            None => (word, true),
        };
        // `ALL` enables all of them, `!ALL` too.
        if word == b"ALL" {
            enabled.fill(true);
            continue;
        }
        let Some(at) = table.iter().position(|e| e.0.as_bytes() == word) else {
            return Err(alert(&[b"Unknown algorithm/encoding ", word, b"\n"]));
        };
        enabled[at] = value;
    }
    Ok(())
}
