//! `http-hardening` sections: named sets of checks of the HTTP stack.
//! C: http.c: cfg_parse_http_hardening()
//!
//! `bind` and `server` lines that name a profile are not parsed yet; they will
//! find it with [`Profiles::lookup`], which only knows what was declared
//! before the line, as in C.

use hap_core::fingerprint::best_match;
use hap_core::text::invalid_name_char;
use hap_http::h1::Hardening;

use super::too_many_args;
use crate::diag::ErrorCode;
use crate::parse::{Context, Modifier, Section, Statement};
use crate::unserved::Unserved;

pub const SECTION: Section = Section {
    name: "http-hardening",
    parse,
    post: Some(close),
};

/// A declared profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub name: Vec<u8>,
    pub checks: Hardening,
    pub file: Vec<u8>,
    pub line: u32,
}

/// The declared profiles.
#[derive(Debug, Default)]
pub struct Profiles {
    pub declared: Vec<Profile>,
    /// The one whose section is being read.
    current: Option<usize>,
}

/// The sets that may be named besides the single checks.
const GROUPS: [(&str, Hardening); 3] = [
    ("all-reject", Hardening::ALL_REJECT),
    ("all-delete", Hardening::ALL_DELETE),
    ("all", Hardening::ALL),
];

fn keywords() -> impl Iterator<Item = (&'static str, Hardening)> {
    let single = Hardening::KEYWORDS
        .iter()
        .map(|&(name, bit, _)| (name, bit));
    single.chain(GROUPS)
}

/// The keywords as `-dKcfg` lists them: in this order, and a single check with
/// its position, from 1.
pub fn keyword_names() -> impl Iterator<Item = String> {
    keywords().map(|(name, checks)| match checks.0.count_ones() {
        1 => format!("{name} ({})", checks.0.trailing_zeros() + 1),
        _ => name.to_string(),
    })
}

/// The preset of a profile that need not be declared.
fn implicit(name: &[u8]) -> Option<Hardening> {
    match name {
        b"untrusted" => Some(Hardening::UNTRUSTED),
        b"trusted" => Some(Hardening::TRUSTED),
        b"basic-web" => Some(Hardening::BASIC_WEB),
        _ => None,
    }
}

impl Profiles {
    fn declared(&self, name: &[u8]) -> Option<&Profile> {
        self.declared.iter().find(|p| p.name == name)
    }

    /// The checks of the profile called `name` (`http_hardening_lookup()`).
    pub fn lookup(&self, name: &[u8]) -> Option<Hardening> {
        self.declared(name)
            .map(|p| p.checks)
            .or_else(|| implicit(name))
    }
}

fn parse(context: &mut Context, statement: &Statement) -> ErrorCode {
    if statement.arg(0) == b"http-hardening" {
        return header(context, statement);
    }
    let Some(current) = context.sections.hardening.current else {
        context.alert(&[
            b" : '",
            statement.arg(0),
            b"' found outside of an http-hardening section.",
        ]);
        return ErrorCode::ALERT_FATAL;
    };
    let keyword = statement.arg(0);
    if statement.modifier != Modifier::Plain {
        context.alert(&[
            b" : negation or default is not supported for '",
            keyword,
            b"' in http-hardening.",
        ]);
        return ErrorCode::ALERT_FATAL;
    }
    let Some((_, mask)) = keywords().find(|(name, _)| name.as_bytes() == keyword) else {
        let suggestion = best_match(keyword, keywords().map(|(name, _)| name.as_bytes()));
        let name = context.sections.hardening.declared[current].name.clone();
        let mut message = [
            b" : unknown keyword '",
            keyword,
            b"' in http-hardening '",
            &name,
            b"'.",
        ]
        .concat();
        if let Some(best) = suggestion {
            message.extend([b" Maybe you meant '", best, b"' ?"].concat());
        }
        context.alert(&[&message]);
        return ErrorCode::ALERT_FATAL;
    };
    let on = match statement.arg(1) {
        b"on" => true,
        b"off" => false,
        _ => {
            context.alert(&[b" : '", keyword, b"' expects 'on' or 'off'."]);
            return ErrorCode::ALERT_FATAL;
        }
    };
    if let Some(status) = too_many_args(context, statement, 1, 0) {
        return status;
    }
    let checks = &mut context.sections.hardening.declared[current].checks;
    checks.0 = if on {
        checks.0 | mask.0
    } else {
        checks.0 & !mask.0
    };
    ErrorCode::empty()
}

/// `http-hardening <name> [from <name>]`
fn header(context: &mut Context, statement: &Statement) -> ErrorCode {
    let fail = ErrorCode::ALERT | ErrorCode::ABORT;
    let (keyword, name) = (statement.arg(0), statement.arg(1));
    if name.is_empty() {
        context.alert(&[b" : missing name for http-hardening section."]);
        return fail;
    }
    if let Some(bad) = invalid_name_char(name) {
        context.alert(&[
            b" : character '",
            name.get(bad..=bad).unwrap_or_default(),
            b"' is not permitted in '",
            keyword,
            b"' name '",
            name,
            b"'.",
        ]);
        return fail;
    }
    if name == b"auto" {
        context.alert(&[b" : '", keyword, b"' name 'auto' is reserved."]);
        return fail;
    }
    let mut base = None;
    if !statement.arg(2).is_empty() {
        let from = statement.arg(3);
        if statement.arg(2) != b"from" || from.is_empty() {
            context.alert(&[
                b" : '",
                keyword,
                b" ",
                name,
                b"' only supports an optional 'from <name>'.",
            ]);
            return fail;
        }
        if let Some(status) = too_many_args(context, statement, 1, 2) {
            return status | ErrorCode::ABORT;
        }
        let Some(checks) = context.sections.hardening.lookup(from) else {
            context.alert(&[
                b" : '",
                keyword,
                b" ",
                name,
                b"' cannot inherit from '",
                from,
                b"' (not found).",
            ]);
            return fail;
        };
        base = Some(checks);
    }
    let profiles = &context.sections.hardening;
    if let Some(other) = profiles.declared(name) {
        let place = format!("{}).", other.line);
        let message = [
            b" : http-hardening '",
            name,
            b"' has same name as another one (declared at ",
            &other.file,
            b":",
            place.as_bytes(),
        ]
        .concat();
        context.alert(&[&message]);
        return fail;
    }
    // The implicit `untrusted` and `trusted` are declared in place, so they
    // cannot be their own base; a `basic-web` section is a new profile that
    // starts empty.
    let preset = matches!(name, b"untrusted" | b"trusted");
    if preset && base.is_some() && statement.arg(3) == name {
        context.alert(&[
            b" : http-hardening '",
            name,
            b"' cannot inherit from itself.",
        ]);
        return fail;
    }
    let checks = base.unwrap_or(match name {
        b"untrusted" => Hardening::UNTRUSTED,
        b"trusted" => Hardening::TRUSTED,
        _ => Hardening::NONE,
    });
    let profile = Profile {
        name: name.to_vec(),
        checks,
        file: context.file.to_vec(),
        line: context.line,
    };
    let profiles = &mut context.sections.hardening;
    profiles.current = Some(profiles.declared.len());
    profiles.declared.push(profile);
    ErrorCode::empty()
}

fn close(context: &mut Context) -> ErrorCode {
    context.sections.hardening.current = None;
    ErrorCode::empty()
}

impl Profiles {
    /// Connections without a named profile take `trusted` or `untrusted` by
    /// their source address, which the runtime does with the presets only: a
    /// section changing one of them is not served.
    pub(crate) fn report_unserved(&self, unserved: &mut Unserved) {
        for profile in &self.declared {
            let changed = match profile.name.as_slice() {
                b"untrusted" => profile.checks != Hardening::UNTRUSTED,
                b"trusted" => profile.checks != Hardening::TRUSTED,
                _ => false,
            };
            if changed {
                let keyword = [b"http-hardening ", profile.name.as_slice()].concat();
                unserved.add(&keyword, &profile.file, profile.line);
            }
        }
    }
}
