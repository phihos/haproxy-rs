//! `http-hardening` sections: named sets of checks of the HTTP stack.
//! C: http.c: cfg_parse_http_hardening()
//!
//! `bind` and `server` lines that name a profile are not parsed yet; they will
//! find it with [`Profiles::lookup`], which only knows what was declared
//! before the line, as in C.

use hap_core::fingerprint::best_match;
use hap_core::msg;
use hap_core::text::invalid_name_char;
use hap_http::h1::{Hardening, LiveHardening};
use std::fmt::Write as _;

use super::too_many_args;
use crate::diag::ErrorCode;
use crate::parse::{Context, Modifier, Section, Statement};

pub const SECTION: Section = Section {
    name: "http-hardening",
    parse,
    post: Some(close),
};

/// A declared profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub name: Vec<u8>,
    pub checks: LiveHardening,
    pub file: Vec<u8>,
    pub line: u32,
}

/// The declared profiles.
#[derive(Debug, Clone)]
pub struct Profiles {
    pub declared: Vec<Profile>,
    /// `untrusted`, `trusted` and `basic-web`, for where they are not declared.
    implicit: [LiveHardening; 3],
    /// The one whose section is being read.
    current: Option<usize>,
}

impl Default for Profiles {
    fn default() -> Profiles {
        Profiles {
            declared: Vec::new(),
            implicit: IMPLICIT.map(|(_, checks)| LiveHardening::new(checks)),
            current: None,
        }
    }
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

/// What `-dH` prints for the comma-separated `classes`, all of them without any (`http_dump_settings`). C never
/// gets past a comma; here each class is taken in turn.
pub fn dump_settings(classes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let everything: &[u8] = b"*";
    let mut all = classes.is_empty();
    let classes = if all { everything } else { classes };
    for class in classes.split(|&c| c == b',').filter(|c| !c.is_empty()) {
        // C compares as much as the class is long, so any beginning of a name will do.
        let is = |name: &[u8]| name.starts_with(class);
        if is(b"help") {
            out.extend_from_slice(b"# List of supported HTTP classes:\n");
            out.extend_from_slice(b"harden: list all hardening profiles\n");
            continue;
        }
        all |= is(b"all");
        if all || is(b"harden") {
            out.extend_from_slice(default_profiles().as_bytes());
        }
    }
    out
}

/// The checks of the profiles which need no declaration.
fn default_profiles() -> String {
    let width = keywords().map(|(name, _)| name.len()).max().unwrap_or(0) + 2;
    let mut text = String::from("# List of HTTP hardening profiles, and default settings:\n");
    let profiles = [
        ("trusted", Hardening::TRUSTED),
        ("untrusted", Hardening::UNTRUSTED),
        ("basic-web", Hardening::BASIC_WEB),
    ];
    for (at, (profile, checks)) in profiles.into_iter().enumerate() {
        if at > 0 {
            text.push('\n');
        }
        let _ = writeln!(text, "http-hardening {profile}");
        if checks.0 == 0 {
            text.push_str("\tall off\n");
            continue;
        }
        for &(name, bit, _) in Hardening::KEYWORDS {
            let state = if checks.0 & bit.0 != 0 { "on" } else { "off" };
            let _ = writeln!(text, "\t{name:<width$} {state}");
        }
    }
    text
}

/// The keywords as `-dKcfg` lists them: in this order, and a single check with
/// its position, from 1.
pub fn keyword_names() -> impl Iterator<Item = String> {
    keywords().map(|(name, checks)| match checks.0.count_ones() {
        1 => format!("{name} ({})", checks.0.trailing_zeros() + 1),
        _ => name.to_string(),
    })
}

/// The profiles that need not be declared, in the order C lists them in.
const IMPLICIT: [(&str, Hardening); 3] = [
    ("untrusted", Hardening::UNTRUSTED),
    ("trusted", Hardening::TRUSTED),
    ("basic-web", Hardening::BASIC_WEB),
];

impl Profiles {
    fn declared(&self, name: &[u8]) -> Option<&Profile> {
        self.declared.iter().find(|p| p.name == name)
    }

    /// The checks of the profile called `name` (`http_hardening_lookup()`).
    pub fn lookup(&self, name: &[u8]) -> Option<LiveHardening> {
        self.declared(name)
            .map(|p| p.checks.clone())
            .or_else(|| self.implicit(name))
    }

    fn implicit(&self, name: &[u8]) -> Option<LiveHardening> {
        let at = IMPLICIT.iter().position(|(n, _)| n.as_bytes() == name)?;
        Some(self.implicit[at].clone())
    }

    /// The names `show http-hardening` lists: the implicit ones which are not
    /// declared, then the declared ones by name.
    pub fn listed(&self) -> (Vec<&'static str>, Vec<&[u8]>) {
        let implicit = IMPLICIT
            .iter()
            .filter(|(name, _)| self.declared(name.as_bytes()).is_none())
            .map(|&(name, _)| name)
            .collect();
        let mut declared: Vec<&[u8]> = self.declared.iter().map(|p| &p.name[..]).collect();
        declared.sort_unstable();
        (implicit, declared)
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
    context.sections.hardening.declared[current]
        .checks
        .set(mask, on);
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
        base = Some(checks.get());
    }
    let profiles = &context.sections.hardening;
    if let Some(other) = profiles.declared(name) {
        let place = msg!("{}).", other.line);
        let message = [
            b" : http-hardening '",
            name,
            b"' has same name as another one (declared at ",
            &other.file,
            b":",
            place.as_slice(),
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
        checks: LiveHardening::new(checks),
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
    /// What connections without a named profile take, by their source
    /// address: `trusted` and `untrusted` as they ended up.
    pub(crate) fn presets(&self) -> (LiveHardening, LiveHardening) {
        let checks = |name: &[u8]| self.lookup(name).unwrap_or_default();
        (checks(b"trusted"), checks(b"untrusted"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classes_are_matched_by_their_beginning() {
        let dumped = |classes: &str| String::from_utf8(dump_settings(classes.as_bytes())).unwrap();
        for classes in ["", "a", "har", "harden", "all", "x,harden"] {
            let text = dumped(classes);
            assert!(
                text.starts_with("# List of HTTP hardening profiles"),
                "{classes}"
            );
            assert!(text.contains("\tall off\n"), "{classes}");
            assert!(text.contains("\treject-lowercase-method              on\n"));
        }
        assert!(dumped("h").starts_with("# List of supported HTTP classes:\n"));
        for classes in ["x", "hardenx", "allx"] {
            assert_eq!(dumped(classes), "", "{classes}");
        }
    }
}
