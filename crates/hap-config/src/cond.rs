//! The condition language of `.if`, `.elif` and `-cc`.
//!
//! An expression is `and-list || and-list`, a list is `term && term`, and a
//! term is a number, a parenthesized expression or a predicate call, each
//! optionally negated.

use hap_core::msg;
use std::cmp::Ordering;

use hap_core::args::parse_str_args;
use hap_core::features;
use hap_core::number::strtol;
use hap_core::version;

use crate::env::Environment;
use crate::lexer::{self, Errors, InvalidVariable, Syntax};
use crate::text::cat;

/// Most nesting and chaining of a condition (`MAX_CFG_RECURSION`).
const MAX_DEPTH: u32 = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Predicate {
    Defined,
    Feature,
    StrEq,
    StrNeq,
    StrStr,
    VersionAtLeast,
    VersionBefore,
    OpensslAtLeast,
    OpensslBefore,
    SslLibNameStartsWith,
    AwsLcAtLeast,
    AwsLcBefore,
    Enabled,
    FipsMode,
}

/// Name, predicate and number of arguments, all of which are mandatory.
const PREDICATES: &[(&str, Predicate, usize)] = &[
    ("defined", Predicate::Defined, 1),
    ("feature", Predicate::Feature, 1),
    ("streq", Predicate::StrEq, 2),
    ("strneq", Predicate::StrNeq, 2),
    ("strstr", Predicate::StrStr, 2),
    ("version_atleast", Predicate::VersionAtLeast, 1),
    ("version_before", Predicate::VersionBefore, 1),
    ("openssl_version_atleast", Predicate::OpensslAtLeast, 1),
    ("openssl_version_before", Predicate::OpensslBefore, 1),
    ("ssllib_name_startswith", Predicate::SslLibNameStartsWith, 1),
    ("awslc_api_atleast", Predicate::AwsLcAtLeast, 1),
    ("awslc_api_before", Predicate::AwsLcBefore, 1),
    ("enabled", Predicate::Enabled, 1),
    ("fips_mode", Predicate::FipsMode, 0),
];

/// What the command line changed about the runtime options `enabled()` reports.
#[derive(Debug, Default, Clone)]
pub struct Switches {
    /// Names of `features::RUNTIME_OPTIONS` turned off.
    pub disabled: Vec<&'static str>,
    /// `-dV`
    pub ssl_verify_none: bool,
}

/// What conditions can ask about.
#[derive(Debug, Clone)]
pub struct Facts {
    /// `+NAME -NAME ...`
    pub features: String,
    pub openssl: bool,
    pub switches: Switches,
}

impl Facts {
    /// The facts about this build.
    pub fn of_this_build(switches: Switches) -> Self {
        Self {
            features: features::list(),
            openssl: features::has("OPENSSL"),
            switches,
        }
    }

    /// The first `+` or `-` in front of a whole name decides.
    fn has_feature(&self, name: &[u8]) -> bool {
        let list = self.features.as_bytes();
        let mut from = 0;
        while from < list.len() {
            let found = if name.is_empty() {
                Some(from)
            } else {
                list[from..]
                    .windows(name.len())
                    .position(|w| w == name)
                    .map(|i| from + i)
            };
            let Some(at) = found else {
                break;
            };
            if at > 0 && matches!(list.get(at + name.len()), None | Some(b' ')) {
                match list[at - 1] {
                    b'+' => return true,
                    b'-' => return false,
                    _ => {}
                }
            }
            from = at + 1;
        }
        false
    }

    fn enabled(&self, name: &[u8]) -> bool {
        if name == b"SERVER-SSL-VERIFY-NONE" {
            return self.switches.ssl_verify_none;
        }
        features::RUNTIME_OPTIONS
            .iter()
            .any(|&(n, on)| on && n.as_bytes() == name && !self.switches.disabled.contains(&n))
    }
}

#[derive(Debug)]
enum Term {
    Constant(bool),
    Group(Expression),
    Call {
        name: &'static str,
        predicate: Predicate,
        args: Vec<Vec<u8>>,
    },
}

#[derive(Debug)]
struct Negatable {
    negate: bool,
    term: Term,
}

/// Alternatives of conjunctions.
#[derive(Debug)]
struct Expression(Vec<Vec<Negatable>>);

/// Why a condition was rejected.
#[derive(Debug, PartialEq, Eq)]
pub struct CondError {
    pub message: Vec<u8>,
    /// Offset of the first bad byte of the condition.
    pub at: usize,
}

struct Parser<'a> {
    text: &'a [u8],
    pos: usize,
}

impl Parser<'_> {
    fn peek(&self) -> u8 {
        self.text.get(self.pos).copied().unwrap_or(0)
    }

    fn rest(&self, from: usize) -> &[u8] {
        self.text.get(from..).unwrap_or_default()
    }

    fn skip_blanks(&mut self) {
        while matches!(self.peek(), b' ' | b'\t') {
            self.pos += 1;
        }
    }

    fn error(&self, what: &str, from: usize) -> CondError {
        CondError {
            message: cat(&[what.as_bytes(), b" '", self.rest(from), b"'"]),
            at: from,
        }
    }

    /// `Ok(None)` when there is nothing to parse.
    fn expression(&mut self, depth: u32) -> Result<Option<Expression>, CondError> {
        let mut alternatives = Vec::new();
        let mut depth = depth;
        loop {
            if self.peek() == 0 {
                return Ok(None);
            }
            if depth == 0 {
                return Err(self.error("unparsable conditional expression", self.pos));
            }
            let Some(list) = self.conjunction(depth - 1)? else {
                return Err(self.error("unparsable conditional expression", self.pos));
            };
            alternatives.push(list);
            self.skip_blanks();
            if !self.rest(self.pos).starts_with(b"||") {
                return Ok(Some(Expression(alternatives)));
            }
            // Where an empty right side is reported.
            let operator = self.pos;
            self.pos += 2;
            self.skip_blanks();
            if self.peek() == 0 {
                self.pos = operator;
                return Ok(None);
            }
            depth -= 1;
        }
    }

    /// On `Ok(None)` the position is where parsing stopped.
    fn conjunction(&mut self, depth: u32) -> Result<Option<Vec<Negatable>>, CondError> {
        let mut terms = Vec::new();
        let mut depth = depth;
        loop {
            if self.peek() == 0 {
                return Ok(None);
            }
            if depth == 0 {
                return Err(self.error("unparsable conditional sub-expression", self.pos));
            }
            let start = self.pos;
            let Some(term) = self.term(depth - 1)? else {
                return Err(self.error("unparsable conditional sub-expression", start));
            };
            terms.push(term);
            self.skip_blanks();
            if !self.rest(self.pos).starts_with(b"&&") {
                return Ok(Some(terms));
            }
            let operator = self.pos;
            self.pos += 2;
            self.skip_blanks();
            if self.peek() == 0 {
                self.pos = operator;
                return Ok(None);
            }
            depth -= 1;
        }
    }

    fn term(&mut self, depth: u32) -> Result<Option<Negatable>, CondError> {
        let start = self.pos;
        self.skip_blanks();
        if self.peek() == 0 {
            self.pos = start;
            return Ok(None);
        }
        let unparsable = "unparsable conditional expression";
        if depth == 0 {
            return Err(self.error(unparsable, start));
        }
        let mut negate = false;
        while self.peek() == b'!' {
            negate = !negate;
            self.pos += 1;
            self.skip_blanks();
        }

        let (value, used) = strtol(self.rest(self.pos), 0);
        if used > 0 {
            self.pos += used;
            let term = Term::Constant(value != 0);
            return Ok(Some(Negatable { negate, term }));
        }

        if self.peek() == b'(' {
            self.pos += 1;
            self.skip_blanks();
            let Some(inner) = self.expression(depth - 1)? else {
                return Err(self.error(unparsable, start));
            };
            self.skip_blanks();
            if self.peek() != b')' {
                return Err(self.error("expected ')' after conditional expression", start));
            }
            self.pos += 1;
            self.skip_blanks();
            let term = Term::Group(inner);
            return Ok(Some(Negatable { negate, term }));
        }

        let rest = self.rest(self.pos);
        let length = rest
            .iter()
            .position(|&c| c == b' ' || c == b'(')
            .unwrap_or(rest.len());
        let Some(&(name, predicate, count)) = PREDICATES
            .iter()
            .find(|p| p.0.as_bytes() == &rest[..length])
        else {
            return Err(self.error(unparsable, start));
        };
        self.pos += length;
        match parse_str_args(self.rest(self.pos), count, count) {
            Ok((args, used)) => {
                self.pos += used;
                let term = Term::Call {
                    name,
                    predicate,
                    args,
                };
                Ok(Some(Negatable { negate, term }))
            }
            Err(e) => {
                let context = msg!(
                    " in argument {} of predicate '{}' used in conditional expression",
                    e.arg,
                    name
                );
                Err(CondError {
                    message: cat(&[&e.message, context.as_slice()]),
                    at: self.pos + e.at,
                })
            }
        }
    }
}

/// OpenSSL's version number for a version string, `None` if it is not one.
fn openssl_version_number(text: &[u8]) -> Option<u32> {
    let mut pos = 0;
    let part = |pos: &mut usize, max: i64| {
        let (n, used) = strtol(text.get(*pos..).unwrap_or_default(), 10);
        *pos += used;
        (0..=max).contains(&n).then_some(n as u32)
    };
    let major = part(&mut pos, 0xf)?;
    if text.get(pos) != Some(&b'.') {
        return None;
    }
    pos += 1;
    let minor = part(&mut pos, 0xff)?;
    if text.get(pos) != Some(&b'.') {
        return None;
    }
    pos += 1;
    let fix = part(&mut pos, 0xff)?;
    let rest = text.get(pos..).unwrap_or_default();
    let (patch, status) = if rest.is_empty() {
        (0, 0xf)
    } else if let Some(tag) = rest.strip_prefix(b"-") {
        match tag.strip_prefix(b"beta") {
            Some(number) => {
                let (n, _) = strtol(number, 10);
                (0, u32::try_from(n).ok().filter(|&n| n <= 14)?)
            }
            None => (0, 0),
        }
    } else {
        let letters = rest.iter().fold(1u32, |sum, &c| {
            sum.wrapping_add(u32::from(c & !0x20).wrapping_sub(u32::from(b'A')))
        });
        (letters, 0xf)
    };
    let number = (major << 28) | (minor << 20) | (fix << 12) | ((patch & 0xff) << 4) | status;
    (number != 0).then_some(number)
}

struct Evaluator<'a> {
    env: &'a Environment,
    facts: &'a Facts,
}

impl Evaluator<'_> {
    fn expression(&self, expression: &Expression) -> Result<bool, Vec<u8>> {
        for conjunction in &expression.0 {
            let mut all = true;
            for term in conjunction {
                if !self.term(term)? {
                    all = false;
                    break;
                }
            }
            if all {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn term(&self, term: &Negatable) -> Result<bool, Vec<u8>> {
        let value = match &term.term {
            Term::Constant(value) => *value,
            Term::Group(inner) => self.expression(inner)?,
            Term::Call {
                name,
                predicate,
                args,
            } => self.call(name, *predicate, args)?,
        };
        Ok(value != term.negate)
    }

    fn call(&self, name: &str, predicate: Predicate, args: &[Vec<u8>]) -> Result<bool, Vec<u8>> {
        let arg = |i: usize| args.get(i).map_or(&[][..], Vec::as_slice);
        let invalid = || {
            let start = msg!(
                "invalid argument to conditional expression predicate '{}': '",
                name
            );
            cat(&[start.as_slice(), arg(0), b"'"])
        };
        let current = || version::compare(version::version(), arg(0));
        // How the given version compares with OpenSSL's.
        let openssl = || {
            let number = openssl_version_number(arg(0)).filter(|_| self.facts.openssl);
            number
                .map(|n| n.cmp(&features::OPENSSL_VERSION_NUMBER))
                .ok_or_else(invalid)
        };
        Ok(match predicate {
            Predicate::Defined => self.env.get(arg(0)).is_some(),
            Predicate::Feature => self.facts.has_feature(arg(0)),
            Predicate::StrEq => arg(0) == arg(1),
            Predicate::StrNeq => arg(0) != arg(1),
            Predicate::StrStr => {
                arg(1).is_empty() || arg(0).windows(arg(1).len()).any(|w| w == arg(1))
            }
            // An unparsable version counts as older.
            Predicate::VersionAtLeast => current() != Some(Ordering::Greater),
            Predicate::VersionBefore => current() == Some(Ordering::Greater),
            Predicate::OpensslAtLeast => openssl()? != Ordering::Greater,
            Predicate::OpensslBefore => openssl()? == Ordering::Greater,
            Predicate::SslLibNameStartsWith => {
                self.facts.openssl
                    && features::OPENSSL_VERSION_TEXT
                        .as_bytes()
                        .starts_with(arg(0))
            }
            // The library offered is never AWS-LC.
            Predicate::AwsLcAtLeast | Predicate::AwsLcBefore => return Err(invalid()),
            Predicate::Enabled => self.facts.enabled(arg(0)),
            Predicate::FipsMode => false,
        })
    }
}

/// Evaluates a condition. An empty one is false.
pub fn evaluate(text: &[u8], env: &Environment, facts: &Facts) -> Result<bool, CondError> {
    let text = crate::text::c_str(text);
    if text.is_empty() {
        return Ok(false);
    }
    let mut parser = Parser { text, pos: 0 };
    let Some(expression) = parser.expression(MAX_DEPTH)? else {
        return Err(CondError {
            message: cat(&[b"unparsable conditional expression '", text, b"'"]),
            at: parser.pos,
        });
    };
    parser.skip_blanks();
    if parser.peek() != 0 {
        let found = [parser.peek()];
        return Err(CondError {
            message: cat(&[
                b"unexpected character '",
                &found,
                b"' at the end of conditional expression '",
                text,
                b"'",
            ]),
            at: parser.pos,
        });
    }
    Evaluator { env, facts }
        .expression(&expression)
        .map_err(|message| CondError {
            message,
            at: parser.pos,
        })
}

/// Evaluates the argument of `-cc`: tokenized like a configuration line, in
/// place, then read as one condition. `Err` is the message to report.
pub fn check(condition: &[u8], env: &Environment, facts: &Facts) -> Result<bool, Vec<u8>> {
    let mut line = condition.to_vec();
    let max_out = line.len() + 1;
    let lookup = |name: &[u8]| match name {
        b".LINE" => Ok(Some(b"0".to_vec())),
        b".FILE" | b".SECTION" => Ok(None),
        [b'.', ..] => Err(InvalidVariable),
        _ => Ok(env.get(name).map(<[u8]>::to_vec)),
    };
    let syntax = Syntax::all() - Syntax::COMMENTS;
    let parsed = lexer::parse_line(&mut line, None, max_out, syntax, &lookup);
    let errors = [
        (
            Errors::UNMATCHED_QUOTE,
            "Syntax Error in condition: Unmatched quote.",
        ),
        (
            Errors::BAD_HEX,
            "Syntax Error in condition: Truncated or invalid hexadecimal sequence.",
        ),
        (Errors::TOO_LARGE, "Error in condition: Line too long."),
        (
            Errors::TOO_MANY_WORDS,
            "Error in condition: Too many words.",
        ),
        (
            Errors::all(),
            "Unhandled error in condition, please report this to the developers.",
        ),
    ];
    if let Some((_, message)) = errors.iter().find(|(e, _)| parsed.errors.intersects(*e)) {
        return Err(message.as_bytes().to_vec());
    }
    // The words become one expression again.
    line.truncate(parsed.out_len.saturating_sub(1));
    for c in &mut line {
        if *c == 0 {
            *c = b' ';
        }
    }
    evaluate(&line, env, facts).map_err(|e| cat(&[b"Failed to evaluate condition: ", &e.message]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(text: &str) -> Result<bool, (String, usize)> {
        let env = Environment::new([(b"HOME".to_vec(), b"/root".to_vec())]);
        let facts = Facts::of_this_build(Switches::default());
        evaluate(text.as_bytes(), &env, &facts)
            .map_err(|e| (String::from_utf8(e.message).unwrap(), e.at))
    }

    fn error(text: &str) -> String {
        run(text).unwrap_err().0
    }

    // Expected results were all observed with the reference binary.
    #[test]
    fn values() {
        for text in [
            "1",
            "-1",
            "!0",
            "!!1",
            "0 || 1",
            "1 && (0 || 1)",
            "defined(HOME)",
            "defined(HOME)&&1",
            "streq(a,a)",
            "strneq(a,b)",
            "strstr(abc,bc)",
            "feature(THREAD)",
            "version_atleast(3.6-dev1)",
            "version_atleast(abc)",
            "version_before(3.7)",
            "feature(OPENSSL)",
            "ssllib_name_startswith(OpenSSL)",
        ] {
            assert_eq!(run(text), Ok(true), "{text}");
        }
        for text in [
            "",
            "  0",
            "0",
            "defined",
            "defined(NOPE_X)",
            "fips_mode",
            "fips_mode()",
            "streq('a\\',b)",
            "feature(NO_SUCH)",
            "feature(HREAD)",
            "enabled(FOO)",
            "0 && openssl_version_atleast(zz)",
        ] {
            assert_eq!(run(text), Ok(false), "{text}");
        }
    }

    #[test]
    fn errors() {
        let unparsable = "unparsable conditional expression";
        assert_eq!(run("1 &&"), Err((format!("{unparsable} '&&'"), 2)));
        assert_eq!(run("1 ||"), Err((format!("{unparsable} '1 ||'"), 2)));
        assert_eq!(error("&&"), format!("{unparsable} '&&'"));
        assert_eq!(error("!"), format!("{unparsable} '!'"));
        assert_eq!(error("()"), format!("{unparsable} ')'"));
        assert_eq!(error("foo"), format!("{unparsable} 'foo'"));
        assert_eq!(run("1 && foo"), Err((format!("{unparsable} 'foo'"), 5)));
        assert_eq!(error("  "), "unparsable conditional sub-expression '  '");
        assert_eq!(
            error("(1"),
            "expected ')' after conditional expression '(1'"
        );
        assert_eq!(
            run("1 1"),
            Err((
                "unexpected character '1' at the end of conditional expression '1 1'".into(),
                2
            ))
        );
        assert_eq!(
            error("defined (HOME)"),
            "unexpected character '(' at the end of conditional expression 'defined (HOME)'"
        );
        assert_eq!(
            run("streq(a)"),
            Err((
                "missing arguments (got 1/2), type 'string' expected in argument 1 of predicate 'streq' \
                 used in conditional expression"
                    .into(),
                7
            ))
        );
        assert_eq!(
            error("openssl_version_atleast(zz)"),
            "invalid argument to conditional expression predicate 'openssl_version_atleast': 'zz'"
        );
        assert_eq!(
            error("awslc_api_before(3)"),
            "invalid argument to conditional expression predicate 'awslc_api_before': '3'"
        );
    }

    #[test]
    fn with_openssl() {
        let mut facts = Facts::of_this_build(Switches::default());
        facts.openssl = true;
        let env = Environment::default();
        let run = |text: &str| evaluate(text.as_bytes(), &env, &facts);
        // What the reference built with OpenSSL answers, odd as it looks.
        for (version, atleast) in [
            ("3.5.0", true),
            ("3.5.0-beta1", true),
            ("3.5.0a", true),
            ("3.4.9", true),
            ("1.1.1w", true),
            ("3.0.13", true),
            ("3.5.1", false),
            ("3.5.10", false),
            ("3.6.0", false),
        ] {
            let text = format!("openssl_version_atleast({version})");
            assert_eq!(run(&text), Ok(atleast), "{version}");
        }
        assert_eq!(run("openssl_version_before(3.6.0)"), Ok(true));
        assert!(run("openssl_version_atleast(3.0)").is_err());
        assert_eq!(run("ssllib_name_startswith(OpenSSL)"), Ok(true));
        assert_eq!(run("ssllib_name_startswith(AWS-LC)"), Ok(false));
        assert!(run("openssl_version_atleast(3)").is_err());
    }

    #[test]
    fn depth_is_limited() {
        let deep = format!("{}1{}", "(".repeat(400), ")".repeat(400));
        assert!(run(&deep).is_err());
        let shallow = format!("{}1{}", "(".repeat(300), ")".repeat(300));
        assert_eq!(run(&shallow), Ok(true));
        assert!(run(&vec!["1"; 2000].join("&&")).is_err());
    }
}
