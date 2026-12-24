//! The options which choose the health check of a backend.
//! C: tcpcheck.c: proxy_parse_*_opt()

use hap_sample::expr::ArgContext;
use hap_sample::logformat::{self, LogFormat};
use hap_sample::place::val;

use super::{Line2, at_most, lacks, say};
use crate::proxy::Caps;
use crate::proxy::keywords::{Failure, Line, Outcome, alert};
use crate::proxy::sample::with_env;

/// The health check an option asks for.
#[derive(Debug, Clone)]
pub enum Check {
    Tcp,
    Http {
        method: Option<Vec<u8>>,
        uri: Option<Vec<u8>>,
        version: Option<Vec<u8>>,
        host: Option<Box<LogFormat>>,
    },
    Smtp(Vec<u8>),
    Pgsql(Vec<u8>),
    Redis,
    SslHello,
    Ldap,
    Spop,
    Mysql {
        user: Option<Vec<u8>>,
        variant: Vec<u8>,
    },
    External,
}

/// The options that choose a health check.
/// C: tcpcheck.c: proxy_parse_*_opt()
pub(super) fn check_option(line: &mut Line, mut state: Line2) -> Outcome {
    let name = line.statement.arg(1);
    state.warned |= lacks(line, name, Caps::BE);
    let max = match name {
        b"httpchk" => 4,
        b"smtpchk" | b"pgsql-check" => 2,
        b"mysql-check" => 3,
        _ => 0,
    };
    at_most(line, max)?;
    let (first, second) = (line.statement.arg(2), line.statement.arg(3));
    let word = |bytes: &[u8]| (!bytes.is_empty()).then(|| bytes.to_vec());
    let check = match name {
        b"httpchk" => http_check(line)?,
        b"ssl-hello-chk" => Check::SslHello,
        b"redis-check" => Check::Redis,
        b"ldap-check" => Check::Ldap,
        b"spop-check" => Check::Spop,
        b"smtpchk" => {
            let hello = matches!(first, b"EHLO" | b"HELO") && !second.is_empty();
            Check::Smtp(if hello {
                [first, b" ", second].concat()
            } else {
                b"HELO localhost".to_vec()
            })
        }
        b"pgsql-check" => {
            if first.is_empty() || second.is_empty() {
                return Err(alert(&[
                    b"'option ",
                    name,
                    b"' expects 'user <username>' as argument.",
                ]));
            }
            if first != b"user" {
                return Err(alert(&[
                    b"'option ",
                    name,
                    b"' only supports optional values: 'user'.",
                ]));
            }
            Check::Pgsql(second.to_vec())
        }
        b"mysql-check" => {
            // These errors are printed but do not count as fatal.
            let variant = line.statement.arg(4);
            if !first.is_empty() && first != b"user" {
                say(
                    line,
                    &[
                        b"'option mysql-check' only supports optional values: 'user' (got '",
                        first,
                        b"').",
                    ],
                );
                return state.outcome();
            }
            if !first.is_empty() && second.is_empty() {
                say(
                    line,
                    &[b"'option mysql-check user' expects <username> as argument."],
                );
                return state.outcome();
            }
            let variants = [&b""[..], b"post-41", b"pre-41", b"post-80", b"post-80-sha2"];
            if !first.is_empty() && !variants.contains(&variant) {
                say(
                    line,
                    &[
                        b"keyword 'user' only supports 'post-41', 'pre-41', 'post-80' and \
                          'post-80-sha2' (got '",
                        variant,
                        b"').",
                    ],
                );
                return state.outcome();
            }
            Check::Mysql {
                user: word(second),
                variant: variant.to_vec(),
            }
        }
        _ => Check::Tcp,
    };
    line.proxy.options.check = Some(check);
    line.context.not_served(&[b"option ", name].concat());
    state.outcome()
}

/// The request of `option httpchk [[<method>] <uri> [<version> [<host>]]]`.
fn http_check(line: &mut Line) -> Result<Check, Failure> {
    let words = [2, 3, 4, 5].map(|i| line.statement.arg(i));
    let [first, second, version, host] = words;
    let failed = |line: &Line, error: &[u8]| {
        alert(&[b"'option ", line.statement.arg(1), b"' : ", error, b"."])
    };
    if version.windows(2).any(|w| w == b"\r\n") {
        return Err(failed(
            line,
            b"hiding headers or body at the end of the version string is unsupported.Use \
              'http-check send' directive instead.",
        ));
    }
    let word = |bytes: &[u8]| (!bytes.is_empty()).then(|| bytes.to_vec());
    let (method, uri) = if second.is_empty() {
        (None, word(first))
    } else {
        (word(first), word(second))
    };
    let host = match host {
        [] => None,
        text => {
            let format = with_env(line.context, line.proxy, ArgContext::Tck, |env| {
                logformat::compile(text, env, 0, val::BE_CHK_RUL)
            });
            match format {
                Ok(format) => Some(Box::new(format)),
                Err(error) => return Err(failed(line, error.as_bytes())),
            }
        }
    };
    Ok(Check::Http {
        method,
        uri,
        version: word(version),
        host,
    })
}
