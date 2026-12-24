//! The parenthesized argument list after a keyword, such as `(a,"b c")`.
//! Only string arguments exist so far.

/// C's `tune.bufsize`: an argument cannot be longer than this minus one.
const MAX_ARG: usize = 16383;

/// Why a list was rejected.
#[derive(Debug, PartialEq, Eq)]
pub struct ArgError {
    pub message: Vec<u8>,
    /// Number of the argument that is at fault, as C counts it.
    pub arg: usize,
    /// How much of the input was consumed.
    pub at: usize,
}

/// Parses up to `max` string arguments, at least `min`, from `input`, which
/// starts right after the keyword. Returns the arguments and how many bytes
/// were consumed. Without a leading `(` there is one empty argument if one is
/// mandatory, none otherwise.
pub fn parse_str_args(
    input: &[u8],
    min: usize,
    max: usize,
) -> Result<(Vec<Vec<u8>>, usize), ArgError> {
    let at = |i: usize| input.get(i).copied().unwrap_or(0);
    let parens = at(0) == b'(';
    let mut pos = usize::from(parens);
    let mut args = Vec::new();

    if max > 0 && (parens || min > 0) {
        loop {
            let mut arg = Vec::new();
            let (mut single, mut double) = (false, false);
            while parens && at(pos) != 0 && arg.len() < MAX_ARG {
                let c = at(pos);
                if c == b'"' && !single {
                    double = !double;
                    pos += 1;
                } else if c == b'\'' && !double {
                    single = !single;
                    pos += 1;
                } else if c == b'\\' && !single {
                    let escaped = match at(pos + 1) {
                        0 => {
                            let mut message = b"failed to parse '".to_vec();
                            message.extend_from_slice(&input[pos..]);
                            message.extend_from_slice(b"' after '");
                            message.extend_from_slice(&arg);
                            message.extend_from_slice(
                                format!("' as type 'string' at position {}", args.len() + 1)
                                    .as_bytes(),
                            );
                            return Err(ArgError {
                                message,
                                arg: args.len(),
                                at: pos,
                            });
                        }
                        e @ (b'\\' | b' ' | b'"' | b'\'') => Some(e),
                        b'r' => Some(b'\r'),
                        b'n' => Some(b'\n'),
                        b't' => Some(b'\t'),
                        _ => None,
                    };
                    arg.push(escaped.unwrap_or(c));
                    pos += 1 + usize::from(escaped.is_some());
                } else if !single && !double && (c == b',' || c == b')') {
                    break;
                } else {
                    arg.push(c);
                    pos += 1;
                }
            }
            if parens && !matches!(at(pos), 0 | b',' | b')') {
                let message = format!(
                    "too small buffer size to store decoded argument {}, increase bufsize ?",
                    args.len() + 1
                );
                return Err(ArgError {
                    message: message.into_bytes(),
                    arg: args.len(),
                    at: pos,
                });
            }
            args.push(arg);
            if !parens || matches!(at(pos), 0 | b')') || args.len() >= max {
                break;
            }
            pos += 1;
        }
    }

    let count = args.len();
    if count < min {
        let message = format!("missing arguments (got {count}/{min}), type 'string' expected");
        return Err(ArgError {
            message: message.into_bytes(),
            arg: count,
            at: pos,
        });
    }
    if parens {
        if at(pos) != b')' {
            let mut message = b"expected ')'".to_vec();
            if at(pos) != 0 {
                message.extend_from_slice(b" before '");
                message.extend_from_slice(&input[pos..]);
                message.push(b'\'');
            }
            // The empty part before the missing parenthesis was counted.
            let arg = if count > 1 { count - 1 } else { count };
            return Err(ArgError {
                message,
                arg,
                at: pos,
            });
        }
        pos += 1;
    }
    Ok((args, pos))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(input: &str, min: usize, max: usize) -> (Vec<String>, usize) {
        let (args, used) = parse_str_args(input.as_bytes(), min, max).unwrap();
        let args = args
            .into_iter()
            .map(|a| String::from_utf8(a).unwrap())
            .collect();
        (args, used)
    }

    fn err(input: &str, min: usize, max: usize) -> (String, usize) {
        let e = parse_str_args(input.as_bytes(), min, max).unwrap_err();
        (String::from_utf8(e.message).unwrap(), e.arg)
    }

    #[test]
    fn lists() {
        assert_eq!(ok("(a,b) x", 2, 2), (vec!["a".into(), "b".into()], 5));
        assert_eq!(ok("(a,)", 2, 2).0, ["a", ""]);
        assert_eq!(ok("(\"a,)\",'b\\')", 2, 2).0, ["a,)", "b\\"]);
        assert_eq!(ok("", 1, 1), (vec![String::new()], 0));
        assert_eq!(ok("", 0, 0), (vec![], 0));
        assert_eq!(ok("()", 0, 0), (vec![], 2));
    }

    #[test]
    fn errors() {
        let missing = "missing arguments (got 1/2), type 'string' expected";
        assert_eq!(err("(a)", 2, 2), (missing.into(), 1));
        assert_eq!(err("", 2, 2), (missing.into(), 1));
        assert_eq!(
            err("(a,b,c)", 2, 2),
            ("expected ')' before ',c)'".into(), 1)
        );
        assert_eq!(err("(A", 1, 1), ("expected ')'".into(), 1));
        assert_eq!(err("(x)", 0, 0), ("expected ')' before 'x)'".into(), 0));
        assert_eq!(
            err("(a\\", 1, 1).0,
            "failed to parse '\\' after 'a' as type 'string' at position 1"
        );
    }
}
