//! What HTTP accepts and how it counts statuses, and the H1 settings.
//! C: http.c, h1.c, mux_h1.c

use hap_core::msg;
use std::fs::File;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;

use hap_core::fingerprint::best_match;
use hap_core::number::{atol, read_uint};
use hap_http::h1::Violations;
use hap_http::h1::options::Direction;

use super::settings::Global;
use super::{KeywordResult, alert, too_many};
use crate::diag::{Diagnostics, ErrorCode};
use crate::parse::{Context, Statement};
use crate::text::{c_str, cat};

/// A set of status codes from 100 to 599.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusCodes([u64; 8]);

impl StatusCodes {
    const EMPTY: Self = Self([0; 8]);

    /// The client errors, which count against `http_err_cnt`.
    pub fn client_errors() -> Self {
        let mut codes = Self::EMPTY;
        codes.set(400, 499, true);
        codes
    }

    /// The server errors, which count against `http_fail_cnt`.
    pub fn server_errors() -> Self {
        let mut codes = Self::EMPTY;
        codes.set(500, 599, true);
        codes.set(501, 501, false);
        codes.set(505, 505, false);
        codes
    }

    pub fn contains(&self, status: u32) -> bool {
        let Some(bit) = status.checked_sub(100).filter(|&b| b < 500) else {
            return false;
        };
        self.0[bit as usize / 64] >> (bit % 64) & 1 != 0
    }

    fn set(&mut self, low: u32, high: u32, value: bool) {
        for bit in low - 100..=high - 100 {
            let (word, mask) = (&mut self.0[bit as usize / 64], 1 << (bit % 64));
            if value {
                *word |= mask;
            } else {
                *word &= !mask;
            }
        }
    }
}

/// `http-err-codes` and `http-fail-codes`: `[+-]low[-high][,...]...`
pub(super) fn status_codes(context: &mut Context, statement: &Statement) -> KeywordResult {
    let keyword = statement.arg(0);
    if statement.arg(1).is_empty() {
        return Err(alert(&[
            b"Missing status codes range for '",
            keyword,
            b"'.",
        ]));
    }
    let global = &mut context.global;
    let codes = if keyword == b"http-err-codes" {
        &mut global.http_err_codes
    } else {
        &mut global.http_fail_codes
    };
    for word in statement.args_from(1) {
        let (add, mut at) = match word.first() {
            Some(b'+') => (Some(true), 1),
            Some(b'-') => (Some(false), 1),
            _ => (None, 0),
        };
        let invalid = |at: usize| {
            let position = msg!("' at position {}. Ranges must be in the form ", at);
            alert(&[
                b"Invalid status codes range '",
                word,
                b"' in '",
                keyword,
                position.as_slice(),
                b"[+-]{low[-{high}]}[,...].",
            ])
        };
        let next = |at: usize| word.get(at).copied();
        loop {
            let (low, length) = read_uint(&word[at..]);
            if length == 0 {
                return Err(invalid(at));
            }
            at += length;
            let mut high = low;
            if next(at) == Some(b'-') {
                at += 1;
                let (number, length) = read_uint(&word[at..]);
                at += length;
                if length == 0 || next(at).is_some_and(|c| c != b',') {
                    return Err(invalid(at));
                }
                high = number;
            } else if next(at).is_some_and(|c| c != b',') {
                return Err(invalid(at));
            }
            if high < low || low < 100 || high > 599 {
                return Err(alert(&[
                    b"Invalid status codes range '",
                    word,
                    b"' in '",
                    keyword,
                    b"'.\n Codes must be between 100 and 599 and ranges in ascending order.",
                ]));
            }
            // Without a sign every range replaces what was there.
            if add.is_none() {
                *codes = StatusCodes::EMPTY;
            }
            codes.set(low, high, add != Some(false));
            if next(at).is_none() {
                break;
            }
            at += 1;
        }
    }
    Ok(())
}

/// The names of the violations, `none` and `all` around those of the parser.
fn violation_names() -> impl Iterator<Item = (&'static str, Violations, Direction)> {
    let none = ("none", Violations::NONE, Direction::Both);
    let all = ("all", Violations::ALL, Direction::Both);
    std::iter::once(none)
        .chain(Violations::KEYWORDS.iter().copied())
        .chain([all])
}

/// `acceptable-http-{request,response}-violations [+-]name,...`
pub(super) fn acceptable_violations(context: &mut Context, statement: &Statement) -> KeywordResult {
    let (keyword, list) = (statement.arg(0), statement.arg(1));
    too_many(statement, 1)?;
    let request = keyword == b"acceptable-http-request-violations";
    let (direction, target) = if request {
        (
            Direction::Request,
            &mut context.global.accept_request_violations,
        )
    } else {
        (
            Direction::Response,
            &mut context.global.accept_response_violations,
        )
    };
    if list.is_empty() {
        return Err(alert(&[b"Missing violation names for '", keyword, b"'."]));
    }
    // `Some(true)` adds, `Some(false)` removes, `None` replaces.
    let mut operation = None;
    let (mut bits, mut queued) = (0, false);
    let mut at = 0;
    while at < list.len() {
        if !matches!(list[at], b'+' | b'-') {
            let start = at;
            let end = list[at..].iter().position(|&c| c == b',');
            let end = end.map_or(list.len(), |length| at + length);
            let word = &list[start..end];
            at = (end + 1).min(list.len());
            let found = violation_names().find(|(name, ..)| name.as_bytes() == word);
            let Some((_, violation, directions)) = found else {
                // C counts from the start of the keyword.
                let position = keyword.len() + 1 + start;
                let position = msg!("' at position {}.", position);
                let mut message = cat(&[
                    b"Invalid http-violation type '",
                    word,
                    b"' in '",
                    keyword,
                    position.as_slice(),
                ]);
                let names = violation_names().map(|(name, ..)| name.as_bytes());
                if let Some(best) = best_match(word, names) {
                    message.extend_from_slice(&cat(&[b" Maybe you meant '", best, b"' ?"]));
                }
                return Err(alert(&[&message]));
            };
            if directions != Direction::Both && directions != direction {
                return Err(alert(&[
                    b"http-violation '",
                    word,
                    b"' is not compatible with '",
                    keyword,
                    b"'.",
                ]));
            }
            if violation == Violations::NONE {
                bits = 0;
            } else {
                bits |= violation.0;
            }
            queued = true;
            if at < list.len() {
                continue;
            }
        }
        if queued {
            match operation {
                Some(false) => target.0 &= !bits,
                Some(true) => target.0 |= bits,
                None => target.0 = bits,
            }
            (bits, queued) = (0, false);
        }
        if let Some(&sign @ (b'+' | b'-')) = list.get(at) {
            operation = Some(sign == b'+');
            at += 1;
        }
    }
    Ok(())
}

pub(super) fn keep_insecure_transfer_encoding(
    context: &mut Context,
    statement: &Statement,
) -> KeywordResult {
    too_many(statement, 0)?;
    context.global.h1.keep_alive_on_te_with_cl = true;
    Ok(())
}

pub(super) fn payload_with_any_method(
    context: &mut Context,
    statement: &Statement,
) -> KeywordResult {
    too_many(statement, 0)?;
    context.global.h1.payload_with_any_method = true;
    Ok(())
}

/// Records that the header `from` is to be written as `to`, which may differ
/// in case only.
fn add_case(global: &mut Global, from: &[u8], to: &[u8]) -> Result<(), Vec<u8>> {
    if to.is_empty() {
        return Err(b"expect <to>".to_vec());
    }
    if !from.eq_ignore_ascii_case(to) {
        return Err(b"<from> and <to> must not differ except the case".to_vec());
    }
    let key = from.to_ascii_lowercase();
    if global.h1.case_adjust.contains_key(&key) {
        return Err(cat(&[b"duplicate entry '", from, b"'"]));
    }
    global.h1.case_adjust.insert(key, to.to_vec());
    Ok(())
}

/// `h1-case-adjust <from> <to>`
pub(super) fn case_adjust(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 2)?;
    let (keyword, from, to) = (statement.arg(0), statement.arg(1), statement.arg(2));
    if from.is_empty() || to.is_empty() {
        return Err(alert(&[
            b"'",
            keyword,
            b"' expects <from> and <to> as argument.",
        ]));
    }
    add_case(context.global, from, to).map_err(|error| alert(&[&error]))
}

/// `h1-case-adjust-file <file>`: read once the configuration is.
pub(super) fn case_adjust_file(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let (keyword, file) = (statement.arg(0), statement.arg(1));
    if file.is_empty() {
        return Err(alert(&[b"'", keyword, b"' expects <file> as argument."]));
    }
    let mut path = Vec::new();
    if file[0] != b'/' {
        // `default-path` is only in effect now.
        let Ok(directory) = context.system.current_dir() else {
            return Err(alert(&[b"failed to retrieve cur path"]));
        };
        path = cat(&[directory.as_os_str().as_bytes(), b"/"]);
    }
    path.extend_from_slice(file);
    context.global.h1.case_adjust_file = Some(path);
    Ok(())
}

/// Reads the `h1-case-adjust-file`: two names per line, `#` comments.
pub(super) fn load_case_adjust_file(global: &mut Global, diag: &mut Diagnostics) -> ErrorCode {
    let Some(name) = global.h1.case_adjust_file.clone() else {
        return ErrorCode::empty();
    };
    let path = std::ffi::OsStr::from_bytes(&name);
    let Ok(mut file) = File::open(path) else {
        diag.alert(cat(&[
            b"h1-headers-case-adjust-file '",
            &name,
            b"': failed to open file.",
        ]));
        return ErrorCode::ALERT_FATAL;
    };
    let mut content = Vec::new();
    // A directory opens but cannot be read, which C takes for an empty file.
    let limit = 10 * 1024 * 1024;
    let _ = Read::by_ref(&mut file)
        .take(limit)
        .read_to_end(&mut content);
    // fgets() cuts lines that do not fit into a buffer.
    let room = (global.tune.bufsize as usize).saturating_sub(1).max(1);
    let lines = content
        .split_inclusive(|&c| c == b'\n')
        .flat_map(|line| line.chunks(room));
    for (number, line) in lines.enumerate() {
        let line = c_str(line);
        let blank = |c: &u8| matches!(c, b' ' | b'\t');
        let end = |c: &u8| matches!(c, b'\n' | b'\r');
        let start = line.iter().position(|c| !blank(c)).unwrap_or(line.len());
        let line = &line[start..];
        if line.first().is_none_or(|&c| c == b'#' || end(&c)) {
            continue;
        }
        let key_length = line.iter().position(|c| blank(c) || end(c));
        let (key, rest) = line.split_at(key_length.unwrap_or(line.len()));
        let start = rest.iter().position(|c| !blank(c)).unwrap_or(rest.len());
        let value = &rest[start..];
        let value = &value[..value.iter().position(end).unwrap_or(value.len())];
        let length = value.iter().rposition(|c| !blank(c)).map_or(0, |i| i + 1);
        if let Err(error) = add_case(global, key, &value[..length]) {
            let at = msg!(" at line {}.", number + 1);
            diag.alert(cat(&[
                b"h1-headers-case-adjust-file '",
                &name,
                b"' : ",
                &error,
                at.as_slice(),
            ]));
            return ErrorCode::ALERT_FATAL;
        }
    }
    ErrorCode::empty()
}

/// `tune.h1.fe.glitches-threshold` and `tune.h1.be.glitches-threshold`.
pub(super) fn glitches_threshold(context: &mut Context, statement: &Statement) -> KeywordResult {
    too_many(statement, 1)?;
    let keyword = statement.arg(0);
    let Ok(threshold) = u32::try_from(atol(statement.arg(1)) as i32) else {
        return Err(alert(&[
            b"'",
            keyword,
            b"' expects a positive numeric value.",
        ]));
    };
    if keyword == b"tune.h1.be.glitches-threshold" {
        context.global.h1.be_glitches_threshold = threshold;
    } else {
        context.global.h1.fe_glitches_threshold = threshold;
    }
    Ok(())
}
