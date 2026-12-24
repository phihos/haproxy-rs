//! Error messages from files, `errorloc` URLs and built-in texts, each loaded
//! once, and the replies of `http-errors` sections. Reading files is left to the
//! caller. Names, URLs and messages are bytes, as configuration words are.
//! C: http_htx.c: http_load_errorfile, http_load_errormsg, http_parse_errorfile,
//! http_parse_errorloc, post_check_errors, http_check_http_reply,
//! http_htx_init

use crate::h1::parse_raw_response;
use crate::message::Message;
use crate::status::ERROR_CODES;
use std::collections::BTreeMap;
use std::sync::Arc;

/// The settings the messages depend on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// `tune.bufsize`.
    pub buffer_size: usize,
    /// `tune.maxrewrite`.
    pub max_rewrite: usize,
    /// `tune.http.maxhdr`.
    pub max_headers: usize,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            buffer_size: 16384,
            max_rewrite: 1024,
            max_headers: 101,
        }
    }
}

/// Why the content of a file could not be had.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadError {
    Open,
    Read,
}

fn check_status(status: i32) -> Result<(), Vec<u8>> {
    if ERROR_CODES.iter().any(|&c| i32::from(c) == status) {
        Ok(())
    } else {
        Err(format!("status code '{status}' not handled.").into_bytes())
    }
}

/// The messages by the file name or key they came from.
#[derive(Debug, Default)]
pub struct ErrorMessages {
    messages: BTreeMap<Vec<u8>, Arc<Message>>,
}

impl ErrorMessages {
    /// The message of an error file. `read` is only called for a file not seen
    /// before; it need not return more than `buffer_size + 1` bytes. `warn`
    /// gets the warning of a file too large, which goes out even if what is
    /// kept of it does not parse.
    pub fn file(
        &mut self,
        path: &[u8],
        limits: Limits,
        read: impl FnOnce() -> Result<Vec<u8>, ReadError>,
        warn: impl FnOnce(Vec<u8>),
    ) -> Result<Arc<Message>, Vec<u8>> {
        if let Some(message) = self.messages.get(path) {
            return Ok(message.clone());
        }
        let mut content = read().map_err(|e| {
            let what: &[u8] = match e {
                ReadError::Open => b"error opening file '",
                ReadError::Read => b"error reading file '",
            };
            [what, path, b"'."].concat()
        })?;
        if content.len() > limits.buffer_size {
            let size = format!("' larger than {} bytes. Truncating.", limits.buffer_size);
            warn([b"custom error message file '", path, size.as_bytes()].concat());
        }
        content.truncate(limits.buffer_size);
        self.add(path, &content, limits)
            .map_err(|e| [b"'", path, b"': ", e.as_bytes()].concat())
    }

    /// `errorfile <status> <path>`.
    pub fn error_file(
        &mut self,
        status: i32,
        path: &[u8],
        limits: Limits,
        read: impl FnOnce() -> Result<Vec<u8>, ReadError>,
        warn: impl FnOnce(Vec<u8>),
    ) -> Result<Arc<Message>, Vec<u8>> {
        check_status(status)?;
        self.file(path, limits, read, warn)
    }

    /// `errorloc302` (`code` 302) and `errorloc303` (303): a redirect to `url`
    /// in place of the error `status`.
    pub fn redirect(
        &mut self,
        code: u16,
        status: i32,
        url: &[u8],
        limits: Limits,
    ) -> Result<Arc<Message>, Vec<u8>> {
        check_status(status)?;
        let key = [format!("errorloc{code} ").as_bytes(), url].concat();
        if let Some(message) = self.messages.get(&key) {
            return Ok(message.clone());
        }
        let line = if code == 302 {
            "302 Found"
        } else {
            "303 See Other"
        };
        let head = format!(
            "HTTP/1.1 {line}\r\nCache-Control: no-cache\r\nContent-length: 0\r\nLocation: "
        );
        let text = [head.as_bytes(), url, b"\r\n\r\n"].concat();
        self.add(&key, &text, limits)
            .map_err(|e| format!("invalid error message: {e}").into_bytes())
    }

    fn add(&mut self, key: &[u8], raw: &[u8], limits: Limits) -> Result<Arc<Message>, String> {
        let message = Arc::new(parse_raw_response(
            raw,
            limits.buffer_size,
            limits.max_headers,
        )?);
        self.messages.insert(key.to_vec(), message.clone());
        Ok(message)
    }

    /// The warnings, given after the configuration is read, about messages that
    /// leave `http-after-response` rules no room, in the order of their keys.
    pub fn rewrite_warnings(&self, max_rewrite: usize) -> impl Iterator<Item = Vec<u8>> {
        self.messages
            .iter()
            .filter(move |(_, m)| !m.is_empty() && m.free_data() < max_rewrite)
            .map(|(key, _)| {
                [
                    b"config: errorfile '",
                    &key[..],
                    b"' runs over the buffer space reserved to headers rewriting. It may lead \
                      to internal errors if  http-after-response rules are evaluated on this \
                      message.",
                ]
                .concat()
            })
    }
}

/// Whether the body of an `http reply` leaves too little room for rules to add
/// headers, which is warned about with [`PAYLOAD_WARNING`].
pub fn payload_runs_over(len: usize, limits: Limits) -> bool {
    limits.buffer_size.saturating_sub(len) < limits.max_rewrite
}

pub const PAYLOAD_WARNING: &str = "http reply payload runs over the buffer space reserved to \
     headers rewriting. It may lead to internal errors if strict rewriting mode is enabled.";

/// An `http-errors` section: a reply for some of the statuses.
#[derive(Debug, Clone)]
pub struct ErrorsSection<R> {
    pub name: Vec<u8>,
    /// Where it was declared.
    pub file: Vec<u8>,
    pub line: u32,
    /// One per entry of [`ERROR_CODES`].
    pub replies: [Option<R>; ERROR_CODES.len()],
}

impl<R> ErrorsSection<R> {
    pub fn new(name: &[u8]) -> ErrorsSection<R> {
        ErrorsSection {
            name: name.to_vec(),
            file: Vec::new(),
            line: 0,
            replies: std::array::from_fn(|_| None),
        }
    }
}

/// The reply of a section, and a warning if the section has none for the
/// status.
#[derive(Debug)]
pub struct Resolved<'a, R> {
    pub reply: Option<&'a R>,
    pub warning: Option<Vec<u8>>,
}

/// Resolves the reference of an `http reply` of proxy `proxy` to an
/// `http-errors` section. With no reply the default message is to be used.
pub fn resolve_errorfiles<'a, R>(
    sections: &'a [ErrorsSection<R>],
    name: &[u8],
    status: u16,
    proxy: &[u8],
) -> Result<Resolved<'a, R>, Vec<u8>> {
    let section = sections.iter().find(|s| s.name == name).ok_or_else(|| {
        let what: &[u8] = b"unknown http-errors section '";
        [what, name, b"' referenced by an http reply "].concat()
    })?;
    let reply = section.replies[crate::status::error_index(status)].as_ref();
    let warning = reply.is_none().then(|| {
        let status = format!(
            "': status '{status}' referenced by an http reply not declared in http-errors section '"
        );
        [b"Proxy '", proxy, status.as_bytes(), name, b"'."].concat()
    });
    Ok(Resolved { reply, warning })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status::{error_index, error_message};

    #[test]
    fn built_in_messages_load() {
        for code in ERROR_CODES {
            let msg = parse_raw_response(error_message(code), 16384, 101).expect("valid");
            assert_eq!(msg.status_line().map(|l| l.status), Some(code));
            assert!(msg.eom());
        }
        assert_eq!(ERROR_CODES[error_index(502)], 502);
        assert_eq!(ERROR_CODES[error_index(299)], 500);
    }

    #[test]
    fn files_are_loaded_once_and_truncated() {
        let limits = Limits {
            buffer_size: 200,
            max_rewrite: 100,
            max_headers: 101,
        };
        let mut store = ErrorMessages::default();
        let text = [&b"HTTP/1.0 200 OK\r\n\r\n"[..], &[b'x'; 300]].concat();
        let mut warnings = Vec::new();
        let err = store
            .file(b"f", limits, || Ok(text), |w| warnings.push(w))
            .expect_err("too big");
        assert_eq!(
            warnings,
            [b"custom error message file 'f' larger than 200 bytes. Truncating.".to_vec()]
        );
        assert_eq!(err, b"'f': unable to add payload into the HTX message");
        assert_eq!(
            store
                .error_file(418, b"f", limits, || Err(ReadError::Open), |_| {})
                .err(),
            Some(b"status code '418' not handled.".to_vec())
        );
        assert_eq!(
            store
                .file(b"g", limits, || Err(ReadError::Open), |_| {})
                .err(),
            Some(b"error opening file 'g'.".to_vec())
        );
        store
            .redirect(302, 503, b"/down", limits)
            .expect("redirect fits");
        let again = store.file(
            b"errorloc302 /down",
            limits,
            || Err(ReadError::Open),
            |_| {},
        );
        assert!(again.is_ok());
        assert_eq!(store.rewrite_warnings(100).count(), 1);
        assert_eq!(store.rewrite_warnings(10).count(), 0);
    }

    #[test]
    fn sections() {
        let mut section = ErrorsSection::new(b"s");
        section.replies[error_index(503)] = Some(7);
        let sections = [section];
        let found = resolve_errorfiles(&sections, b"s", 503, b"p").expect("known");
        assert_eq!((found.reply, found.warning), (Some(&7), None));
        let missing = resolve_errorfiles(&sections, b"s", 500, b"p").expect("known");
        assert!(missing.warning.is_some() && missing.reply.is_none());
        assert!(resolve_errorfiles(&sections, b"t", 500, b"p").is_err());
    }
}
