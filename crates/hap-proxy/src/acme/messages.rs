//! What is read of the server's answers, with the lenient JSON reader of C
//! (mjson), and what is asked for.
//! C: acme.c: acme_res_*()

use hap_sample::{mjson_find, mjson_string};

/// An answer of the server.
#[derive(Debug, Default)]
pub(super) struct Response {
    /// 0 for one the proxy made of an error, or none at all.
    pub status: u16,
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
    /// At most a buffer.
    pub body: Vec<u8>,
}

impl Response {
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// The last value of the header.
    pub fn header(&self, name: &[u8]) -> Option<&[u8]> {
        let mut values = self.headers.iter().rev();
        values
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| &v[..])
    }

    /// `Retry-After` as `__strl2uic()` reads it: the digits it starts with.
    pub fn retry_after(&self) -> Option<i32> {
        let value = self.header(b"retry-after")?;
        let digits = value.iter().take_while(|c| c.is_ascii_digit());
        let number = digits.fold(0_u32, |n, &c| {
            n.wrapping_mul(10).wrapping_add(u32::from(c - b'0'))
        });
        Some(number as i32)
    }
}

/// The string at `path`, up to a zero byte as C uses it.
pub(super) fn string(text: &[u8], path: &str, size: usize) -> Option<Vec<u8>> {
    let mut found = mjson_string(text, path.as_bytes(), size)?;
    if let Some(zero) = found.iter().position(|&c| c == 0) {
        found.truncate(zero);
    }
    Some(found)
}

/// `"<detail>" (<type>)` of a problem document below `at`, if it has both.
pub(super) fn problem(text: &[u8], at: &str, size: usize) -> Option<Vec<u8>> {
    let detail = string(text, &format!("$.{at}detail"), size)?;
    let kind = string(text, &format!("$.{at}type"), size)?;
    (!detail.is_empty() && !kind.is_empty())
        .then(|| [b"\"", &detail[..], b"\" (", &kind, b")"].concat())
}

/// What C says of an answer to `what` with a status which is no success.
pub(super) fn refused(response: &Response, what: &str, size: usize) -> Vec<u8> {
    let mut message = format!(
        "invalid HTTP status code {} when getting {what}",
        response.status
    )
    .into_bytes();
    if let Some(problem) = problem(&response.body, "", size) {
        message.extend([&b": "[..], &problem].concat());
    }
    message
}

/// The raw text of the value at `path`.
pub(super) fn value<'a>(text: &'a [u8], path: &str) -> Option<&'a [u8]> {
    let (_, at, length) = mjson_find(text, path.as_bytes())?;
    text.get(at..at + length)
}

/// `strncasecmp(word, text, strlen(text)) == 0`: whether `text` starts `word`.
pub(super) fn starts(word: &[u8], text: &[u8]) -> bool {
    text.len() <= word.len() && word[..text.len()].eq_ignore_ascii_case(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_problem_needs_both_members() {
        let with = |body: &str| Response {
            status: 400,
            body: body.as_bytes().to_vec(),
            ..Response::default()
        };
        assert_eq!(
            refused(&with(r#"{"detail":"d","type":"t"}"#), "Order URL", 64),
            b"invalid HTTP status code 400 when getting Order URL: \"d\" (t)"
        );
        assert_eq!(
            refused(&with(r#"{"detail":"d","type":""}"#), "Order URL", 64),
            b"invalid HTTP status code 400 when getting Order URL"
        );
    }

    #[test]
    fn a_status_is_compared_by_its_own_length() {
        assert!(starts(b"valid", b"VALID"));
        assert!(starts(b"valid", b"v"));
        assert!(starts(b"valid", b""));
        assert!(!starts(b"valid", b"validated"));
    }
}
