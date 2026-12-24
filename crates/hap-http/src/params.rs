//! `name=value` parameters of a query string or a form body.
//! C: http.c: http_find_url_param_pos, http_find_next_url_param; http.h:
//! http_find_param_list

fn is_delimiter(c: u8, delim: u8) -> bool {
    c == b'&' || c == b';' || c == delim
}

/// What follows the first `delim` of a request target, usually `?`.
pub fn query(target: &[u8], delim: u8) -> Option<&[u8]> {
    let at = target.iter().position(|&c| c == delim)?;
    Some(&target[at + 1..])
}

/// Where the value of the first parameter called `name` starts.
fn find_value(query: &[u8], name: &[u8], delim: u8, insensitive: bool) -> Option<usize> {
    let mut at = 0;
    while at < query.len() {
        let equal = at + name.len();
        if *query.get(equal)? == b'=' {
            let here = &query[at..equal];
            if here == name || (insensitive && here.eq_ignore_ascii_case(name)) {
                return Some(equal + 1);
            }
            // C does not look for delimiters inside what it compared
            at = equal + 1;
        }
        at += query
            .get(at..)?
            .iter()
            .position(|&c| is_delimiter(c, delim))?
            + 1;
    }
    None
}

/// The next value of the parameter `name`, and what is left to search. An empty
/// name takes whatever follows the next `=`.
pub fn next_value<'a>(
    query: &'a [u8],
    name: &[u8],
    delim: u8,
    insensitive: bool,
) -> Option<(&'a [u8], &'a [u8])> {
    let start = if name.is_empty() {
        query.iter().position(|&c| c == b'=')? + 1
    } else {
        find_value(query, name, delim, insensitive)?
    };
    let value = &query[start..];
    let len = value
        .iter()
        .position(|&c| is_delimiter(c, delim))
        .unwrap_or(value.len());
    Some(value.split_at(len))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(text: &[u8], name: &str, insensitive: bool) -> Vec<String> {
        let mut out = Vec::new();
        let mut rest = text;
        while let Some((value, more)) = next_value(rest, name.as_bytes(), b'?', insensitive) {
            out.push(String::from_utf8_lossy(value).into_owned());
            rest = more;
        }
        out
    }

    #[test]
    fn parameters() {
        let text = b"a=1&A=2;b=3?a=&a";
        assert_eq!(all(text, "a", false), ["1", ""]);
        assert_eq!(all(text, "a", true), ["1", "2", ""]);
        assert_eq!(all(text, "", false), ["1", "2", "3", ""]);
        assert_eq!(all(b"x&y=1", "", false), ["1"]);
        assert!(all(b"ab=1", "b", false).is_empty());
        assert_eq!(query(b"/p?a=1", b'?'), Some(&b"a=1"[..]));
        assert_eq!(query(b"/p", b'?'), None);
    }
}
