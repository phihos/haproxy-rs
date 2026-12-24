//! `normalize-uri`
//! C: uri_normalizer.c, http_act.c: http_action_normalize_uri

use hap_config::proxy::http_rules::Normalizer;
use hap_http::message::Message;
use hap_http::uri;

use super::Error;

/// Applies `normalizer` to the request target. `size` is `tune.bufsize`, the
/// room C works in.
pub(super) fn apply(
    message: &mut Message,
    normalizer: Normalizer,
    size: usize,
) -> Result<(), Error> {
    let Some(line) = message.request_line() else {
        return Ok(());
    };
    let Some(path) = uri::path(&line.uri) else {
        return Ok(());
    };
    if path.len() > size {
        return Err(Error::Internal);
    }
    let query_at = path.iter().position(|&c| c == b'?');
    let bare = &path[..query_at.unwrap_or(path.len())];
    let rewritten = match normalizer {
        Normalizer::PathMergeSlashes => message.replace_request_path(&merge_slashes(bare), false),
        Normalizer::PathStripDot => message.replace_request_path(&strip_dot(bare), false),
        Normalizer::PathStripDotDot { full } => {
            message.replace_request_path(&strip_dot_dot(bare, full), false)
        }
        Normalizer::QuerySortByName => {
            // Without a query there is nothing to change.
            let Some(at) = query_at else {
                return Ok(());
            };
            // C keeps the parameters as 16-byte pairs in one buffer.
            let query = sort_query(&path[at..], size / 16).ok_or(Error::Internal)?;
            message.replace_request_query(&query)
        }
        Normalizer::PercentToUppercase { strict } => {
            let path = percent(path, strict, |out, pair| {
                out.push(b'%');
                out.extend(pair.map(|c| c.to_ascii_uppercase()));
            })?;
            message.replace_request_path(&path, true)
        }
        Normalizer::PercentDecodeUnreserved { strict } => {
            let path = percent(path, strict, |out, pair| {
                let digit = |c: u8| char::from(c).to_digit(16).unwrap_or_default() as u8;
                let byte = (digit(pair[0]) << 4) + digit(pair[1]);
                if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
                    out.push(byte);
                } else {
                    out.push(b'%');
                    out.extend(pair);
                }
            })?;
            message.replace_request_path(&path, true)
        }
        Normalizer::FragmentStrip => {
            let kept = path
                .split(|&c| c == b'#')
                .next()
                .unwrap_or_default()
                .to_vec();
            message.replace_request_path(&kept, true)
        }
        Normalizer::FragmentEncode => {
            let encoded = path
                .split(|&c| c == b'#')
                .collect::<Vec<_>>()
                .join(&b"%23"[..]);
            if encoded.len() > size {
                return Err(Error::Internal);
            }
            message.replace_request_path(&encoded, true)
        }
    };
    rewritten.map_err(|_| Error::Rewrite)
}

fn merge_slashes(path: &[u8]) -> Vec<u8> {
    let mut out = path.to_vec();
    out.dedup_by(|a, b| *a == b'/' && *b == b'/');
    out
}

/// Removes the `.` segments.
fn strip_dot(path: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for segment in path.split_inclusive(|&c| c == b'/') {
        if !matches!(segment, b"." | b"./") {
            out.extend_from_slice(segment);
        }
    }
    out
}

/// Merges `..` segments with those before them; without `full` the ones that
/// lead above the root stay.
fn strip_dot_dot(path: &[u8], full: bool) -> Vec<u8> {
    // Built from the end, so reversed.
    let mut out = Vec::new();
    // The bytes of `path` not looked at.
    let mut left = path.len();
    let mut up = 0usize;
    if left >= 3 && path.ends_with(b"/..") {
        up += 1;
        // The slash before it stays to be looked at.
        left -= 2;
    }
    while left > 0 {
        if path[..left].ends_with(b"/../") {
            up += 1;
            left -= 3;
            continue;
        }
        // Where the segment before the byte at `left - 1` starts.
        let segment = |end: usize| {
            path[..end]
                .iter()
                .rposition(|&c| c == b'/')
                .map_or(0, |i| i + 1)
        };
        if up > 0 {
            left -= 1;
            if left > 0 {
                up -= 1;
                left = segment(left);
            }
        } else {
            out.push(path[left - 1]);
            left -= 1;
            let start = segment(left);
            out.extend(path[start..left].iter().rev());
            left = start;
        }
    }
    if up > 0 {
        out.push(b'/');
        if !full {
            for _ in 0..up {
                out.extend_from_slice(b"../");
            }
        }
    }
    out.reverse();
    out
}

/// Sorts the parameters of a query, which starts with `?`, by name. `None` if
/// there are more than `most`.
fn sort_query(query: &[u8], most: usize) -> Option<Vec<u8>> {
    let (mark, rest) = query.split_at(query.len().min(1));
    let mut params: Vec<&[u8]> = rest.split(|&c| c == b'&').collect();
    if rest.is_empty() || rest.ends_with(b"&") {
        params.pop();
    }
    if params.len() > most {
        return None;
    }
    params.sort_by_key(|p| p.split(|&c| c == b'=').next().unwrap_or_default());
    Some([mark, &params.join(&b'&')].concat())
}

/// Passes each `%XX` of `path` through `encode`. `strict` refuses a `%` that
/// starts none.
fn percent(
    path: &[u8],
    strict: bool,
    encode: impl Fn(&mut Vec<u8>, [u8; 2]),
) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(path.len());
    let mut rest = path;
    while let Some((&c, tail)) = rest.split_first() {
        rest = tail;
        if c != b'%' {
            out.push(c);
            continue;
        }
        match *tail {
            [a, b, ..] if a.is_ascii_hexdigit() && b.is_ascii_hexdigit() => {
                encode(&mut out, [a, b]);
                rest = &tail[2..];
            }
            _ if strict => return Err(Error::Invalid),
            _ => out.push(c),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dot_segments() {
        for (path, kept, full) in [
            ("/a/b/../c", "/a/c", "/a/c"),
            ("/a/..", "/", "/"),
            ("/../a", "/../a", "/a"),
            ("/a/../../b/..", "/../", "/"),
            ("/../..", "/../../", "/"),
            ("/a//../b", "/a/b", "/a/b"),
        ] {
            assert_eq!(
                strip_dot_dot(path.as_bytes(), false),
                kept.as_bytes(),
                "{path}"
            );
            assert_eq!(
                strip_dot_dot(path.as_bytes(), true),
                full.as_bytes(),
                "{path}"
            );
        }
        assert_eq!(strip_dot(b"/a/./b/."), b"/a/b/");
        assert_eq!(merge_slashes(b"//a///b"), b"/a/b");
    }

    #[test]
    fn queries() {
        assert_eq!(
            sort_query(b"?b=2&a=9&aa&b=1&", 9).as_deref(),
            Some(&b"?a=9&aa&b=2&b=1"[..])
        );
        assert_eq!(sort_query(b"?a&b", 1), None);
    }
}
