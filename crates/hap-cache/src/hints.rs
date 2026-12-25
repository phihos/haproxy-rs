//! The `Link` values a `103 Early Hints` response is made of.
//! C: cache.c: link_is_hint, cache_extract_link_hints

use hap_http::chars::is_lws;
use hap_http::header::{ParamRules, next_param, values};

/// The `rel` values worth a hint.
const HINTS: [&str; 5] = [
    "preload",
    "preconnect",
    "dns-prefetch",
    "modulepreload",
    "prefetch",
];

/// The values of the `link` headers of a response which are hints, one per
/// header, joined as they were.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Hints {
    pub links: Vec<Vec<u8>>,
}

impl Hints {
    /// The bytes C's buffer holds: two of length before each.
    pub(crate) fn size(&self) -> usize {
        self.links.iter().map(|link| 2 + link.len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.links.is_empty()
    }
}

fn is_hint(link: &[u8]) -> bool {
    let Some(rest) = link.strip_prefix(b"<") else {
        return false;
    };
    let mut params = rest
        .iter()
        .position(|&c| c == b'>')
        .map_or(&rest[..0], |end| &rest[end + 1..]);
    let rules = ParamRules {
        bad_whitespace: true,
        no_value: true,
    };
    while let Ok(Some(param)) = next_param(&mut params, rules) {
        if !param.name.eq_ignore_ascii_case(b"rel") {
            continue;
        }
        // Only the first `rel` counts, and none with blanks around it.
        let value = param.value;
        let blank = |c: Option<&u8>| c.is_none_or(|&c| is_lws(c));
        if blank(value.first()) || blank(value.last()) {
            return false;
        }
        return value.split(|&c| is_lws(c)).any(|token| {
            HINTS
                .iter()
                .any(|hint| token.eq_ignore_ascii_case(hint.as_bytes()))
        });
    }
    false
}

/// What of the `link` headers to keep, in a buffer of `room` bytes.
pub fn link_hints<'a>(headers: impl Iterator<Item = &'a [u8]>, room: usize) -> Hints {
    let mut hints = Hints::default();
    let mut used = 0;
    for header in headers {
        if used + 2 > room {
            continue;
        }
        let mut joined: Vec<u8> = Vec::new();
        for link in values(header).filter(|link| is_hint(link)) {
            let needed = link.len() + if joined.is_empty() { 0 } else { 2 };
            if joined.len() + needed > usize::from(u16::MAX)
                || used + 2 + joined.len() + needed > room
            {
                continue;
            }
            if !joined.is_empty() {
                joined.extend_from_slice(b", ");
            }
            joined.extend_from_slice(link);
        }
        if !joined.is_empty() {
            used += 2 + joined.len();
            hints.links.push(joined);
        }
    }
    hints
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_links_which_hint_are_kept() {
        let hinted = |link: &str| is_hint(link.as_bytes());
        assert!(hinted("</a>; rel=preload"));
        assert!(hinted("</a>; as=style; REL = \"next prefetch\""));
        assert!(!hinted("</a>; rel=next; rel=preload"));
        assert!(!hinted("</a>; rel=\" preload\""));
        assert!(!hinted("/a; rel=preload"));
        assert!(!hinted("</a>"));
        let headers = [&b"</a>; rel=preload, </b>; rel=next, </c>; rel=preconnect"[..]];
        let hints = link_hints(headers.into_iter(), 1000);
        assert_eq!(
            hints.links,
            [b"</a>; rel=preload, </c>; rel=preconnect".to_vec()]
        );
        assert!(link_hints(headers.into_iter(), 10).is_empty());
    }
}
