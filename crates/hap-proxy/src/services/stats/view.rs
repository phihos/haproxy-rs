//! What a request asks of the statistics page, all of which is in its target.
//! C: http_ana.c: http_handle_stats()

use crate::cli::stats::Format;

/// The longest text the `scope` box takes (`STAT_SCOPE_TXT_MAXLEN`).
const SCOPE_LENGTH: usize = 20;

/// What the page says about a form it has had (`STAT_STATUS_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Status {
    Deny,
    Done,
    Errp,
    Excd,
    None,
    Part,
    Unkn,
    Ival,
}

impl Status {
    const ALL: [Status; 8] = [
        Status::Deny,
        Status::Done,
        Status::Errp,
        Status::Excd,
        Status::None,
        Status::Part,
        Status::Unkn,
        Status::Ival,
    ];

    /// The four letters of `;st=`.
    pub fn code(self) -> &'static str {
        match self {
            Status::Deny => "DENY",
            Status::Done => "DONE",
            Status::Errp => "ERRP",
            Status::Excd => "EXCD",
            Status::None => "NONE",
            Status::Part => "PART",
            Status::Unkn => "UNKN",
            Status::Ival => "IVAL",
        }
    }
}

/// The form of what is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Html,
    Rows(Format),
    Schema,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct View {
    pub kind: Kind,
    /// `;up`
    pub hide_down: bool,
    /// `;no-maint`
    pub hide_maintenance: bool,
    /// `;norefresh`, if the page refreshes at all.
    pub no_refresh: bool,
    /// `;st=`
    pub status: Option<Status>,
    /// The text of `scope=`, empty for none.
    pub scope: Vec<u8>,
}

/// Whether `text` holds `wanted`.
fn holds(text: &[u8], wanted: &[u8]) -> bool {
    text.windows(wanted.len()).any(|w| w == wanted)
}

impl View {
    /// What the request for `uri` asks of a page whose prefix is `prefix`
    /// bytes long. C looks behind that many bytes of the target, also where
    /// only its path had to match.
    pub fn of(uri: &[u8], prefix: usize, refreshes: bool) -> View {
        let after = uri.get(prefix..).unwrap_or_default();
        let kind = if holds(after, b";json-schema") {
            Kind::Schema
        } else if holds(after, b";json") {
            Kind::Rows(Format::Json)
        } else if holds(after, b";typed") {
            Kind::Rows(Format::Typed)
        } else if holds(after, b";csv") {
            Kind::Rows(Format::Plain)
        } else {
            Kind::Html
        };
        // The first `;st=` with four bytes to follow says it.
        let status = after
            .windows(8)
            .position(|w| w.starts_with(b";st="))
            .map(|at| {
                let code = &after[at + 4..at + 8];
                Status::ALL
                    .into_iter()
                    .find(|s| s.code().as_bytes() == code)
                    .unwrap_or(Status::Unkn)
            });
        View {
            kind,
            hide_down: holds(after, b";up"),
            hide_maintenance: holds(after, b";no-maint"),
            no_refresh: refreshes && holds(after, b";norefresh"),
            status,
            scope: scope(after),
        }
    }

    /// `?scope=...` as links carry it on, or nothing.
    pub fn scope_query(&self) -> Vec<u8> {
        match self.scope.as_slice() {
            [] => Vec::new(),
            scope => [b"?scope=", scope].concat(),
        }
    }
}

/// The text of the first `scope=` which has two bytes after it, if it is made
/// of what a proxy name may hold.
fn scope(after: &[u8]) -> Vec<u8> {
    let Some(at) = after.windows(8).position(|w| w.starts_with(b"scope=")) else {
        return Vec::new();
    };
    let value = &after[at + 6..];
    let end = value.iter().position(|c| b";& ".contains(c));
    let value = &value[..end.unwrap_or(value.len()).min(SCOPE_LENGTH)];
    let allowed = |&c: &u8| c.is_ascii_alphanumeric() || b".:_-".contains(&c);
    if value.iter().all(allowed) {
        value.to_vec()
    } else {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_stand_anywhere_after_the_prefix() {
        let view = View::of(b"/s;up;csv;norefresh", 2, false);
        assert_eq!(view.kind, Kind::Rows(Format::Plain));
        assert!(view.hide_down && !view.no_refresh);
        assert_eq!(View::of(b"/s;json-schema", 2, true).kind, Kind::Schema);
        assert_eq!(View::of(b"/s;st=DONE", 2, true).status, Some(Status::Done));
        assert_eq!(View::of(b"/s;st=done", 2, true).status, Some(Status::Unkn));
        assert_eq!(View::of(b"/s;st=DON", 2, true).status, None);
        assert_eq!(View::of(b"/s", 7, true).kind, Kind::Html);
    }

    #[test]
    fn scope_text() {
        assert_eq!(View::of(b"/s?scope=be", 2, false).scope, b"be");
        // Two bytes are not enough to be found.
        assert_eq!(View::of(b"/s?scope=a", 2, false).scope, b"");
        assert_eq!(View::of(b"/s?scope=a<b", 2, false).scope, b"");
        assert_eq!(View::of(b"/s?scope=ab;up", 2, false).scope, b"ab");
        let long = b"/s?scope=abcdefghijklmnopqrstuvwxy<";
        assert_eq!(View::of(long, 2, false).scope, b"abcdefghijklmnopqrst");
    }
}
