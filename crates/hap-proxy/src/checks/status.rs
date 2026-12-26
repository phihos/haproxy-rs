//! How a check ends, with the texts `show stat` and the logs give it.
//! C: check.c: check_statuses, check_append_info()

use hap_config::proxy::checks::CheckStatus as Configured;

/// `HCHK_STATUS_*`
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::enum_variant_names)]
pub enum Status {
    /// Nothing has been run.
    #[default]
    Initializing,
    /// An agent's answer which changes no status.
    Checked,
    /// Traffic said so (`observe`).
    Analyze,
    SocketError,
    L4Ok,
    L4Timeout,
    L4Connection,
    L6Ok,
    L6Timeout,
    L6Response,
    L7Timeout,
    L7Response,
    L7Ok,
    L7OkConditional,
    L7Status,
    /// The program of an external check could not be run or failed.
    ProcessError,
    ProcessTimeout,
    ProcessOk,
}

/// `CHK_RES_*` of a finished check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Nothing for the server's state.
    Neutral,
    Failed,
    Passed,
    /// Passed, and the server is to get no new load.
    ConditionalPass,
}

impl Status {
    pub fn outcome(self) -> Option<Outcome> {
        use Status as S;
        match self {
            S::Initializing => None,
            S::Checked => Some(Outcome::Neutral),
            S::L4Ok | S::L6Ok | S::L7Ok | S::ProcessOk => Some(Outcome::Passed),
            S::L7OkConditional => Some(Outcome::ConditionalPass),
            _ => Some(Outcome::Failed),
        }
    }

    /// `HCHK_STATUS_*`, which `show servers state` writes.
    pub fn number(self) -> u8 {
        use Status as S;
        match self {
            S::Initializing => 1,
            S::Checked => 3,
            S::Analyze => 4,
            S::SocketError => 5,
            S::L4Ok => 6,
            S::L4Timeout => 7,
            S::L4Connection => 8,
            S::L6Ok => 9,
            S::L6Timeout => 10,
            S::L6Response => 11,
            S::L7Timeout => 12,
            S::L7Response => 13,
            S::L7Ok => 15,
            S::L7OkConditional => 16,
            S::L7Status => 17,
            S::ProcessError => 18,
            S::ProcessTimeout => 19,
            S::ProcessOk => 20,
        }
    }

    /// The short name (`check_status`).
    pub fn info(self) -> &'static str {
        use Status as S;
        match self {
            S::Initializing => "INI",
            S::Checked => "CHECKED",
            S::Analyze => "HANA",
            S::SocketError => "SOCKERR",
            S::L4Ok => "L4OK",
            S::L4Timeout => "L4TOUT",
            S::L4Connection => "L4CON",
            S::L6Ok => "L6OK",
            S::L6Timeout => "L6TOUT",
            S::L6Response => "L6RSP",
            S::L7Timeout => "L7TOUT",
            S::L7Response => "L7RSP",
            S::L7Ok => "L7OK",
            S::L7OkConditional => "L7OKC",
            S::L7Status => "L7STS",
            S::ProcessError => "PROCERR",
            S::ProcessTimeout => "PROCTOUT",
            S::ProcessOk => "PROCOK",
        }
    }

    pub fn description(self) -> &'static str {
        use Status as S;
        match self {
            S::Initializing => "Initializing",
            S::Checked => "No status change",
            S::Analyze => "Health analyze",
            S::SocketError => "Socket error",
            S::L4Ok => "Layer4 check passed",
            S::L4Timeout => "Layer4 timeout",
            S::L4Connection => "Layer4 connection problem",
            S::L6Ok => "Layer6 check passed",
            S::L6Timeout => "Layer6 timeout",
            S::L6Response => "Layer6 invalid response",
            S::L7Timeout => "Layer7 timeout",
            S::L7Response => "Layer7 invalid response",
            S::L7Ok => "Layer7 check passed",
            S::L7OkConditional => "Layer7 check conditionally passed",
            S::L7Status => "Layer7 wrong status",
            S::ProcessError => "External check error",
            S::ProcessTimeout => "External check timeout",
            S::ProcessOk => "External check passed",
        }
    }

    /// Whether `check_code` says something (`HCHK_STATUS_L57DATA`).
    pub fn has_code(self) -> bool {
        use Status as S;
        matches!(
            self,
            S::L7Ok
                | S::L7OkConditional
                | S::L7Status
                | S::ProcessError
                | S::ProcessTimeout
                | S::ProcessOk
        )
    }
}

impl From<Configured> for Status {
    fn from(status: Configured) -> Status {
        use Configured as C;
        match status {
            C::L4Ok => Status::L4Ok,
            C::L4Timeout => Status::L4Timeout,
            C::L4Connection => Status::L4Connection,
            C::L6Ok => Status::L6Ok,
            C::L6Timeout => Status::L6Timeout,
            C::L6Response => Status::L6Response,
            C::L7Timeout => Status::L7Timeout,
            C::L7Response => Status::L7Response,
            C::L7Ok => Status::L7Ok,
            C::L7OkConditional => Status::L7OkConditional,
            C::L7Status => Status::L7Status,
        }
    }
}

/// `chunk_asciiencode()` with `"` as the character to hide.
pub fn ascii_encode(out: &mut Vec<u8>, text: &[u8]) {
    for &c in text {
        if !(c.is_ascii_graphic() || c == b' ') || matches!(c, b'<' | b'>' | b'"') {
            out.extend_from_slice(format!("<{c:02X}>").as_bytes());
        } else {
            out.push(c);
        }
    }
}

/// `, reason: ..., code: ..., info: "...", check duration: ...ms`
pub fn append_info(
    out: &mut Vec<u8>,
    status: Status,
    code: i32,
    description: &[u8],
    duration: Option<u64>,
) {
    out.extend_from_slice(b", reason: ");
    out.extend_from_slice(status.description().as_bytes());
    if status.has_code() {
        out.extend_from_slice(format!(", code: {code}").as_bytes());
    }
    if !description.is_empty() {
        out.extend_from_slice(b", info: \"");
        ascii_encode(out, description);
        out.push(b'"');
    }
    if let Some(duration) = duration {
        out.extend_from_slice(format!(", check duration: {duration}ms").as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_log_line_says() {
        let mut out = Vec::new();
        append_info(&mut out, Status::L7Status, 503, b"a \"<\x01", Some(4));
        assert_eq!(
            out,
            b", reason: Layer7 wrong status, code: 503, info: \"a <22><3C><01>\", check duration: 4ms"
        );
        out.clear();
        append_info(&mut out, Status::L4Ok, 0, b"", None);
        assert_eq!(out, b", reason: Layer4 check passed");
    }

    #[test]
    fn only_finished_checks_have_an_outcome() {
        assert_eq!(Status::Initializing.outcome(), None);
        assert_eq!(Status::Analyze.outcome(), Some(Outcome::Failed));
        assert_eq!(Status::L6Ok.outcome(), Some(Outcome::Passed));
    }
}
