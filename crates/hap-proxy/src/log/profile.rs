//! What a `log-profile` changes of a line: its tag, and at the steps it names
//! the message and the structured data, or that there is no line.
//! C: log.c: _process_send_log_override()

use hap_config::sections::log_profile::{LogProfile, Step};
use hap_sample::logformat::LogFormat;

/// Where in its transaction a stream or session logs a line, and how the
/// formats of a profile are rendered for it.
pub(super) struct Event<'a> {
    /// As `%OG` shows it.
    pub origin: &'a str,
    /// The profile `do-log` names, which goes before that of the `log` line.
    pub profile: Option<&'a LogProfile>,
    pub render: &'a mut dyn FnMut(&LogFormat) -> Vec<u8>,
}

/// The step of `profile` for a line of `origin`, or else `any`.
fn step<'a>(profile: &'a LogProfile, origin: &str) -> Option<&'a Step> {
    let name = match origin {
        "sess_error" | "sess_killed" => "error",
        "txn_accept" => "accept",
        "txn_request" => "request",
        "txn_connect" => "connect",
        "txn_response" => "response",
        "txn_close" => "close",
        // These two are no steps of rules.
        "error" | "any" | "unspec" => "",
        rule => rule,
    };
    profile.step(name).or_else(|| profile.step("any"))
}

/// What is left of a line after its profile, if it has one.
pub(super) enum Outcome {
    Dropped,
    /// The message and the structured data, where they are not the line's own.
    Line(Option<Vec<u8>>, Option<Vec<u8>>),
}

pub(super) fn apply(profile: &LogProfile, event: &mut Event<'_>) -> Outcome {
    let Some(step) = step(profile, event.origin) else {
        return Outcome::Line(None, None);
    };
    if step.drop {
        return Outcome::Dropped;
    }
    let message = match &step.format {
        Some(format) if !format.is_empty() => {
            let message = (event.render)(format);
            if message.is_empty() {
                return Outcome::Dropped;
            }
            Some(message)
        }
        _ => None,
    };
    let structured = step.structured.as_ref().filter(|f| !f.is_empty());
    let structured = structured.map(|format| (event.render)(format));
    Outcome::Line(message, structured)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hap_config::sections::log_profile::STEPS;
    use std::collections::BTreeMap;

    #[test]
    fn steps_by_origin() {
        let at = |name| STEPS.iter().position(|&s| s == name).unwrap();
        let drop = |drop| Step {
            drop,
            ..Step::default()
        };
        let mut profile = LogProfile {
            name: b"p".to_vec(),
            file: Vec::new(),
            line: 1,
            tag: None,
            steps: BTreeMap::from([(at("error"), drop(true)), (at("http-req"), drop(true))]),
        };
        let drops = |profile: &LogProfile, origin| step(profile, origin).map(|s| s.drop);
        assert_eq!(drops(&profile, "sess_killed"), Some(true));
        assert_eq!(drops(&profile, "http-req"), Some(true));
        assert_eq!(drops(&profile, "txn_close"), None);
        // The names of steps are not origins.
        assert_eq!(drops(&profile, "error"), None);
        profile.steps.insert(at("any"), drop(false));
        assert_eq!(drops(&profile, "error"), Some(false));
        assert_eq!(drops(&profile, "txn_close"), Some(false));
        assert_eq!(drops(&profile, "sess_error"), Some(true));
    }
}
