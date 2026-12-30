//! `observe`: the traffic of a server counts towards its health.
//! C: check.c: __health_adjust()

use std::sync::Arc;

use hap_config::proxy::server::{Observe, OnError};

use super::health::CheckState;
use super::status::Status;
use super::{Kind, schedule, status};
use crate::runtime::Shared;

/// `HANA_STATUS_*`: what a connection or a response of the traffic was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Observed {
    Connected,
    ConnectFailed,
    /// A response with a status which is not an error.
    Response,
    /// A response whose status says the server failed.
    ErrorStatus,
    InvalidHeaders,
    /// A response which is found wrong behind its head, or by a response rule.
    InvalidResponse,
    ReadTimeout,
    Closed,
}

impl Observed {
    /// Whether it counts, and as an error.
    fn failed(self, mode: Observe) -> Option<bool> {
        use Observed as O;
        match mode {
            Observe::None => None,
            Observe::Layer4 => match self {
                O::Connected => Some(false),
                O::ConnectFailed => Some(true),
                _ => None,
            },
            Observe::Layer7 => match self {
                O::Connected => None,
                O::Response => Some(false),
                _ => Some(true),
            },
        }
    }

    fn description(self) -> &'static str {
        use Observed as O;
        match self {
            O::Connected => "L4 successful connection",
            O::ConnectFailed => "L4 unsuccessful connection",
            O::Response => "Correct http response",
            O::ErrorStatus => "Wrong http response",
            O::InvalidHeaders => "Invalid http response (headers)",
            O::InvalidResponse => "Invalid http response",
            O::ReadTimeout => "Read timeout (http)",
            // An HTTP/1 server which closes before its response is an error
            // of the connection for the multiplexer of C, never a mere close
            // (`HANA_STATUS_HTTP_READ_ERROR`, not `..._BROKEN_PIPE`).
            O::Closed => "Read error (http)",
        }
    }

    /// What a status code of a response says of the server.
    pub fn of_status(status: u16) -> Observed {
        if status < 100 || status >= 500 && status != 501 && status != 505 {
            Observed::ErrorStatus
        } else {
            Observed::Response
        }
    }
}

/// What `on-error` does to the health once the limit is reached. The result is
/// the description of the failed check it counts as, if it does.
fn react(check: &mut CheckState, action: OnError) -> bool {
    check.fast = true;
    match action {
        OnError::FastInter => false,
        OnError::SuddenDeath => {
            if check.health > check.rise {
                check.health = check.rise + 1;
            }
            true
        }
        OnError::FailCheck => true,
        OnError::MarkDown => {
            check.health = check.rise;
            true
        }
    }
}

/// Counts what the traffic showed of a server.
pub fn observe(shared: &Arc<Shared>, backend: usize, server: usize, observed: Observed) {
    let configured = &shared.proxies[backend].servers[server].settings;
    let Some(failed) = observed.failed(configured.observe) else {
        return;
    };
    let run = &shared.states[backend].servers[server];
    let text = {
        let mut check = run.health.lock();
        if !failed {
            check.consecutive_errors = 0;
            return;
        }
        check.consecutive_errors += 1;
        if check.consecutive_errors < configured.error_limit {
            return;
        }
        format!(
            "Detected {} consecutive errors, last one was: {}",
            check.consecutive_errors,
            observed.description()
        )
    };
    let _one_at_a_time = shared.changes.lock();
    let counts = react(&mut run.health.lock(), configured.on_error);
    if counts {
        let code = run.health.lock().code;
        schedule::record(
            shared,
            (backend, server),
            Kind::Health,
            status::Status::Analyze,
            text.as_bytes(),
            code,
        );
        let outcome = Status::Analyze.outcome();
        schedule::notify(shared, (backend, server), Kind::Health, outcome);
    }
    run.health.lock().consecutive_errors = 0;
    run.counters.lock().failed_hana += 1;
    let check = run.health.lock();
    if check.fast_inter != 0 {
        drop(check);
        run.health.wake.notify_one();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_counts_depends_on_the_layer() {
        assert_eq!(Observed::ConnectFailed.failed(Observe::Layer7), Some(true));
        assert_eq!(
            Observed::InvalidResponse.failed(Observe::Layer7),
            Some(true)
        );
        assert_eq!(Observed::InvalidResponse.failed(Observe::Layer4), None);
        assert_eq!(Observed::Connected.failed(Observe::Layer7), None);
        assert_eq!(Observed::Closed.failed(Observe::Layer4), None);
        assert_eq!(Observed::of_status(501), Observed::Response);
        assert_eq!(Observed::of_status(503), Observed::ErrorStatus);
    }
}
