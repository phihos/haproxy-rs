//! What is known of the health of one server: the counts that rise and fall,
//! the last result and whether checks run.
//! C: check-t.h: struct check, check.c: set_server_check_status(),
//! srv_getinter()

use std::time::Instant;

use hap_config::proxy::Server;
use hap_config::proxy::server::InitState;
use parking_lot::Mutex;
use tokio::sync::Notify;

use super::status::{Outcome, Status};

/// `HCHK_DESC_LEN` less the end.
const DESCRIPTION_LIMIT: usize = 127;

#[derive(Debug, Clone)]
pub struct CheckState {
    /// The server has a health check (`CHK_ST_CONFIGURED`).
    pub configured: bool,
    /// `enable health` and `disable health`.
    pub enabled: bool,
    /// The server is in maintenance.
    pub paused: bool,
    pub in_progress: bool,
    /// Traffic asks for `fastinter`.
    pub fast: bool,
    /// 0 to `rise - 1` is down, `rise` to `rise + fall - 1` up.
    pub health: i32,
    pub rise: i32,
    pub fall: i32,
    pub status: Status,
    /// `CHK_RES_*` of the last run, 0 while it has none.
    pub result: u8,
    /// What the answer said, such as an HTTP status.
    pub code: i32,
    pub description: Vec<u8>,
    /// Milliseconds the last check took; -1 after `observe`.
    pub duration: i64,
    pub started: Option<Instant>,
    /// Milliseconds.
    pub inter: u32,
    pub fast_inter: u32,
    pub down_inter: u32,
    /// `port` and `set server ... check-port`, 0 for none.
    pub port: u16,
    /// Errors seen in the traffic in a row.
    pub consecutive_errors: i32,
}

/// What [`CheckState::record`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Recorded {
    /// The status or the health changed, which `log-health-checks` says.
    pub report: bool,
    /// A failure was counted (`chkfail`).
    pub failed: bool,
}

impl CheckState {
    fn new(server: &Server) -> CheckState {
        let settings = &server.settings;
        let check = &settings.check;
        let (rise, fall) = (check.rise, check.fall);
        // A server which took nothing from a `default-server` starts at none.
        let mut health = if settings.starts_at_rise { rise } else { 0 };
        // One added at run time, which has no file, has what its keywords
        // left.
        if server.file.is_empty() {
            health = settings.added_health;
        } else if settings.disabled {
            health = 0;
        } else {
            match settings.init_state {
                InitState::None => {}
                InitState::FullyUp => health = rise + fall - 1,
                InitState::Up => health = rise,
                InitState::Down => health = rise - 1,
                InitState::FullyDown => health = 0,
            }
        }
        CheckState {
            configured: server.check.is_some(),
            enabled: server.check.is_some(),
            paused: settings.disabled,
            in_progress: false,
            fast: false,
            health,
            rise,
            fall,
            status: Status::Initializing,
            result: 0,
            code: 0,
            description: Vec::new(),
            duration: 0,
            started: None,
            inter: check.inter,
            fast_inter: check.fast_inter,
            down_inter: check.down_inter,
            port: u16::try_from(check.port).unwrap_or(0),
            consecutive_errors: 0,
        }
    }

    /// Whether checks are sent.
    pub fn active(&self) -> bool {
        self.enabled && !self.paused
    }

    /// Whether the health says up.
    pub fn good(&self) -> bool {
        self.health >= self.rise
    }

    /// A new check starts.
    pub fn start(&mut self) {
        self.description.clear();
        self.started = Some(Instant::now());
        self.code = 0;
        self.result = 0;
    }

    /// The time until the next check, in milliseconds. `stopped`: the server is
    /// down.
    pub fn interval(&self, stopped: bool) -> u32 {
        let or_inter = |value: u32| if value != 0 { value } else { self.inter };
        if self.configured && !self.fast && self.health == self.rise + self.fall - 1 {
            self.inter
        } else if stopped && self.health == 0 {
            or_inter(self.down_inter)
        } else {
            or_inter(self.fast_inter)
        }
    }

    /// Takes a result (`set_server_check_status`): the status, the health and
    /// the time it took.
    pub fn record(&mut self, status: Status, description: &[u8]) -> Recorded {
        let mut report = status != self.status;
        let mut failed = false;
        self.description.clear();
        let text = description.split(|&c| c == 0).next().unwrap_or_default();
        self.description
            .extend_from_slice(&text[..text.len().min(DESCRIPTION_LIMIT)]);
        self.status = status;
        if status == Status::Analyze {
            self.duration = -1;
        } else if let Some(started) = self.started.take() {
            self.duration = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);
        }
        if let Some(outcome) = status.outcome() {
            self.result = match outcome {
                Outcome::Failed => 2,
                Outcome::Passed => 3,
                Outcome::ConditionalPass => 4,
            };
        }
        match status.outcome() {
            Some(Outcome::Failed) if self.health > 0 => {
                (report, failed) = (true, true);
                self.health -= 1;
                if self.health < self.rise {
                    self.health = 0;
                }
            }
            Some(Outcome::Passed | Outcome::ConditionalPass) => {
                if self.health < self.rise + self.fall - 1 {
                    report = true;
                    self.health += 1;
                    if self.health >= self.rise {
                        self.health = self.rise + self.fall - 1;
                    }
                }
                self.consecutive_errors = 0;
            }
            _ => {}
        }
        Recorded { report, failed }
    }

    /// `status: 1/3 UP`, as the log line ends.
    pub fn counts(&self, weight: u16) -> String {
        let (now, of, what) = if self.good() {
            let what = if weight != 0 { "UP" } else { "DRAIN" };
            (self.health - self.rise + 1, self.fall, what)
        } else {
            (self.health, self.rise, "DOWN")
        };
        format!("{now}/{of} {what}")
    }
}

/// The check of one server as all threads see it.
#[derive(Debug)]
pub struct Health {
    state: Mutex<CheckState>,
    /// Told when the next check may be due earlier.
    pub wake: Notify,
}

impl Health {
    pub fn new(server: &Server) -> Health {
        Health {
            state: Mutex::new(CheckState::new(server)),
            wake: Notify::new(),
        }
    }

    pub fn lock(&self) -> parking_lot::MutexGuard<'_, CheckState> {
        self.state.lock()
    }

    pub fn snapshot(&self) -> CheckState {
        self.state.lock().clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(health: i32, rise: i32, fall: i32) -> CheckState {
        CheckState {
            configured: true,
            enabled: true,
            paused: false,
            in_progress: false,
            fast: false,
            health,
            rise,
            fall,
            status: Status::Initializing,
            result: 0,
            code: 0,
            description: Vec::new(),
            duration: 0,
            started: None,
            inter: 2000,
            fast_inter: 100,
            down_inter: 5000,
            port: 0,
            consecutive_errors: 3,
        }
    }

    #[test]
    fn one_good_check_of_rise_fills_the_health() {
        let mut s = state(0, 2, 3);
        assert!(s.record(Status::L4Ok, b"").report);
        assert_eq!((s.health, s.consecutive_errors), (1, 0));
        assert_eq!(s.counts(1), "1/2 DOWN");
        assert!(s.record(Status::L4Ok, b"").report);
        assert_eq!((s.health, s.counts(1).as_str()), (4, "3/3 UP"));
        assert!(!s.record(Status::L4Ok, b"").report);
    }

    #[test]
    fn falling_below_rise_is_falling_to_none() {
        let mut s = state(4, 2, 3);
        for expected in [3, 2, 0, 0] {
            s.record(Status::L4Connection, b"x");
            assert_eq!(s.health, expected);
        }
        assert!(!s.record(Status::L4Connection, b"x").report);
        assert!(s.record(Status::L4Timeout, b"x").report);
    }

    #[test]
    fn the_interval_follows_the_health() {
        let mut s = state(4, 2, 3);
        assert_eq!(s.interval(false), 2000);
        s.fast = true;
        assert_eq!(s.interval(false), 100);
        s.fast = false;
        s.health = 3;
        assert_eq!(s.interval(false), 100);
        s.health = 0;
        assert_eq!((s.interval(true), s.interval(false)), (5000, 100));
    }

    #[test]
    fn descriptions_are_cut() {
        let mut s = state(0, 1, 1);
        s.record(Status::L7Ok, &[b'a'; 200]);
        assert_eq!(s.description.len(), DESCRIPTION_LIMIT);
        s.record(Status::L7Ok, b"5.7\x00junk");
        assert_eq!(s.description, b"5.7");
    }
}
