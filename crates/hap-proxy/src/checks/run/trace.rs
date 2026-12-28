//! The trace lines of a run: C's check runs in pieces, woken by its
//! connection or its task, and each piece says where it begins and ends.
//! C: check.c: process_chk_conn(), srv_chk_io_cb(), chk_report_conn_err(),
//! tcpcheck.c: tcpcheck_main()

use hap_config::proxy::checks::{Action, Protocol};
use tokio::time::Instant;

use super::{Recorder, Run};
use crate::checks::expect;
use crate::trace::check::{self, Checked, SOURCE, Stage, event};
use crate::trace::{Place, level};

/// Which of C's two callbacks the run stands in.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) enum Phase {
    /// The first call of `process_chk_conn()`.
    #[default]
    Starting,
    /// Waiting for the connection or the time.
    Paused,
    /// `srv_chk_io_cb()`.
    Woken,
    /// The result has its lines up to the end of `process_chk_conn()`.
    Ended,
}

impl<R: Recorder> Run<'_, R> {
    #[inline]
    pub(super) fn tracing(&self) -> bool {
        self.shared.logs.trace.on(SOURCE)
    }

    pub(super) fn checked(&self) -> Checked {
        let ruleset = match self.rules.protocol {
            Protocol::None => "???",
            Protocol::Tcp => "TCP",
            Protocol::Pgsql => "PGSQL",
            Protocol::Redis => "REDIS",
            Protocol::Smtp => "SMTP",
            Protocol::Http => "HTTP",
            Protocol::Mysql => "MYSQL",
            Protocol::Ldap => "LDAP",
            Protocol::SslHello => "SSL3",
            Protocol::Agent => "AGENT",
            Protocol::Spop => "SPOP",
        };
        let step = self.at.map(|at| {
            let step = &self.rules.steps[at];
            let implicit = matches!(&step.action, Action::Connect(c) if c.implicit);
            expect::step_id(step, implicit)
        });
        let now = Instant::now();
        let millis = |d: std::time::Duration| i64::try_from(d.as_millis()).unwrap_or(i64::MAX);
        let expire = match self.deadline.checked_duration_since(now) {
            Some(left) => millis(left),
            None => -millis(now - self.deadline),
        };
        Checked {
            backend: self.ctx.backend,
            server: self.ctx.server,
            agent: self.agent.is_some(),
            external: false,
            stage: Stage::Running,
            expire,
            connector: Some(self.connection.is_some() || self.h2.is_some()),
            ruleset: Some((ruleset, step)),
            received: self.ctx.received.len(),
            size: self.ctx.bufsize(),
            pending: self.pending,
        }
    }

    #[inline]
    pub(super) fn say(
        &self,
        level: usize,
        events: u64,
        at: &'static str,
        function: Option<&'static str>,
        message: &str,
    ) {
        if self.tracing() {
            let place = Place {
                source: SOURCE,
                level,
                events,
                at,
                function,
            };
            check::line(self.shared, &place, &self.checked(), message);
        }
    }

    /// `TRACE_DEVEL()` and its like, which name their function.
    #[inline]
    pub(super) fn devel(
        &self,
        events: u64,
        at: &'static str,
        function: &'static str,
        message: &str,
    ) {
        self.say(level::DEVELOPER, events, at, Some(function), message);
    }

    #[inline]
    pub(super) fn state(&self, events: u64, at: &'static str, message: &str) {
        self.say(level::STATE, events, at, None, message);
    }

    #[inline]
    pub(super) fn proto(&self, events: u64, at: &'static str, message: &str) {
        self.say(level::PROTO, events, at, None, message);
    }

    #[inline]
    pub(super) fn error(&self, events: u64, at: &'static str, message: &str) {
        self.say(level::ERROR, events, at, None, message);
    }

    fn leave_rules(&self) {
        self.devel(
            event::RUN,
            "src/tcpcheck.c:3049",
            "tcpcheck_main",
            "leaving",
        );
    }

    fn enter_rules(&self) {
        self.devel(
            event::EVAL,
            "src/tcpcheck.c:2867",
            "tcpcheck_main",
            "entering",
        );
    }

    fn io(&self, at: &'static str, message: &str) {
        self.devel(event::WAKE, at, "srv_chk_io_cb", message);
    }

    pub(super) fn process(&self, at: &'static str, message: &str) {
        self.devel(event::TASK_WAKE, at, "process_chk_conn", message);
    }

    /// The run begins (`process_chk_conn` up to the first rule).
    pub(super) fn starts(&self) {
        if !self.tracing() {
            return;
        }
        // There is no stream connector before the rules run.
        let without = Checked {
            connector: None,
            ..self.checked()
        };
        let said = |stage, level, events, at, function, message| {
            let place = Place {
                source: SOURCE,
                level,
                events,
                at,
                function,
            };
            check::line(self.shared, &place, &Checked { stage, ..without }, message);
        };
        said(
            Stage::Sleeping,
            level::DEVELOPER,
            event::TASK_WAKE,
            "src/check.c:1169",
            Some("process_chk_conn"),
            "entering",
        );
        said(
            Stage::Ready,
            level::DEVELOPER,
            event::RUN,
            "src/check.c:458",
            Some("set_server_check_status"),
            "in",
        );
        said(
            Stage::Running,
            level::STATE,
            event::TASK_WAKE | event::START,
            "src/check.c:1316",
            None,
            "init new health-check",
        );
        self.enter_rules();
    }

    /// The connection before is closed in a turn of its own before the next
    /// one is made.
    pub(super) fn closes_first(&mut self) {
        if !self.tracing() {
            return;
        }
        self.devel(
            event::EVAL | event::CONNECT,
            "src/tcpcheck.c:2929",
            "tcpcheck_main",
            "wait previous connection closure",
        );
        self.leave_rules();
        if self.phase == Phase::Woken {
            self.io("src/check.c:1099", "leaving");
        }
        self.process("src/check.c:1169", "entering");
        self.devel(
            event::TASK_WAKE | event::RUN,
            "src/check.c:1346",
            "process_chk_conn",
            "closing current connection",
        );
        self.enter_rules();
        self.proto(event::EVAL, "src/tcpcheck.c:2882", "resume rule evaluation");
        self.phase = Phase::Starting;
    }

    /// The connect rule at `at` has its connection, and runs once more while
    /// the handshake goes on.
    pub(super) fn awaits_handshake(&mut self, at: usize) {
        if !self.tracing() {
            return;
        }
        let next = self.rules.steps[at + 1..]
            .iter()
            .find(|s| !matches!(s.action, Action::Variable(_) | Action::Comment(_)));
        if matches!(next.map(|s| &s.action), Some(Action::Send(_))) {
            self.devel(
                event::CONNECT,
                "src/tcpcheck.c:1692",
                "tcpcheck_eval_connect",
                "not connected yet",
            );
        } else {
            for (line, message) in [
                ("src/tcpcheck.c:2280", "entering"),
                ("src/tcpcheck.c:2283", "waiting for response"),
                ("src/tcpcheck.c:2340", "leaving"),
            ] {
                self.devel(event::RX_DATA, line, "tcpcheck_eval_recv", message);
            }
        }
        self.connected_lines();
        self.pause();
    }

    /// The handshake the rule waited for is over, which wakes it.
    pub(super) fn handshake_ended(&mut self) {
        if !self.tracing() {
            return;
        }
        self.resume();
        self.proto(event::EVAL, "src/tcpcheck.c:2882", "resume rule evaluation");
        self.proto(
            event::EVAL | event::CONNECT,
            "src/tcpcheck.c:2934",
            "eval connect rule",
        );
        self.devel(
            event::CONNECT,
            "src/tcpcheck.c:1673",
            "tcpcheck_eval_connect",
            "entering",
        );
    }

    /// The run waits.
    pub(super) fn pause(&mut self) {
        if self.tracing() {
            match self.phase {
                Phase::Starting => {
                    self.leave_rules();
                    self.devel(
                        event::TASK_WAKE | event::RUN,
                        "src/check.c:1357",
                        "process_chk_conn",
                        "health-check not expired",
                    );
                    self.process("src/check.c:1479", "leaving");
                }
                Phase::Woken => {
                    self.leave_rules();
                    self.io("src/check.c:1099", "leaving");
                }
                Phase::Paused | Phase::Ended => {}
            }
        }
        self.phase = Phase::Paused;
    }

    /// The connection wakes the run.
    pub(super) fn resume(&mut self) {
        self.io("src/check.c:1060", "entering");
        self.enter_rules();
        self.phase = Phase::Woken;
    }

    /// The lines of `chk_report_conn_err()` around the result `record` takes.
    pub(super) fn report_error(&mut self, record: impl FnOnce(&mut Self)) {
        let events = event::END | event::FAILURE;
        self.devel(events, "src/check.c:821", "chk_report_conn_err", "entering");
        self.step_line();
        record(self);
        self.devel(events, "src/check.c:982", "chk_report_conn_err", "leaving");
    }

    /// Where in a `tcp-check` ruleset the connection failed.
    fn step_line(&self) {
        if self.rules.protocol != Protocol::Tcp {
            return;
        }
        let action = self.at.map(|at| &self.rules.steps[at].action);
        let implicit =
            |at: usize| matches!(&self.rules.steps[at].action, Action::Connect(c) if c.implicit);
        let (at, message) = match action {
            _ if self
                .at
                .is_none_or(|at| expect::step_id(&self.rules.steps[at], implicit(at)) == 0) =>
            {
                ("src/check.c:834", "initial connection failure")
            }
            Some(Action::Connect(_)) => ("src/check.c:845", "connection failure"),
            Some(Action::Expect(_)) => ("src/check.c:896", "expect rule failed"),
            Some(Action::Send(_)) => ("src/check.c:900", "send rule failed"),
            _ => return,
        };
        let events = event::END | event::FAILURE;
        self.devel(events, at, "chk_report_conn_err", message);
    }

    /// What comes before the result of a connection which failed, or with
    /// `expired` of a time which ran out.
    pub(super) fn failing(&mut self, expired: bool) {
        // A connection which fails has woken the run.
        if !expired && self.phase == Phase::Paused {
            self.resume();
        }
        if expired {
            if self.phase == Phase::Woken {
                self.pause();
            }
            self.process("src/check.c:1169", "entering");
            self.error(
                event::TASK_WAKE | event::END | event::FAILURE,
                "src/check.c:1341",
                "report connection error",
            );
        } else if self.phase == Phase::Woken {
            self.error(
                event::EVAL | event::ERROR,
                "src/tcpcheck.c:3039",
                "report connection error",
            );
        } else {
            self.error(
                event::CONNECT | event::ERROR,
                "src/tcpcheck.c:1991",
                "report connection error",
            );
        }
    }

    /// What follows it.
    pub(super) fn failed_lines(&mut self, expired: bool) {
        if expired {
            self.phase = Phase::Ended;
        } else if self.phase == Phase::Woken {
            self.leave_rules();
            self.error(
                event::WAKE | event::END | event::FAILURE,
                "src/check.c:1079",
                "report connection error",
            );
            self.io("src/check.c:1099", "leaving");
            self.process("src/check.c:1169", "entering");
            self.phase = Phase::Ended;
        } else {
            self.error(
                event::CONNECT | event::ERROR,
                "src/tcpcheck.c:2014",
                "connect failed, report connection error",
            );
            self.devel(
                event::CONNECT,
                "src/tcpcheck.c:2023",
                "tcpcheck_eval_connect",
                "leaving",
            );
            self.error(
                event::EVAL | event::ERROR,
                "src/tcpcheck.c:3039",
                "report connection error",
            );
            self.leave_rules();
            self.phase = Phase::Ended;
        }
    }

    /// The run is over, before its connection is closed.
    pub(super) fn ends(&mut self) {
        match self.phase {
            Phase::Woken => {
                self.leave_rules();
                self.io("src/check.c:1099", "leaving");
                self.process("src/check.c:1169", "entering");
            }
            Phase::Starting => self.leave_rules(),
            Phase::Paused | Phase::Ended => {}
        }
        self.state(
            event::TASK_WAKE | event::END,
            "src/check.c:1364",
            "health-check complete or aborted",
        );
    }
}
