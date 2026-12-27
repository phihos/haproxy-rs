//! The lines of the source `check`: health and agent checks.
//! C: check.c: check_trace()

use std::io::Write as _;

use super::{Context, Place, Shown, say, source};
use crate::checks::status::Status;
use crate::runtime::Shared;

pub(crate) const SOURCE: usize = source::CHECK;

/// `CHK_EV_*`
pub(crate) mod event {
    pub const TASK_WAKE: u64 = 1 << 0;
    pub const START: u64 = 1 << 1;
    pub const WAKE: u64 = 1 << 2;
    pub const RUN: u64 = 1 << 3;
    pub const END: u64 = 1 << 4;
    pub const SUCCESS: u64 = 1 << 5;
    pub const FAILURE: u64 = 1 << 6;
    pub const EVAL: u64 = 1 << 7;
    pub const ERROR: u64 = 1 << 8;
    pub const CONNECT: u64 = 1 << 9;
    pub const SEND: u64 = 1 << 10;
    pub const EXPECT: u64 = 1 << 11;
    pub const RX_DATA: u64 = 1 << 13;
    pub const RX_ERROR: u64 = 1 << 15;
    pub const TX_DATA: u64 = 1 << 16;
    /// `CHK_EV_TCPCHK`, whose lines say where the ruleset stands.
    pub const RULES: u64 = 0x1f80;
}

/// `CHK_ST_SLEEPING`, `READY` and `INPROGRESS`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Stage {
    #[default]
    Sleeping,
    Ready,
    Running,
}

/// Which check, and where its run stands.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Checked {
    pub backend: usize,
    pub server: usize,
    pub agent: bool,
    pub external: bool,
    pub stage: Stage,
    /// Milliseconds until the time of the check is up, negative past it.
    pub expire: i64,
    /// Whether there is a stream connector, and in it a connection.
    pub connector: Option<bool>,
    /// The kind of the ruleset and the id of its current step.
    pub ruleset: Option<(&'static str, Option<u32>)>,
    /// Bytes in the buffer of what has been received.
    pub received: usize,
    pub size: usize,
    /// A result the run has found and the server's check does not have yet:
    /// C takes it at once.
    pub pending: Option<Status>,
}

/// A line said outside a run: about the check as it stands.
#[inline]
pub(crate) fn outside(
    shared: &Shared,
    (backend, server): (usize, usize),
    agent: bool,
    external: bool,
    (level, events, at, function): (usize, u64, &'static str, Option<&'static str>),
    stage: Stage,
    message: &str,
) {
    if !shared.logs.trace.on(SOURCE) {
        return;
    }
    let checked = Checked {
        backend,
        server,
        agent,
        external,
        stage,
        ..Checked::default()
    };
    let place = Place {
        source: SOURCE,
        level,
        events,
        at,
        function,
    };
    line(shared, &place, &checked, message);
}

/// Writes a line of `place` about `checked`. Ask [`super::Tracer::on`] first.
pub(crate) fn line(shared: &Shared, place: &Place, checked: &Checked, message: &str) {
    let server = &shared.states[checked.backend].servers[checked.server];
    let context = Context {
        backend: checked.backend + 1,
        server: std::ptr::from_ref(server).addr(),
        check: std::ptr::from_ref(server).addr() + usize::from(checked.agent),
        ..Context::default()
    };
    say(shared, place, &context, message, |shown, line| {
        about(shared, place.events, checked, shown, context.check, line);
    });
}

fn about(
    shared: &Shared,
    events: u64,
    checked: &Checked,
    shown: Shown,
    id: usize,
    line: &mut Vec<u8>,
) {
    let proxy = &shared.proxies[checked.backend];
    let server = &proxy.servers[checked.server];
    let run = &shared.states[checked.backend].servers[checked.server];
    let kind = match () {
        _ if checked.external => 'E',
        _ if checked.agent => 'A',
        _ => 'H',
    };
    let mut check = if checked.agent {
        run.agent.snapshot()
    } else {
        run.health.snapshot()
    };
    if let Some(status) = checked.pending {
        check.record(status, b"");
    }
    let _ = write!(line, " : [{kind}] SRV=");
    line.extend_from_slice(&server.name);
    let (health, of, state) = if check.health >= check.rise {
        let up = if run.settings().weight != 0 {
            "UP"
        } else {
            "DRAIN"
        };
        (check.health - check.rise + 1, check.fall, up)
    } else {
        (check.health, check.rise, "DOWN")
    };
    let _ = write!(line, " status={health}/{of} {state} exp={}", checked.expire);
    // `clean`
    if shown.verbosity == 1 {
        return;
    }
    let result = ["UNK", "-", "FAIL", "PASS", "COND"];
    let result_name = result.get(usize::from(check.result)).unwrap_or(&"UNK");
    let status: Status = check.status;
    let _ = write!(
        line,
        " - last={}({})/{result_name}({})",
        status.info(),
        status.number(),
        check.result
    );
    // `CHK_ST_CONFIGURED`, `ENABLED`, `AGENT`, and the stage.
    let mut flags = 0x6 | if checked.agent { 0x10 } else { 0 };
    flags |= match checked.stage {
        Stage::Sleeping => 0x1000,
        Stage::Ready => 0x800,
        Stage::Running => 0x801,
    };
    let _ = write!(line, " check={id:#x}(0x{flags:08x})");
    // `minimal`
    if shown.verbosity == 2 {
        return;
    }
    if let Some(connection) = checked.connector {
        // The flags of C's connection and stream connector have no
        // counterpart here.
        let conn = if connection { id + 1 } else { 0 };
        let _ = write!(
            line,
            " - conn={conn:#x}(0x00000000) sc={:#x}(0x00000000)",
            id + 2
        );
    }
    if checked.external {
        return;
    }
    if events & event::RULES != 0
        && let Some((ruleset, step)) = checked.ruleset
    {
        match step {
            Some(step) => {
                let _ = write!(line, " - tcp-check=({ruleset},{step})");
            }
            None => {
                let _ = write!(line, " - tcp-check=({ruleset},-)");
            }
        }
    }
    if shown.level > 1 {
        let size = if checked.received == 0 {
            0
        } else {
            checked.size
        };
        let _ = write!(line, " bi={}@0x0+0/{size} bo=0@0x0+0/0", checked.received);
    }
}
