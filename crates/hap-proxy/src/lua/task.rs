//! The tasks of `core.register_task`: coroutines of their own, which no stream waits for (`hlua_process_task`).

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hap_lua::api::{
    Coroutine, Host, Outcome, PatternError, PatternOp, Scalar, StreamContext, Wake,
};
use tokio::task::{spawn_local, yield_now};
use tokio::time::sleep;

use super::{host, send_error, send_line};
use crate::runtime::Shared;

/// What a task asks of the process.
struct TaskHost<'a> {
    shared: &'a Arc<Shared>,
}

impl Host for TaskHost<'_> {
    fn log(&mut self, _of_stream: bool, level: u8, message: &[u8]) {
        send_line(self.shared, None, level, message);
    }

    fn warning(&mut self, message: &[u8]) {
        host::warning(message);
    }

    fn alert(&mut self, message: &[u8]) {
        send_error(self.shared, None, &[message]);
    }

    fn now(&mut self) -> (i64, u32) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        (now.as_secs() as i64, now.subsec_micros())
    }

    fn proc_var(&mut self, name: &[u8]) -> Option<Scalar> {
        host::proc_var(self.shared, name)
    }

    fn pattern(
        &mut self,
        op: PatternOp,
        file: &[u8],
        key: &[u8],
        value: &[u8],
    ) -> Result<(), PatternError> {
        host::change_pattern(self.shared, op, file, key, value)
    }

    fn spawn(&mut self, task: Coroutine) {
        spawn(self.shared.clone(), task);
    }
}

/// Runs `task` on the calling thread until it ends.
pub(super) fn spawn(shared: Arc<Shared>, task: Coroutine) {
    spawn_local(run(shared, task));
}

async fn run(shared: Arc<Shared>, mut task: Coroutine) {
    // The engine has the shared state first, as `core.thread` numbers them.
    let at = task.state() as usize;
    let mut context = StreamContext::default();
    loop {
        let outcome = {
            let Some(mut state) = shared.lua.lock(at) else {
                return;
            };
            let mut host = TaskHost { shared: &shared };
            state.resume(&mut task, &mut context, &mut host, true)
        };
        let failure: &[u8] = match outcome {
            Outcome::Again(Wake::Now) => {
                yield_now().await;
                continue;
            }
            Outcome::Again(Wake::After(millis)) => {
                sleep(Duration::from_millis(millis)).await;
                continue;
            }
            // Nothing wakes a task which waits for no time.
            Outcome::Again(Wake::Event | Wake::Sent) => std::future::pending().await,
            Outcome::Done { .. } => b"",
            Outcome::Error(ref text) => text,
            Outcome::Timeout => b"execution timeout",
            Outcome::BurstTimeout => b"burst timeout",
            Outcome::OutOfMemory => b"unknown error",
            Outcome::NotAllowed => b"unknown error",
        };
        if !failure.is_empty() {
            let message = [b"Lua task: ", failure, b"."].concat();
            send_error(&shared, None, &[&message]);
        }
        break;
    }
    if let Some(mut state) = shared.lua.lock(at) {
        state.finish(task);
        state.release(context);
    }
}
