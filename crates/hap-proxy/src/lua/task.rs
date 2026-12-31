//! The tasks of `core.register_task`: coroutines of their own, which no stream waits for (`hlua_process_task`).

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::runtime::timer::sleep;
use hap_lua::api::{
    Applet, CertificateUpdate, Coroutine, Host, HttpCall, HttpRefusal, HttpRequest, Outcome,
    PatternError, PatternOp, Scalar, Signal, Socket, StreamContext, Subscribed, Txn, Wake,
};
use tokio::task::spawn_local;

use super::cli_stream::CliStream;
use super::events::{self, Waker};
use super::{host, send_error, send_line, turn};
use crate::runtime::Shared;
use hap_sample::pattern::{File, lookup_name};

/// What a task asks of the process.
pub(super) struct TaskHost<'a> {
    pub shared: &'a Arc<Shared>,
    /// What wakes the function when it waits for something.
    pub waker: &'a Arc<Waker>,
    /// The connection of a command of the command line.
    pub applet: Option<&'a mut dyn Applet>,
    /// And its stream.
    pub stream: Option<CliStream<'a>>,
}

impl Host for TaskHost<'_> {
    fn applet(&mut self) -> Option<&mut dyn Applet> {
        match &mut self.applet {
            Some(applet) => Some(&mut **applet),
            None => None,
        }
    }

    fn txn(&mut self) -> Option<&mut dyn Txn> {
        match &mut self.stream {
            Some(stream) => Some(stream),
            None => None,
        }
    }

    fn log(&mut self, _of_stream: bool, level: u8, message: &[u8]) {
        send_line(self.shared, None, level, message);
    }

    fn warning(&mut self, message: &[u8]) {
        host::warning(message);
    }

    fn process_alert(&mut self, message: &[u8]) {
        host::alert(message);
    }

    fn alert(&mut self, message: &[u8]) {
        send_error(self.shared, None, &[message]);
    }

    fn pattern_file(&mut self, name: &[u8]) -> Option<Arc<File>> {
        lookup_name(&self.shared.patterns, name).cloned()
    }

    fn set_certificate(&mut self, update: &CertificateUpdate) -> Result<(), Vec<u8>> {
        super::set_certificate(self.shared, update)
    }

    fn bufsize(&mut self) -> usize {
        self.shared.global.tune.bufsize as usize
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

    fn signal(&mut self) -> Option<Arc<dyn Signal>> {
        Some(self.waker.clone())
    }

    fn subscribe(&mut self, subscribed: Subscribed) {
        events::subscribe(self.shared, subscribed);
    }

    fn sockets(&mut self) -> bool {
        true
    }

    fn max_headers(&mut self) -> usize {
        self.shared.global.tune.max_http_headers.into()
    }

    fn start_http(&mut self, request: HttpRequest) -> Result<Arc<HttpCall>, HttpRefusal> {
        super::httpclient::start(self.shared, request)
    }

    fn connect_socket(&mut self, socket: Arc<Socket>, to: SocketAddr) {
        super::socket::connect(self.shared, socket, to);
    }
}

/// Runs `task` on the calling thread until it ends.
pub(super) fn spawn(shared: Arc<Shared>, task: Coroutine) {
    shared.lua.tasks.fetch_add(1, Ordering::Relaxed);
    spawn_local(async move {
        run(shared.clone(), task).await;
        shared.lua.tasks.fetch_sub(1, Ordering::Relaxed);
    });
}

async fn run(shared: Arc<Shared>, mut task: Coroutine) {
    // The engine has the shared state first, as `core.thread` numbers them.
    let at = task.state() as usize;
    let mut context = StreamContext::default();
    let waker = Arc::new(Waker::default());
    loop {
        let outcome = {
            let Some(mut state) = shared.lua.lock(at) else {
                return;
            };
            state.run_by(crate::watchdog::Lua::Task);
            let mut host = TaskHost {
                shared: &shared,
                waker: &waker,
                applet: None,
                stream: None,
            };
            state.resume(&mut task, &mut context, &mut host, true)
        };
        crate::clock::renew();
        let failure: &[u8] = match outcome {
            Outcome::Again(Wake::Now) => {
                turn().await;
                continue;
            }
            Outcome::Again(Wake::After(millis)) => {
                tokio::select! {
                    () = sleep(Duration::from_millis(millis)) => {}
                    () = waker.raised() => {}
                }
                continue;
            }
            Outcome::Again(Wake::Event | Wake::Sent) => {
                waker.raised().await;
                continue;
            }
            Outcome::Done { .. } => b"",
            Outcome::Error(ref text) | Outcome::Panic(ref text) => text,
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
