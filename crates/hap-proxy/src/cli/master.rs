//! The commands of a worker, run by the master for a client which has said
//! `mcli-debug-mode on`: its own command line frontend and no proxy.
//! C: cli.c: `ACCESS_MCLI_DEBUG`

use std::sync::Arc;
use std::sync::atomic::Ordering;

use hap_config::bind::AccessLevel;
use hap_config::env::Environment;
use hap_config::global::Global;
use hap_sample::LocalTime;

use super::command::{self, Client, Reply};
use super::input::Command;
use super::{httpclient, message, wait};
use crate::runtime::Shared;
use crate::{ChildSetup, Developer, ProcessInfo, Setup, ThreadInfo};

/// What the master knows of itself.
pub struct Master {
    pub global: Global,
    pub env: Environment,
    pub hostname: Vec<u8>,
    pub master_id: Vec<u8>,
    pub process: ProcessInfo,
    /// The effective `global.maxconn`.
    pub max_conn: u32,
    pub local_time: fn(i64) -> LocalTime,
    pub child_setup: ChildSetup,
    pub seed: u64,
    pub quiet: bool,
    pub developer: Developer,
    /// What `add server` and `set var` read with.
    pub runtime: hap_config::dynamic::Runtime,
}

/// The process as the worker's commands see it.
pub struct State(Arc<Shared>);

impl State {
    pub fn new(master: Master) -> State {
        let mut global = master.global;
        // The master binds none of the `stats socket` lines and has no rings
        // nor loggers of the configuration.
        global.stats.sockets.clear();
        let mut setup = Setup {
            netns: Vec::new(),
            process: master.process,
            developer: master.developer,
            tls: Default::default(),
            global: global.clone(),
            proxies: Vec::new(),
            http_clients: Vec::new(),
            acme: Vec::new(),
            runtime: Some(Box::new(master.runtime)),
            env: master.env,
            hostname: master.hostname,
            threads: vec![ThreadInfo { index: 0, group: 0 }],
            sockets: Vec::new(),
            max_conn: master.max_conn,
            max_fd: i32::try_from(master.process.max_sockets).ok(),
            local_time: master.local_time,
            child_setup: master.child_setup,
            on_thread_start: Arc::new(|_| {}),
            on_threads_started: Box::new(|| {}),
            seed: master.seed,
            vars: Default::default(),
            patterns: Vec::new(),
            http_errors: Default::default(),
            userlists: Default::default(),
            hardening: Default::default(),
            caches: Vec::new(),
            fcgi_apps: Default::default(),
            lua: Vec::new(),
            mailers: Default::default(),
            lua_filters: Vec::new(),
            default_filters: Vec::new(),
            master_id: Some(master.master_id),
            startup_log: Default::default(),
            early_logs: Vec::new(),
            quiet: master.quiet,
            traces: false,
            log_sections: Default::default(),
            peers: Default::default(),
            old_processes: 0,
            resolvers: Default::default(),
        };
        let threads = std::mem::take(&mut setup.threads);
        let shared = crate::shared(&mut setup, global, &threads);
        State(Arc::new(shared))
    }
}

impl State {
    /// Sets what `show info` counts of the master's own command line: the
    /// connections, each a stream, those there are now and the requests.
    pub fn counted(&self, connections: u64, requests: u64, clients: u32) {
        let mut totals = self.0.totals.lock();
        (totals.connections, totals.streams) = (connections, connections);
        totals.current_streams = clients;
        drop(totals);
        // C's master has a task for its `MASTER` proxy, one for the stream of
        // each client and one for the applet of the one which asks.
        self.0.master_tasks.store(clients + 2, Ordering::Relaxed);
        self.0.jobs.store(1 + clients, Ordering::Relaxed);
        let requests = u32::try_from(requests).unwrap_or(u32::MAX);
        self.0.logs.requests.store(requests, Ordering::Relaxed);
    }
}

/// Whether a command has left the messages of the thread marked `CLI : `,
/// the master's own among them.
pub fn marks_messages() -> bool {
    crate::usermsgs::marked()
}

/// Whether a worker has the command the words name.
pub fn knows(words: &[Vec<u8>]) -> bool {
    command::listed().any(|command| {
        command
            .words
            .iter()
            .enumerate()
            .all(|(at, word)| words.get(at).is_some_and(|w| w == word.as_bytes()))
    })
}

/// The settings of one client of the master for the commands of a worker.
pub struct Session(Client);

impl Session {
    /// `line` is the level of the line which accepted the client.
    pub fn new(state: &State, line: AccessLevel) -> Session {
        let mut client = Client::without_line(state.0.clone());
        client.line_level = line;
        Session(client)
    }

    /// Runs one command and appends its answer. False if no line feed ends it.
    pub async fn run(
        &mut self,
        level: AccessLevel,
        expert: bool,
        experimental: bool,
        line: &Command<'_>,
        out: &mut Vec<u8>,
    ) -> bool {
        let client = &mut self.0;
        (client.level, client.expert, client.experimental) = (level, expert, experimental);
        match client.execute(line) {
            Reply::Silent | Reply::Script(_) => {}
            // There is no listening socket to send, and nothing ends it.
            Reply::Sockets => return false,
            Reply::Message(severity, text) => out.extend(message(client, severity, &text)),
            Reply::Output(text) => out.extend(text),
            Reply::Dump(mut dump) => while dump.next(out) {},
            // The client's side has ended with its line: what there is, once.
            Reply::Follow(mut follow) => {
                let room = client.shared.global.tune.bufsize as usize;
                while !follow.read(out, room) {}
            }
            Reply::Wait(wait) => {
                let (mut buffer, mut chunk, mut ended) = (Vec::new(), [0; 1], true);
                let input = wait::Input {
                    reader: &mut tokio::io::empty(),
                    buffer: &mut buffer,
                    chunk: &mut chunk,
                    ended: &mut ended,
                };
                if let Some(Reply::Message(severity, text)) =
                    wait::run(&client.shared, wait, input).await
                {
                    out.extend(message(client, severity, &text));
                }
            }
            Reply::Http(exchange) => {
                let (mut buffer, mut chunk, mut ended) = (Vec::new(), [0; 1], true);
                let input = wait::Input {
                    reader: &mut tokio::io::empty(),
                    buffer: &mut buffer,
                    chunk: &mut chunk,
                    ended: &mut ended,
                };
                let _ = httpclient::answer(exchange, input, out, client.timeout).await;
            }
            Reply::Quic(which, format) => {
                out.extend(client.shared.quic.listed.dump(which, format).await);
            }
        }
        !std::mem::take(&mut client.no_line_feed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(line: &str) -> Vec<Vec<u8>> {
        line.split(' ').map(|w| w.as_bytes().to_vec()).collect()
    }

    #[test]
    fn a_command_of_a_worker_is_known_by_its_first_words() {
        assert!(knows(&words("show map x")));
        assert!(knows(&words("add backend b from d")));
        assert!(!knows(&words("show nothing")));
        assert!(!knows(&words("reload")));
    }
}
