//! What the master needs to run the commands of a worker itself, which a
//! client asks for with `mcli-debug-mode on`. Nothing of it is made before.

use std::cell::OnceCell;
use std::sync::Arc;
use std::time::Instant;

use hap_config::cond::{Facts, Switches};
use hap_config::dynamic;
use hap_config::global::Global;
use hap_config::proxy::Proxies;
use hap_proxy::ProcessInfo;
use hap_proxy::debug_mode;

use super::{Master, Start};
use crate::cli::Options;
use crate::{postmortem, process, threads};

/// `MASTER_MAXCONN`
const MAX_CONN: i64 = 100;

pub(super) struct Debug {
    /// Taken for the first command.
    global: std::cell::Cell<Option<Box<Global>>>,
    /// `-n`
    max_conn: i64,
    listeners: usize,
    boot: (u64, u64),
    booted: Instant,
    switches: Switches,
    state: OnceCell<debug_mode::State>,
}

impl Debug {
    pub fn new(global: &Global, options: &Options, start: &Start, listeners: usize) -> Debug {
        Debug {
            global: std::cell::Cell::new(Some(Box::new(global.clone()))),
            max_conn: match options.maxconn {
                n if n > 0 => n,
                _ => MAX_CONN,
            },
            listeners,
            boot: start.boot_limits,
            booted: Instant::now(),
            switches: options.switches.clone(),
            state: OnceCell::new(),
        }
    }
}

impl Master {
    /// The process as the commands of a worker see it.
    pub(super) fn debug_state(&self) -> &debug_mode::State {
        let debug = &self.debug;
        debug.state.get_or_init(|| {
            let global = debug.global.take().map(|g| *g).unwrap_or_default();
            // What the reference reports: two for each connection, and for
            // each `-S` line its socket and the ten clients it may have.
            let sockets = 2 * debug.max_conn
                + 35
                + 11 * debug.listeners as i64
                + self.start.listed_fds as i64;
            let max_sockets = u64::try_from(sockets).unwrap_or(0);
            let max_conn = u32::try_from(debug.max_conn).unwrap_or(u32::MAX);
            let runtime = dynamic::Runtime::new(
                Proxies::default(),
                global.clone(),
                self.env.clone(),
                Facts::of_this_build(debug.switches.clone()),
                Box::new(process::Host),
                Default::default(),
            );
            let mut developer = postmortem::Boot::take().report();
            developer
                .tail
                .extend_from_slice(threads::master_summary(&global.cpu).as_bytes());
            debug_mode::State::new(debug_mode::Master {
                developer,
                runtime,
                env: self.env.clone(),
                hostname: process::host_name(),
                master_id: self.master_id.clone(),
                process: ProcessInfo {
                    max_pipes: 0,
                    ulimit_n: max_sockets,
                    max_sockets,
                    hard_max_conn: max_conn,
                    memory_mb: 0,
                    warnings: 0,
                    // Besides the `-S` lines: the socket pair of the worker
                    // and that of a reload.
                    listeners: u32::try_from(debug.listeners + 2).unwrap_or(u32::MAX),
                    boot_ms: debug.booted.elapsed().as_millis() as u64,
                },
                max_conn,
                local_time: process::local_time,
                child_setup: Arc::new(process::child_setup(debug.boot, false)),
                seed: process::random_seed(),
                quiet: false,
                global,
            })
        })
    }
}
