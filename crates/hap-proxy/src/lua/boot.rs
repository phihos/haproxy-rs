//! What runs when everything the threads share has been made and nothing listens: `new` of the `filter`
//! lines whose filters `lua-load` registered (`hlua_filter_init`), which C runs with the checks after those
//! of the configuration, then `hlua_post_init()`: the states of the other threads and the `register_init`
//! functions.

use std::sync::Arc;

use hap_config::diag::Aside;
use hap_config::global::Loader;
use hap_lua::api::{CertificateUpdate, Host, PatternError, PatternOp, PostInit, State, States};
use hap_sample::pattern::{File, Map, Match};

use super::StartedFilter;
use super::filter::script_filters;
use super::world::Running;
use crate::runtime::{Shared, Status};

/// Why the start ends.
pub enum PostInitError {
    /// What the `new` of a `filter` line of the proxy `proxy` says.
    Filter { error: Vec<u8>, proxy: Vec<u8> },
    /// What `hlua_post_init()` says.
    Scripts(PostInit),
}

/// The host of `register_init`: that of the scripts while they load, with what the process has by now.
struct InitHost<'a, 'b> {
    shared: Arc<Shared>,
    loader: &'a mut Loader<'b>,
    /// The loggers can take what is logged. While the configuration is checked they cannot.
    logging: bool,
}

impl InitHost<'_, '_> {
    /// Sends what has been logged for the loggers, which exist now.
    fn send_held(&mut self) {
        for (level, line) in self.loader.take_held() {
            let cut = &line[..line.len().min(self.shared.logs.size.saturating_sub(1))];
            self.shared
                .logs
                .send_global(level, cut, self.shared.local_time);
        }
    }
}

impl Host for InitHost<'_, '_> {
    fn pattern_file(&mut self, name: &[u8]) -> Option<Arc<File>> {
        self.loader.pattern_file(name)
    }

    fn bufsize(&mut self) -> usize {
        self.loader.bufsize()
    }

    fn pattern(
        &mut self,
        op: PatternOp,
        file: &[u8],
        key: &[u8],
        value: &[u8],
    ) -> Result<(), PatternError> {
        self.loader.pattern(op, file, key, value)
    }

    fn load_map(
        &mut self,
        name: &[u8],
        method: Match,
        place: (&str, u32),
    ) -> Result<Arc<Map>, Vec<u8>> {
        self.loader.load_map(name, method, place)
    }

    fn log(&mut self, of_stream: bool, level: u8, message: &[u8]) {
        self.loader.log(of_stream, level, message);
        match self.logging {
            true => self.send_held(),
            false => drop(self.loader.take_held()),
        }
    }

    fn warning(&mut self, message: &[u8]) {
        self.loader.warning(message);
    }

    fn now(&mut self) -> (i64, u32) {
        self.loader.now()
    }

    fn set_certificate(&mut self, update: &CertificateUpdate) -> Result<(), Vec<u8>> {
        super::set_certificate(&self.shared, update)?;
        // C unlocks a lock it has unlocked already, which leaves it taken.
        crate::cli::ssl::keep_locked(&self.shared);
        Ok(())
    }
}

/// Gives every `filter` line of a filter which the state of `lua-load` has the copy of its class.
fn init_filters(
    shared: &Shared,
    states: &mut States,
    host: &mut InitHost<'_, '_>,
) -> Result<Vec<StartedFilter>, PostInitError> {
    let mut started = Vec::new();
    for (at, proxy) in shared.proxies.iter().enumerate() {
        // A function which ran for an earlier line may have stopped it.
        if shared.states[at].status() == Status::Stopped {
            continue;
        }
        for (at, number, name, args) in script_filters(at, proxy) {
            match states.init_shared_filter(name, args, host) {
                None => {}
                Some(Ok(conf)) => started.push(((at, number), conf)),
                Some(Err(error)) => {
                    let error = [b"Lua filter '", name, b"' : ", &error].concat();
                    let proxy = proxy.name.clone();
                    return Err(PostInitError::Filter { error, proxy });
                }
            }
        }
    }
    Ok(started)
}

/// Runs the two for `states` against `shared`.
pub(crate) fn post_init(
    shared: &Arc<Shared>,
    mailers: super::Mailers,
    mut states: States,
    threads: usize,
    loader: &mut Loader<'_>,
    aside: Aside,
) -> Result<(Vec<State>, Vec<StartedFilter>), PostInitError> {
    states.set_world(Arc::new(Running {
        shared: Arc::downgrade(shared),
        mailers,
    }));
    shared.lua.set_booting(true);
    shared.lua.set_idle(true);
    shared.lua.queue_for(states.take_subscriptions());
    crate::usermsgs::starting(Some(aside));
    let mut host = InitHost {
        shared: shared.clone(),
        loader,
        logging: false,
    };
    // What start-up has said since the filters' turn.
    let waiting = host.loader.take_output();
    shared.logs.discard(true);
    shared.lua.set_checking(true);
    let done = init_filters(shared, &mut states, &mut host).and_then(|filters| {
        shared.lua.queue_for(states.take_subscriptions());
        shared.logs.discard(false);
        shared.lua.set_checking(false);
        host.loader.say_output(waiting);
        host.logging = true;
        let states = states.post_init(threads, &mut host);
        host.send_held();
        Ok((states.map_err(PostInitError::Scripts)?, filters))
    });
    crate::usermsgs::starting(None);
    shared.lua.set_booting(false);
    shared.lua.set_idle(false);
    done
}
