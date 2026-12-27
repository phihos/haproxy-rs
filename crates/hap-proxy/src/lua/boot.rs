//! `hlua_post_init()`: the states of the other threads and the `register_init` functions, run when
//! everything the threads share has been made and nothing listens.

use std::sync::Arc;

use hap_config::diag::Aside;
use hap_config::global::Loader;
use hap_lua::api::{CertificateUpdate, Host, PatternError, PatternOp, PostInit, State, States};
use hap_sample::pattern::{File, Map, Match};

use super::world::Running;
use crate::runtime::Shared;

/// The host of `register_init`: that of the scripts while they load, with what the process has by now.
struct InitHost<'a, 'b> {
    shared: Arc<Shared>,
    loader: &'a mut Loader<'b>,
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
        self.send_held();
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

/// Runs `hlua_post_init()` for `states` against `shared`.
pub(crate) fn post_init(
    shared: &Arc<Shared>,
    mailers: super::Mailers,
    mut states: States,
    threads: usize,
    loader: &mut Loader<'_>,
    aside: Aside,
) -> Result<Vec<State>, PostInit> {
    states.set_world(Arc::new(Running {
        shared: Arc::downgrade(shared),
        mailers,
    }));
    shared.lua.set_booting(true);
    shared.lua.queue_for(states.take_subscriptions());
    crate::usermsgs::starting(Some(aside));
    let mut host = InitHost {
        shared: shared.clone(),
        loader,
    };
    let done = states.post_init(threads, &mut host);
    host.send_held();
    crate::usermsgs::starting(None);
    shared.lua.set_booting(false);
    done
}
