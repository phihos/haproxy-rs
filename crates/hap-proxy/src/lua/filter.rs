//! The states' side of scripts' filters: the copy of its class each `filter` line has, the instances of
//! streams and their callbacks. C: hlua.c: hlua_filter_init, hlua_filter_init_per_thread

use hap_config::proxy::Proxy;
use std::sync::Arc;

use hap_config::filters::FilterConfig;
use hap_lua::api::{
    Callback, CertificateUpdate, FilterError, FilterObject, FilterReturn, Host, PatternError,
    PatternOp, Scalar, StreamContext, Subscribed,
};
use hap_sample::Direction;

use super::host::{FilterView, StreamHost, change_pattern, proc_var, warning};
use super::{Engine, say_line, send_line, task};
use crate::http_rules::Target;
use crate::runtime::Shared;
use hap_sample::pattern::{File, lookup_name};

/// What a filter's parsing function asks of the process, which has no stream yet.
struct StartHost<'a> {
    shared: &'a Arc<Shared>,
    /// For the state of `lua-load`, whose filters C sets up before the log servers are.
    early: bool,
}

impl Host for StartHost<'_> {
    fn process_alert(&mut self, message: &[u8]) {
        super::host::alert(message);
    }

    fn log(&mut self, _of_stream: bool, level: u8, message: &[u8]) {
        if self.early {
            say_line(self.shared, None, level, message);
        } else {
            send_line(self.shared, None, level, message);
        }
    }

    fn warning(&mut self, message: &[u8]) {
        warning(message);
    }

    fn subscribe(&mut self, subscribed: Subscribed) {
        // Its task starts with the threads.
        if super::events::register(self.shared, &subscribed) {
            self.shared.lua.pending.lock().push(subscribed);
        }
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
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        (now.as_secs() as i64, now.subsec_micros())
    }

    fn proc_var(&mut self, name: &[u8]) -> Option<Scalar> {
        proc_var(self.shared, name)
    }

    fn pattern(
        &mut self,
        op: PatternOp,
        file: &[u8],
        key: &[u8],
        value: &[u8],
    ) -> Result<(), PatternError> {
        change_pattern(self.shared, op, file, key, value)
    }

    fn spawn(&mut self, task: hap_lua::api::Coroutine) {
        task::spawn(self.shared.clone(), task);
    }
}

/// `ha_alert()`, which adds nothing to the message.
fn alert(message: &[u8]) {
    let message = message.strip_suffix(b"\n").unwrap_or(message);
    crate::usermsgs::say("ALERT", b"", message, false);
}

/// The lines of the proxies which declare a script's filter: the proxy, the place among its filters, the name
/// and the arguments.
pub(super) fn script_filters(
    at: usize,
    proxy: &Proxy,
) -> impl Iterator<Item = (usize, usize, &[u8], &[Vec<u8>])> {
    let filters = proxy.filters.all.iter().enumerate();
    filters
        .filter(|_| !proxy.disabled)
        .filter_map(move |(number, filter)| match &filter.config {
            FilterConfig::Lua(config) => {
                Some((at, number, config.name.as_slice(), config.args.as_slice()))
            }
            _ => None,
        })
}

impl Engine {
    /// Gives every `filter` line of a script's filter the copy of its class: those of `lua-load` once, those
    /// of `lua-load-per-thread` for each thread. An error ends the start.
    pub fn init_filters(&self, shared: &Arc<Shared>, threads: usize) -> Result<(), ()> {
        // C runs these as each thread starts, before the listeners are enabled.
        self.set_idle(true);
        let done = self.init_filters_of(shared, threads, 0);
        self.set_idle(false);
        done
    }

    /// The same for the proxies from `first` on, those `add backend` made.
    pub fn init_filters_of(
        &self,
        shared: &Arc<Shared>,
        threads: usize,
        first: usize,
    ) -> Result<(), ()> {
        let states = std::iter::once(None).chain((0..threads).map(Some));
        for thread in states {
            let state = thread.map_or(0, |thread| thread + 1);
            // C's buffer of statistics is one for each thread, so what a thread finds there at its start is
            // what it has put there; the first is the one the configuration was read on.
            if thread.is_some_and(|thread| thread > 0) {
                super::world::forget_statistics();
            }
            let proxies = shared.proxies.iter().enumerate().skip(first);
            for (proxy, number, name, args) in
                proxies.flat_map(|(at, proxy)| script_filters(at, proxy))
            {
                if (self.filter_state(name, state.saturating_sub(1)) == Some(0)) != (state == 0) {
                    continue;
                }
                // Start-up has made those of `lua-load`, and `add backend` needs its own.
                if self.confs.read().contains_key(&(state, proxy, number)) {
                    continue;
                }
                let early = thread.is_none();
                let mut host = StartHost { shared, early };
                let conf = self
                    .lock(state)
                    .ok_or_else(|| b"unknown error".to_vec())
                    .and_then(|mut lua| lua.init_filter(name, args, &mut host));
                match conf {
                    Ok(conf) => {
                        let key = (state, proxy, number);
                        self.confs.write().insert(key, Arc::new(conf));
                    }
                    Err(error) => {
                        let text = [b"Lua filter '", name, b"' : ", &error].concat();
                        crate::usermsgs::say_unterminated("ALERT", b"", &text, false);
                        let proxy = String::from_utf8_lossy(&shared.proxies[proxy].name);
                        match thread {
                            None => alert(
                                format!("Failed to initialize filters for proxy '{proxy}'.\n")
                                    .as_bytes(),
                            ),
                            Some(thread) => {
                                let text = format!(
                                    "Failed to initialize filters for proxy '{proxy}' for thread \
                                     {thread}.\n"
                                );
                                alert(text.as_bytes());
                                alert(
                                    format!("failed to initialize thread {thread}.\n").as_bytes(),
                                );
                            }
                        }
                        return Err(());
                    }
                }
            }
        }
        Ok(())
    }

    /// Which state has the filter for a stream of `thread`.
    fn filter_state(&self, name: &[u8], thread: usize) -> Option<usize> {
        [0, thread + 1].into_iter().find(|&at| {
            self.states
                .get(at)
                .is_some_and(|slot| slot.filters.iter().any(|f| f == name))
        })
    }

    /// `new` of the filter line `at.1` of the proxy `at.0`: the state it runs in and what it gave.
    /// What `last_entity` calls the filter of line `number` of the proxy
    /// `proxy` in `state`; C shows the address of one without an `id`.
    pub fn filter_id(&self, state: usize, (proxy, number): (usize, usize)) -> Vec<u8> {
        let conf = self.confs.read().get(&(state, proxy, number)).cloned();
        match conf.as_deref() {
            Some(conf) => conf.id().map_or_else(
                || format!("{:p}", std::ptr::from_ref(conf)).into_bytes(),
                <[u8]>::to_vec,
            ),
            None => Vec::new(),
        }
    }

    #[allow(clippy::type_complexity)]
    pub fn new_filter(
        &self,
        (proxy, number): (usize, usize),
        name: &[u8],
        target: &mut dyn Target,
    ) -> Option<(
        usize,
        Result<(Option<FilterObject>, [StreamContext; 2]), FilterError>,
    )> {
        let state = self.filter_state(name, target.thread_index())?;
        let conf = self.confs.read().get(&(state, proxy, number)).cloned()?;
        let slot = usize::from(state != 0);
        let mut context = std::mem::take(&mut target.lua_contexts()[slot]);
        let mut host = StreamHost {
            rules: target.backend_index(),
            target,
            done: None,
            applet: None,
            filter: None,
        };
        let made = self
            .lock(state)
            .map(|mut lua| lua.new_filter(&conf, &mut context, &mut host));
        host.target.lua_contexts()[slot] = context;
        Some((state, made?.map(|object| (object, Default::default()))))
    }

    /// Runs a callback of an instance, and says what `txn:done` has made if it was called. `None` if the
    /// instance has no such function.
    #[allow(clippy::type_complexity)]
    pub fn call_filter(
        &self,
        state: usize,
        object: &FilterObject,
        (callback, direction): (Callback, Direction),
        context: &mut StreamContext,
        (target, view): (&mut dyn Target, FilterView<'_>),
    ) -> Option<(
        Result<FilterReturn, FilterError>,
        Option<Option<Box<hap_http::message::Message>>>,
    )> {
        let http = target.is_http();
        let response = direction == Direction::Response;
        let mut host = StreamHost {
            rules: target.backend_index(),
            target,
            done: None,
            applet: None,
            filter: Some(view),
        };
        let ran = self.lock(state).and_then(|mut lua| {
            lua.call_filter(object, callback, (http, response), context, &mut host)
        })?;
        Some((ran, host.done))
    }

    /// Forgets an instance and what its callbacks kept.
    pub fn release_filter(&self, state: usize, object: FilterObject, contexts: [StreamContext; 2]) {
        if let Some(mut lua) = self.lock(state) {
            lua.release_filter(object);
            for context in contexts {
                lua.release(context);
            }
        }
    }
}
