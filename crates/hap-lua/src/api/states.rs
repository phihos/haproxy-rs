//! The states a configuration builds: the shared one, one per thread, and what they have in common.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use hap_sample::Keywords;

use super::{
    FilterClassInfo, FilterConf, Function, Host, LoadError, Platform, RuleKind, Settings, State,
    Subscribed, World, lock,
};

/// What a state counts towards `tune.lua.maxmem`, which limits all states together.
pub(crate) struct Memory {
    used: Arc<AtomicUsize>,
    counted: usize,
}

impl State {
    /// Runs `f` with the limit which leaves this state what the others do not use.
    pub(crate) fn with_memory<T>(&mut self, f: impl FnOnce(&mut State) -> T) -> T {
        let max = usize::try_from(self.settings.max_memory).unwrap_or(usize::MAX);
        if max == 0 {
            return f(self);
        }
        let used = self.memory.used.load(Ordering::Relaxed);
        let others = used.saturating_sub(self.memory.counted);
        self.lua
            .set_memory_ceiling(max.saturating_sub(others).max(1));
        let result = f(self);
        let now = self.lua.memory_used();
        let before = std::mem::replace(&mut self.memory.counted, now);
        if now >= before {
            self.memory.used.fetch_add(now - before, Ordering::Relaxed);
        } else {
            self.memory.used.fetch_sub(before - now, Ordering::Relaxed);
        }
        result
    }
}

/// Keeps the names the state has registered.
fn note_keywords(keywords: &mut Keywords, state: &State) {
    let data = lock(&state.data);
    for fetch in &data.fetches {
        keywords.add_lua_fetch(&fetch.name);
    }
    for converter in &data.converters {
        keywords.add_lua_conv(&converter.name);
    }
}

/// The states while the configuration is read.
pub struct States {
    pub(crate) settings: Settings,
    platform: Arc<dyn Platform>,
    used: Arc<AtomicUsize>,
    /// The state `lua-load` uses, and that of the first thread.
    shared: State,
    first: State,
    /// The words of every `lua-load-per-thread` line, for the other threads.
    per_thread: Vec<Vec<Vec<u8>>>,
    /// `lua-prepend-path`: the type and the path.
    prepend: Vec<(&'static str, Vec<u8>)>,
    /// Whether a `lua-load` has been seen.
    pub(crate) loaded: bool,
    /// Whether one of them was a `lua-load`, whose state all threads use (`hlua_gload`).
    gload: bool,
    /// The fetches and converters registered so far.
    keywords: Keywords,
    /// The proxies, for the states of the other threads.
    world: Option<Arc<dyn World>>,
}

impl std::fmt::Debug for States {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("States").finish_non_exhaustive()
    }
}

/// What can go wrong after the configuration.
#[derive(Debug, PartialEq, Eq)]
pub struct PostInit {
    /// Alerts, in order.
    pub errors: Vec<Vec<u8>>,
}

fn new_state(
    id: u32,
    settings: Settings,
    platform: &Arc<dyn Platform>,
    used: &Arc<AtomicUsize>,
    keywords: &Keywords,
) -> Result<State, LoadError> {
    let memory = Memory {
        used: used.clone(),
        counted: 0,
    };
    let mut state = State::new(id, settings, platform.clone(), memory, keywords)
        .map_err(|_| LoadError::Message(b"Lua out of memory error".to_vec()))?;
    state.with_memory(|_| {});
    Ok(state)
}

impl States {
    /// `hlua_init()`: the two states that exist from the first Lua line on.
    pub fn new(settings: Settings, platform: Arc<dyn Platform>) -> Result<States, LoadError> {
        let used = Arc::new(AtomicUsize::new(0));
        let keywords = Keywords::default();
        let shared = new_state(0, settings, &platform, &used, &keywords)?;
        let first = new_state(1, settings, &platform, &used, &keywords)?;
        Ok(States {
            settings,
            platform,
            used,
            shared,
            first,
            per_thread: Vec::new(),
            world: None,
            prepend: Vec::new(),
            loaded: false,
            gload: false,
            keywords,
        })
    }

    /// Whether a `lua-load` has been seen.
    pub fn shares_a_state(&self) -> bool {
        self.gload
    }

    pub fn loaded(&self) -> bool {
        self.loaded
    }

    /// Settings read after the states were made apply to them too.
    pub fn set_settings(&mut self, settings: Settings) {
        self.settings = settings;
        self.shared.settings = settings;
        self.first.settings = settings;
    }

    /// Lets the scripts of all threads ask about the proxies and their servers.
    pub fn set_world(&mut self, world: Arc<dyn World>) {
        self.shared.set_world(world.clone());
        self.first.set_world(world.clone());
        self.world = Some(world);
    }

    /// `lua-load <file> [args...]`
    pub fn load(&mut self, words: &[Vec<u8>], host: &mut dyn Host) -> Result<(), LoadError> {
        self.loaded = true;
        self.gload = true;
        let result = self.shared.load(words, host);
        note_keywords(&mut self.keywords, &self.shared);
        result
    }

    /// `lua-load-per-thread <file> [args...]`; the file name is already absolute.
    pub fn load_per_thread(
        &mut self,
        words: &[Vec<u8>],
        host: &mut dyn Host,
    ) -> Result<(), LoadError> {
        self.loaded = true;
        self.per_thread.push(words.to_vec());
        let result = self.first.load(words, host);
        note_keywords(&mut self.keywords, &self.first);
        result
    }

    /// `lua-prepend-path <path> [path|cpath]`
    pub fn prepend_path(&mut self, kind: &'static str, path: &[u8]) -> Result<(), Vec<u8>> {
        self.prepend.push((kind, path.to_vec()));
        self.shared.prepend_path(kind, path)?;
        self.first.prepend_path(kind, path)
    }

    /// The fetches and converters scripts have registered, which later lines may name.
    pub fn keywords(&self) -> &Keywords {
        &self.keywords
    }

    /// The number of arguments of the action `name` (without `lua.`) of `kind`, if a script registered it.
    pub fn action(&self, kind: RuleKind, name: &[u8]) -> Option<usize> {
        [&self.shared, &self.first].into_iter().find_map(|state| {
            lock(&state.data)
                .actions
                .iter()
                .find(|a| a.kind == kind && a.name == name)
                .map(|a| a.nargs)
        })
    }

    /// The names of the actions of `kind` in the order of their registration.
    pub fn action_names(&self, kind: RuleKind) -> Vec<Vec<u8>> {
        let mut names: Vec<Vec<u8>> = Vec::new();
        for state in [&self.shared, &self.first] {
            for action in &lock(&state.data).actions {
                if action.kind == kind && !names.contains(&action.name) {
                    names.push(action.name.clone());
                }
            }
        }
        names
    }

    /// Whether `register_service` was called with this name, for HTTP or for TCP.
    pub fn service(&self, name: &[u8]) -> Option<bool> {
        [&self.shared, &self.first].into_iter().find_map(|state| {
            let data = lock(&state.data);
            data.services
                .iter()
                .find(|s| s.name == name)
                .map(|s| s.http)
        })
    }

    /// The names `register_service` has been called with.
    pub fn service_names(&self) -> Vec<Vec<u8>> {
        let mut names: Vec<Vec<u8>> = Vec::new();
        for state in [&self.shared, &self.first] {
            for service in &lock(&state.data).services {
                if !names.contains(&service.name) {
                    names.push(service.name.clone());
                }
            }
        }
        names
    }

    /// The class of the filter `name` (without `lua.`), if a script has registered it.
    pub fn filter(&mut self, name: &[u8]) -> Option<FilterClassInfo> {
        let shared = self.shared.filter_class(name);
        shared.or_else(|| self.first.filter_class(name))
    }

    /// The filters registered so far.
    pub fn filter_names(&self) -> Vec<Vec<u8>> {
        let mut names = self.shared.filter_names();
        for name in self.first.filter_names() {
            if !names.contains(&name) {
                names.push(name);
            }
        }
        names
    }

    /// Whether the state of `lua-load` has the filter `name`.
    pub fn has_shared_filter(&mut self, name: &[u8]) -> bool {
        self.shared.filter_class(name).is_some()
    }

    /// `new` of the filter `name` as a `filter` line with `args` makes it, if the state of `lua-load` has it:
    /// C sets those up when the configuration has been checked, before `register_init`.
    pub fn init_shared_filter(
        &mut self,
        name: &[u8],
        args: &[Vec<u8>],
        host: &mut dyn Host,
    ) -> Option<Result<FilterConf, Vec<u8>>> {
        self.shared.filter_class(name)?;
        Some(self.shared.init_filter(name, args, host))
    }

    /// The events subscribed to while the scripts were loaded so far.
    pub fn take_subscriptions(&mut self) -> Vec<Subscribed> {
        let mut all = self.shared.take_subscriptions();
        all.append(&mut self.first.take_subscriptions());
        all
    }

    /// Whether a script has said that it sends the mails of the `mailers` sections.
    pub fn native_mailers(&self) -> bool {
        [&self.shared, &self.first]
            .into_iter()
            .any(|state| lock(&state.data).native_mailers)
    }

    /// What has been registered that nothing serves yet; each is given once.
    pub fn take_unserved(&mut self) -> Vec<&'static str> {
        let mut all = Vec::new();
        for state in [&self.shared, &self.first] {
            all.append(&mut lock(&state.data).unserved);
        }
        all.dedup();
        all
    }

    /// `hlua_post_init()`: the states of the other threads, the `register_init` functions, and the check that
    /// every function is registered in all threads or in none. The states come back with the shared one first,
    /// then one per thread.
    pub fn post_init(
        mut self,
        threads: usize,
        host: &mut dyn Host,
    ) -> Result<Vec<State>, PostInit> {
        let mut errors = Vec::new();
        if !self.shared.run_inits(host, &mut errors) {
            return Err(PostInit { errors });
        }
        let world = self.world.take();
        let mut states = vec![self.first];
        for id in 2..=threads.max(1) as u32 {
            let mut state = match new_state(
                id,
                self.settings,
                &self.platform,
                &self.used,
                &self.keywords,
            ) {
                Ok(state) => state,
                Err(error) => {
                    errors.push([b"Lua init: ", error.message()].concat());
                    return Err(PostInit { errors });
                }
            };
            if let Some(world) = &world {
                state.set_world(world.clone());
            }
            for (kind, path) in &self.prepend {
                if let Err(message) = state.prepend_path(kind, path) {
                    errors.push([b"Lua init: ", &message[..]].concat());
                    return Err(PostInit { errors });
                }
            }
            for words in &self.per_thread {
                if let Err(error) = state.load(words, host) {
                    errors.push([b"Lua init: ", error.message()].concat());
                    return Err(PostInit { errors });
                }
            }
            states.push(state);
        }
        for state in &mut states {
            if !state.run_inits(host, &mut errors) {
                return Err(PostInit { errors });
            }
        }
        states.insert(0, self.shared);
        for state in &mut states {
            state.threads = threads.max(1) as u32;
            lock(&state.data).started = true;
        }
        check_references(&states, &mut errors);
        if errors.is_empty() {
            Ok(states)
        } else {
            Err(PostInit { errors })
        }
    }
}

/// Each function must be in the shared state alone, or in every thread's.
fn check_references(states: &[State], errors: &mut Vec<Vec<u8>>) {
    let registered: Vec<Vec<(Function, Vec<u8>)>> = states
        .iter()
        .map(|state| lock(&state.data).functions.clone())
        .collect();
    let mut all: Vec<&(Function, Vec<u8>)> = Vec::new();
    for function in registered.iter().flatten() {
        if !all.contains(&function) {
            all.push(function);
        }
    }
    let threads = &registered[1..];
    // C looks at the filters after everything else.
    all.sort_by_key(|function| function.0 == Function::Filter);
    for function in all {
        let name = String::from_utf8_lossy(&function.1);
        let kind = if function.0 == Function::Filter {
            "filter"
        } else {
            "function"
        };
        let have = threads.iter().filter(|r| r.contains(function)).count();
        if have != 0 && have != threads.len() {
            errors.push(
                format!(
                    "Lua {kind} '{name}' is not referenced in all thread. Expect function in all thread \
                     or in none thread."
                )
                .into_bytes(),
            );
        } else if registered[0].contains(function) == (have != 0) {
            errors.push(
                format!(
                    "Lua {kind} '{name}' is referenced both ins shared Lua context (through lua-load) \
                     and per-thread Lua context (through lua-load-per-thread). these two context \
                     exclusive."
                )
                .into_bytes(),
            );
        }
    }
}
