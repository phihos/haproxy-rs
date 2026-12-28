//! `add backend`, and what goes with a backend which is removed.
//! C: proxy.c: cli_parse_add_backend
//!
//! A backend made at run time is one more entry of the lists of `hap_core::slots`: its state and
//! its log lines are pushed before the proxy itself, which makes it visible.

use hap_core::msg;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use hap_config::dynamic::{Backend, Failure, Said};
use hap_config::proxy::Caps;

use crate::Shared;
use crate::filters::trace;
use crate::log::ProxyLog;
use crate::runtime::ProxyState;

/// What `add backend` was told, without `taken`.
pub(crate) struct Made {
    pub said: Vec<Said>,
    /// Why the new backend takes no server at run time.
    pub no_dynamic_servers: Option<Vec<u8>>,
}

/// Makes and publishes the backend (unpublished for switching rules), unless it cannot be.
pub(crate) fn add(
    shared: &Arc<Shared>,
    mut wanted: Backend<'_>,
) -> Result<Made, (Failure, Vec<Said>)> {
    let (at, made) = {
        let _one_at_a_time = shared.changes.lock();
        wanted.taken = shared
            .proxies
            .live()
            .find(|(_, p)| p.name == wanted.name)
            .map(|(_, p)| {
                let kind = if p.caps.contains(Caps::LISTEN) {
                    "proxy"
                } else {
                    p.type_name()
                };
                [kind.as_bytes(), b" ", &p.name].concat()
            });
        let mut runtime = shared.runtime.lock();
        let runtime = runtime.as_mut().ok_or_else(|| {
            let why = b"no configuration to make it from".to_vec();
            (Failure::Creation(why), Vec::new())
        })?;
        let (proxy, said) = runtime.backend(&wanted);
        let mut proxy = match proxy {
            Ok(proxy) => proxy,
            Err(failure) => return Err((failure, said)),
        };
        let mut used: Vec<u32> = runtime.forward_ids().collect();
        used.extend(shared.proxies.live().map(|(_, p)| p.uuid));
        used.sort_unstable();
        let mut number = shared.next_backend.load(Ordering::Relaxed);
        while used.binary_search(&number).is_ok() {
            number += 1;
        }
        proxy.uuid = number;
        shared.next_backend.store(number, Ordering::Relaxed);
        let state = ProxyState::new(
            &proxy,
            shared.thread_groups as usize,
            shared.threads as usize,
        );
        state.unpublished.store(true, Ordering::Relaxed);
        let no_dynamic_servers = (!state.balancer.takes_any_weight()).then(|| {
            let kind = proxy.type_name();
            msg!(
                "{} '{}' uses a non dynamic load balancing method",
                kind,
                proxy.name
            )
        });
        shared.states.add(state);
        shared
            .logs
            .proxies
            .add(ProxyLog::new(&proxy, &shared.logs.sinks));
        let at = shared.proxies.add(proxy);
        (
            at,
            Made {
                said,
                no_dynamic_servers,
            },
        )
    };
    // Outside the lock: a script may call back.
    if shared
        .lua
        .init_filters_of(shared, shared.threads as usize, at)
        .is_err()
    {
        let _one_at_a_time = shared.changes.lock();
        shared.proxies.remove(at);
        let why = b"failed to initialize the filters".to_vec();
        return Err((Failure::Creation(why), made.said));
    }
    trace::initialized([&shared.proxies[at]]);
    Ok(made)
}

/// What the threads say of the filters of the backend at `at`. C leaves this to
/// tasks of theirs, which run after the command has said what it did.
pub(crate) fn started(shared: &Shared, at: usize) {
    let proxy = &shared.proxies[at];
    for tid in 0..shared.threads as usize {
        trace::thread([proxy], tid, true);
    }
}

/// What the removal of the backend at `at` says and gives back.
pub(crate) fn removed(shared: &Shared, at: usize) {
    let proxy = &shared.proxies[at];
    for tid in 0..shared.threads as usize {
        trace::thread([proxy], tid, false);
    }
    trace::deinitialized([proxy]);
    if let Some(runtime) = shared.runtime.lock().as_mut() {
        runtime.forget_backend(&proxy.name);
    }
}
