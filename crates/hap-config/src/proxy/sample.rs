//! Calls into the sample engine on behalf of a proxy.

use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::ffi::OsStrExt;
use std::sync::Arc;

use crate::certificates;
use hap_core::addr::IpFamily;
use hap_sample::Keywords;
use hap_sample::expr::JwtCertificates;
use hap_sample::expr::{ArgContext, Own, ParseEnv, Warning};
use hap_sample::pattern::PatternStore;

use super::{Caps, Proxy};
use crate::diag::Diagnostics;
use crate::global::System;
use crate::parse::Context;
use crate::sections::ring::Sinks;
use crate::unserved::Unserved;
use hap_sample::vars::{VarLimits, Vars};

/// What the sample engine keeps from one line to the next.
#[derive(Debug, Default)]
pub struct SampleState {
    pub patterns: PatternStore,
    /// The fetches and converters scripts have registered.
    pub keywords: Arc<Keywords>,
    /// The filters scripts have registered so far.
    pub lua_filters: Vec<(Vec<u8>, hap_lua::api::FilterClassInfo)>,
    /// The `proc` variables of the process: those which lines name, and the
    /// values `set-var` of the `global` section gave.
    pub vars: Vars,
    /// What of `tune.vars` holds for those names.
    pub var_limits: VarLimits,
    /// The fetches and converters in use that the runtime cannot answer.
    pub unserved: Unserved,
    /// All sinks, which the `debug` converter names too.
    pub sinks: Sinks,
    /// Lines are read while the process runs.
    pub running: bool,
    /// Where `ssl_*_session_key` and `ssl_*_unique_id` are used: the proxy,
    /// the keyword and the place.
    pub secret_uses: Vec<(Vec<u8>, &'static str, Vec<u8>, u32)>,
}

/// Runs `parse` with the ACLs of `proxy` and prints what it warned about.
pub(crate) fn with_env<T>(
    context: &mut Context,
    proxy: &mut Proxy,
    arguments: ArgContext,
    parse: impl FnOnce(&mut ParseEnv) -> T,
) -> T {
    let surroundings = Surroundings {
        system: context.system,
        bufsize: context.global.tune.bufsize as usize,
        deprecated_allowed: context.global.deprecated_allowed,
        file: context.file,
        line: context.line,
    };
    let state = &mut context.proxies.sample;
    let mut known = certificates::Known {
        files: certificates::Files {
            system: context.system,
            ca_dir: certificates::CA_DIR,
            env: context.env,
        },
        store: &mut context.global.tls.store,
        reports: Vec::new(),
    };
    surroundings.run_loading(&mut known, state, context.diag, proxy, arguments, parse)
}

/// What a [`ParseEnv`] is made from.
pub(crate) struct Surroundings<'a> {
    pub system: &'a dyn System,
    pub bufsize: usize,
    pub deprecated_allowed: bool,
    pub file: &'a [u8],
    pub line: u32,
}

impl Surroundings<'_> {
    pub(crate) fn run<T>(
        &self,
        state: &mut SampleState,
        diag: &mut Diagnostics,
        proxy: &mut Proxy,
        arguments: ArgContext,
        parse: impl FnOnce(&mut ParseEnv) -> T,
    ) -> T {
        self.run_with(None, state, diag, proxy, arguments, parse)
    }

    /// [`Surroundings::run_with`] the certificates of `known`, then what
    /// loading them said.
    pub(crate) fn run_loading<T>(
        &self,
        known: &mut certificates::Known,
        state: &mut SampleState,
        diag: &mut Diagnostics,
        proxy: &mut Proxy,
        arguments: ArgContext,
        parse: impl FnOnce(&mut ParseEnv) -> T,
    ) -> T {
        let unsupported = known.store.jwt_unsupported().is_some();
        let result = self.run_with(Some(known), state, diag, proxy, arguments, parse);
        certificates::say(diag, std::mem::take(&mut known.reports));
        // A start is refused for it, at the line which named it.
        if let (false, Some(name)) = (unsupported, known.store.jwt_unsupported()) {
            let what = certificates::unsupported_key(name);
            state.unserved.add(&what, self.file, self.line);
        }
        result
    }

    /// [`Surroundings::run`] with the certificates `jwt_*` converters name.
    pub(crate) fn run_with<T>(
        &self,
        certificates: Option<&mut dyn JwtCertificates>,
        state: &mut SampleState,
        diag: &mut Diagnostics,
        proxy: &mut Proxy,
        arguments: ArgContext,
        parse: impl FnOnce(&mut ParseEnv) -> T,
    ) -> T {
        let system = self.system;
        // `str2net()`, which only asks `gethostbyname()`.
        let resolve = move |name: &[u8]| -> Option<Ipv4Addr> {
            match system.resolve(name, Some(IpFamily::V4), false) {
                Some(IpAddr::V4(address)) => Some(address),
                _ => None,
            }
        };
        let read = move |path: &[u8]| system.read_file(std::ffi::OsStr::from_bytes(path).as_ref());
        let mut env = ParseEnv::new(&resolve, &read);
        // A reborrow, for the closures' shorter life.
        env.certificates = certificates.map(|c| c as &mut dyn JwtCertificates);
        env.file = self.file.to_vec();
        env.line = self.line;
        // No caller says `Acl` for the C context of that name, which only the
        // ACL parser sets: it stands for the context left from before.
        env.context = match arguments {
            ArgContext::Acl => proxy.arguments,
            other => other,
        };
        env.own = (!proxy.caps.contains(Caps::DEF)).then(|| Own {
            name: proxy.name.clone(),
            frontend: proxy.caps.contains(Caps::FE),
            backend: proxy.caps.contains(Caps::BE),
        });
        env.bufsize = self.bufsize;
        env.running = state.running;
        env.deprecated_allowed = self.deprecated_allowed;
        env.patterns = std::mem::take(&mut state.patterns);
        env.vars = std::mem::take(&mut state.vars);
        env.var_limits = state.var_limits;
        env.acls = std::mem::take(&mut proxy.acls);
        env.no_proxy = proxy.without_acls;
        env.keywords_of_scripts = state.keywords.clone();

        let result = parse(&mut env);

        for (name, line) in env.sinks.drain(..) {
            let place = (self.file, line);
            state
                .sinks
                .find_or_declare(&name, b"debug converter", place);
        }
        for keyword in env.unanswered.drain(..) {
            state.unserved.add(keyword.as_bytes(), self.file, self.line);
        }
        for keyword in env.connection_secrets.drain(..) {
            let place = (proxy.name.clone(), keyword, self.file.to_vec(), self.line);
            state.secret_uses.push(place);
        }
        for pattern in env.unrunnable.drain(..) {
            state.unserved.add_regex(&pattern, self.file, self.line);
        }

        state.patterns = std::mem::take(&mut env.patterns);
        state.vars = std::mem::take(&mut env.vars);
        proxy.acls = std::mem::take(&mut env.acls);
        proxy.arguments = env.context;
        proxy.bad_regexes.append(&mut env.bad_regexes);
        print(diag, env.warnings);
        result
    }
}

pub(super) fn print(diag: &mut Diagnostics, warnings: Vec<Warning>) {
    for warning in warnings {
        let message = warning
            .message
            .strip_suffix(b"\n")
            .unwrap_or(&warning.message);
        if warning.diag {
            diag.diag_warning(message);
        } else {
            diag.warning(message);
        }
    }
}
