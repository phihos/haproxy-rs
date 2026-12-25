//! Calls into the sample engine on behalf of a proxy.

use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::ffi::OsStrExt;
use std::sync::Arc;

use hap_core::addr::IpFamily;
use hap_sample::Keywords;
use hap_sample::expr::{ArgContext, Own, ParseEnv, Warning};
use hap_sample::pattern::PatternStore;
use hap_sample::vars::VarDesc;

use super::{Caps, Proxy};
use crate::diag::Diagnostics;
use crate::global::System;
use crate::parse::Context;
use crate::sections::ring::Sinks;
use crate::unserved::Unserved;

/// What the sample engine keeps from one line to the next.
#[derive(Debug, Default)]
pub struct SampleState {
    pub patterns: PatternStore,
    /// The fetches and converters scripts have registered.
    pub keywords: Arc<Keywords>,
    /// The filters scripts have registered so far.
    pub lua_filters: Vec<(Vec<u8>, hap_lua::api::FilterClassInfo)>,
    /// `proc` variables that rules declare.
    pub proc_vars: Vec<VarDesc>,
    /// The fetches and converters in use that the runtime cannot answer.
    pub unserved: Unserved,
    /// All sinks, which the `debug` converter names too.
    pub sinks: Sinks,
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
        gai: context.global.getaddrinfo,
        bufsize: context.global.tune.bufsize as usize,
        deprecated_allowed: context.global.deprecated_allowed,
        file: context.file,
        line: context.line,
    };
    let state = &mut context.proxies.sample;
    surroundings.run(state, context.diag, proxy, arguments, parse)
}

/// What a [`ParseEnv`] is made from.
pub(crate) struct Surroundings<'a> {
    pub system: &'a dyn System,
    pub gai: bool,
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
        let (system, gai) = (self.system, self.gai);
        let resolve = move |name: &[u8]| -> Option<Ipv4Addr> {
            match system.resolve(name, Some(IpFamily::V4), gai) {
                Some(IpAddr::V4(address)) => Some(address),
                _ => None,
            }
        };
        let read = move |path: &[u8]| system.read_file(std::ffi::OsStr::from_bytes(path).as_ref());
        let mut env = ParseEnv::new(&resolve, &read);
        env.file = String::from_utf8_lossy(self.file).into_owned();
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
        env.deprecated_allowed = self.deprecated_allowed;
        env.patterns = std::mem::take(&mut state.patterns);
        env.proc_vars = std::mem::take(&mut state.proc_vars);
        env.acls = std::mem::take(&mut proxy.acls);
        env.keywords_of_scripts = state.keywords.clone();

        let result = parse(&mut env);

        for (name, line) in env.sinks.drain(..) {
            let place = (self.file, line);
            state.sinks.find_or_declare(&name, "debug converter", place);
        }
        for keyword in env.unanswered.drain(..) {
            state.unserved.add(keyword.as_bytes(), self.file, self.line);
        }

        state.patterns = std::mem::take(&mut env.patterns);
        state.proc_vars = std::mem::take(&mut env.proc_vars);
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
            .strip_suffix('\n')
            .unwrap_or(&warning.message);
        if warning.diag {
            diag.diag_warning(message);
        } else {
            diag.warning(message);
        }
    }
}
