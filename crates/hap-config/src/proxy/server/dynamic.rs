//! `add server`: a server of its own line, parsed and checked while the
//! process runs.
//! C: server.c: cli_parse_add_server

use hap_core::slots::Slots;

use super::validate::{self, mux_fits};
use super::{Kind, auto_sni, parse};
use crate::certificates::{self, Files};
use crate::diag::Diagnostics;
use crate::dynamic::Runtime;
use crate::parse::Statement;
use crate::proxy::keywords::Line;
use crate::proxy::sample::Surroundings;
use crate::proxy::{Mode, Proxy, Server, checks};
use hap_sample::expr::ArgContext;

/// The options C does not take for a server added at run time.
const REFUSED: &[&str] = &[
    "cc",
    "check-sni-auto",
    "enabled",
    "init-addr",
    "log-bufsize",
    "log-proto",
    "max-reuse",
    "namespace",
    "no-agent-check",
    "no-check",
    "no-check-reuse-pool",
    "no-check-send-proxy",
    "no-check-ssl",
    "no-send-proxy-v2-ssl",
    "no-send-proxy-v2-ssl-cn",
    "no-ssl",
    "non-stick",
    "redir",
    "resolve-net",
    "resolve-opts",
    "resolve-prefer",
    "resolvers",
    "sni-auto",
    "socks4",
    "ssl-reuse",
    "stick",
    "tcp-md5sig",
    "tcp-ut",
];

pub(super) fn refuses(word: &[u8]) -> bool {
    REFUSED.iter().any(|name| name.as_bytes() == word)
}

impl Runtime {
    /// The server of `server <words...>` in `backend`, without its number
    /// unless `id` gave one; `None` after what is wrong has been said.
    pub(crate) fn parse_server(
        &mut self,
        diag: &mut Diagnostics,
        backend: &Proxy,
        others: &Slots<Proxy>,
        words: &[Vec<u8>],
    ) -> Option<Server> {
        let statement = Statement::from_words(words.to_vec());
        let from = words.windows(2).find(|w| w[0] == b"from").map(|w| &w[1]);
        let mut proxy = backend.shell(from.is_some());
        // `from be:<name>` and `from srv:<name>/...` look at another one.
        let named = from.and_then(|from| {
            let text = from
                .strip_prefix(b"be:")
                .or_else(|| from.strip_prefix(b"srv:"))?;
            text.split(|&c| c == b'/').next()
        });
        self.proxies.list = named
            .and_then(|name| {
                let found = others.live().find(|(_, p)| p.name == name)?;
                Some(found.1.shell(true))
            })
            .into_iter()
            .collect();
        let mut parsed = |line: &mut Line| parse(line, Kind::Dynamic);
        let before = proxy.servers.len();
        let outcome = self.with_line(diag, &mut proxy, &statement, &mut parsed);
        self.proxies.list.clear();
        outcome.ok()?;
        if proxy.servers.len() == before {
            return None;
        }
        let server = proxy.servers.pop()?;
        // What C checks, on a proxy which has this server alone.
        proxy.servers = Slots::from(vec![server]);
        self.check_server(diag, proxy)
    }

    fn check_server(&mut self, diag: &mut Diagnostics, mut proxy: Proxy) -> Option<Server> {
        let server = proxy.servers.first()?;
        if let Some(mux) = server.settings.mux
            && !mux_fits(proxy.mode, mux)
        {
            let message = [
                &server.label(&proxy.name)[..],
                b"MUX protocol is not usable for server.",
            ]
            .concat();
            diag.alert(message);
            return None;
        }
        let mut list = [proxy];
        let mut fatal = false;
        let mut certificates = std::mem::take(&mut self.global.tls);
        certificates.store.options.buffer_size = self.global.tune.bufsize as usize;
        let outcome = validate::check_servers(
            &mut list,
            0,
            &self.global,
            Files {
                system: self.system.as_ref(),
                env: &certificates.env.clone(),
                ca_dir: certificates::CA_DIR,
            },
            &mut certificates.store,
            diag,
            &mut fatal,
            &mut self.proxies.rulesets,
        );
        self.global.tls = certificates;
        if outcome.errors > 0 || outcome.stopped || fatal {
            return None;
        }
        [proxy] = list;
        if proxy.mode == Mode::Http {
            let surroundings = Surroundings {
                system: self.system.as_ref(),
                gai: self.global.getaddrinfo,
                bufsize: self.global.tune.bufsize as usize,
                deprecated_allowed: self.global.deprecated_allowed,
                file: b"",
                line: 0,
            };
            let mut servers = std::mem::take(&mut proxy.servers);
            surroundings.run(
                &mut self.proxies.sample,
                diag,
                &mut proxy,
                ArgContext::Log,
                |env| auto_sni(&mut servers, env),
            );
            proxy.servers = servers;
        }
        validate::post_check(&mut proxy, &self.proxies.rulesets, diag)?;
        // The steps of its health check.
        let surroundings = Surroundings {
            system: self.system.as_ref(),
            gai: self.global.getaddrinfo,
            bufsize: self.global.tune.bufsize as usize,
            deprecated_allowed: self.global.deprecated_allowed,
            file: b"",
            line: 0,
        };
        self.proxies.list = vec![proxy];
        checks::resolve(&mut self.proxies, &surroundings, diag);
        let mut proxy = self.proxies.list.pop()?;
        self.proxies.list.clear();
        proxy.servers.pop()
    }
}
