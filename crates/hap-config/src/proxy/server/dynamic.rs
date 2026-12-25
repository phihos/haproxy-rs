//! `add server`: a server of its own line, parsed and checked while the
//! process runs.
//! C: server.c: cli_parse_add_server

use hap_core::addr::valid_hostname;
use hap_core::slots::Slots;

use hap_core::addr::Address;

use super::validate::{self, chosen_mux, mux_fits};
use super::{Kind, PeerLine, auto_sni, is_quic, parse};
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
    "quic-cc-algo",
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
        // The last one of its name is the one which counts.
        let word = |name: &[u8]| {
            let at = words.iter().rposition(|w| w == name)?;
            words.get(at + 1).map(Vec::as_slice)
        };
        let (from, track) = (word(b"from"), word(b"track"));
        // Any `id` may be the keyword, not the argument of another one.
        let looks = from.is_some() || track.is_some() || words.iter().any(|w| w == b"id");
        let mut proxy = backend.shell(looks);
        let existing = proxy.servers.len();
        // `from be:<name>`, `from srv:<name>/...` and `track <name>/...`
        // look at another one.
        let from = from.and_then(|from| {
            let text = from
                .strip_prefix(b"be:")
                .or_else(|| from.strip_prefix(b"srv:"))?;
            text.split(|&c| c == b'/').next()
        });
        let track = track.and_then(|t| t.iter().rposition(|&c| c == b'/').map(|at| &t[..at]));
        let other = |name: &[u8]| {
            let found = others.live().find(|(_, p)| p.name == name)?;
            Some(found.1.shell(true))
        };
        self.proxies.list = from.and_then(other).into_iter().collect();
        let mut parsed = |line: &mut Line| parse(line, Kind::Dynamic, &mut PeerLine::default());
        let outcome = self.with_line(diag, &mut proxy, &statement, &mut parsed);
        self.proxies.list.clear();
        outcome.ok()?;
        if proxy.servers.len() == existing {
            return None;
        }
        let tracked = track.filter(|&name| name != backend.name).and_then(other);
        self.check_server(diag, proxy, tracked)
    }

    /// What C checks of the last server of `proxy`, which `tracked` may be
    /// the other side of.
    fn check_server(
        &mut self,
        diag: &mut Diagnostics,
        mut proxy: Proxy,
        tracked: Option<Proxy>,
    ) -> Option<Server> {
        let server = proxy.servers.last()?;
        let quic = is_quic(&server.address);
        if let Some(mux) = chosen_mux(server.settings.mux, quic)
            && !mux_fits(proxy.mode, mux, quic)
        {
            let message = [
                &server.label(&proxy.name)[..],
                b"MUX protocol is not usable for server.",
            ]
            .concat();
            diag.alert(message);
            return None;
        }
        let first = proxy.servers.len() - 1;
        let mut list: Vec<Proxy> = [proxy].into_iter().chain(tracked).collect();
        let mut fatal = false;
        let mut certificates = std::mem::take(&mut self.global.tls);
        certificates.store.options.buffer_size = self.global.tune.bufsize as usize;
        let outcome = validate::check_servers(
            &mut list,
            0,
            first,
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
        list.truncate(1);
        proxy = list.pop()?;
        // From here on the new one is alone. The caller looks up what it
        // tracks, by the name.
        let mut server = proxy.servers.pop()?;
        server.tracked = None;
        if let Some(name) = server
            .address
            .fqdn
            .as_ref()
            .filter(|n| !n.starts_with(b"_"))
        {
            let family = match server.address.address {
                Address::Unresolved(family) => family,
                _ => None,
            };
            server.resolved = valid_hostname(name)
                .then(|| self.system.resolve(name, family, self.global.getaddrinfo))
                .flatten();
            server.unresolved = server.resolved.is_none();
        }
        proxy.servers = Slots::from(vec![server]);
        if proxy.mode == Mode::Http {
            let surroundings = Surroundings {
                system: self.system.as_ref(),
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
