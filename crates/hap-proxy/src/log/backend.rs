//! `log backend@`: the servers of a `mode log` backend, one of which each
//! message goes to. C: log.c: postcheck_log_backend(), __do_send_log_backend()

use hap_config::proxy::{Balance, Caps, Mode, Proxy};
use hap_core::addr::{Address, SockType};
use hap_core::slots::Slots;
use hap_sample::{Context, Data, LocalTime, Sample, SmpType};

use super::sink::Sinks;
use super::target::Destination;
use super::trash::Received;
use crate::runtime::Shared;

/// One `mode log` backend.
pub(super) struct LogBackend {
    pub name: Vec<u8>,
    /// Its place in the proxies.
    proxy: usize,
    /// By server: the ring of one reached by a stream.
    rings: Vec<Option<usize>>,
}

/// The size of the area of a ring without `log-bufsize` (`BUFSIZE`), and what
/// its header takes of one.
const AREA: u64 = 16384;
const HEADER: u64 = 192;

/// The `mode log` backends. Each server reached by a stream gets its ring here,
/// before those of the `log` lines, which `show events` lists after them.
pub(super) fn all(proxies: &Slots<Proxy>, sinks: &mut Sinks) -> Vec<LogBackend> {
    let backends = proxies.iter().enumerate();
    backends
        .filter(|(_, p)| p.caps.contains(Caps::BE) && p.mode == Mode::Log)
        .map(|(at, proxy)| {
            let rings = proxy.servers.iter().map(|server| {
                // Nothing is made for those of a disabled backend.
                if proxy.disabled || server.address.transport != SockType::Stream {
                    return None;
                }
                let name = [&proxy.name[..], b"/", &server.name[..]].concat();
                let mut description = b"created from log backend declared into '".to_vec();
                description.extend_from_slice(&server.file);
                description.extend(format!("' at line {}", server.line).into_bytes());
                let area = u64::try_from(server.settings.log_bufsize)
                    .ok()
                    .filter(|&size| size != 0)
                    .unwrap_or(AREA);
                Some(sinks.add(&name, &description, area.saturating_sub(HEADER)))
            });
            LogBackend {
                name: proxy.name.to_vec(),
                proxy: at,
                rings: rings.collect(),
            }
        })
        .collect()
}

/// What the converters of `log-hash` may ask for: there is no stream and no
/// session.
struct Alone<'a>(&'a Shared);

impl Context for Alone<'_> {
    fn transaction_method(&self) -> Option<Option<&[u8]>> {
        None
    }

    fn local_time(&self, seconds: i64) -> LocalTime {
        (self.0.local_time)(seconds)
    }

    fn random(&mut self) -> u32 {
        crate::runtime::random()
    }

    fn env_var(&self, name: &[u8]) -> Option<&[u8]> {
        self.0.env.get(name)
    }

    fn hostname(&self) -> &[u8] {
        &self.0.hostname
    }

    fn bufsize(&self) -> usize {
        self.0.global.tune.bufsize as usize
    }

    fn debug_event(&mut self, sink: &[u8], line: &[u8]) {
        self.0.logs.event(sink, line, self.0.local_time);
    }
}

/// The message `log-hash` reads.
pub(super) enum Read<'a, 'b> {
    /// A line of the process's own.
    Line(&'a [u8]),
    /// One of a `log-forward` section, which the converters write over.
    Received(&'a mut Received<'b>),
}

/// What `log-hash` makes of the message, `None` if the converters give nothing.
fn hashed(shared: &Shared, proxy: usize, message: Read<'_, '_>) -> Option<u32> {
    let expr = shared.proxies[proxy].balance_expr.as_ref()?;
    let value = match message {
        Read::Line(message) => {
            let mut sample = Sample::new(0);
            sample.data = Data::Str(message.to_vec());
            if !expr.convert(&mut sample, &mut Alone(shared)) || !sample.data.convert(SmpType::Bin)
            {
                return None;
            }
            sample.data.take_bytes()
        }
        Read::Received(received) => received.convert(expr, &mut Alone(shared))?,
    };
    Some(shared.states[proxy].balancer.hash(&value))
}

impl LogBackend {
    /// Whether it chooses its server by `log-hash`.
    pub fn hashes(&self, shared: &Shared) -> bool {
        matches!(shared.proxies[self.proxy].balance, Balance::LogHash(_))
    }

    /// Where the next message goes, `None` without a server to take it.
    pub fn destination(&self, shared: &Shared, message: Read<'_, '_>) -> Option<Destination> {
        let proxy = &shared.proxies[self.proxy];
        // C has set up nothing for one which is disabled.
        if proxy.disabled {
            return None;
        }
        let state = &shared.states[self.proxy];
        let hash = match proxy.balance {
            Balance::LogHash(_) => Some(hashed(shared, self.proxy, message)?),
            _ => None,
        };
        let server = state.balancer.pick_log(0, hash)?;
        if let Some(Some(ring)) = self.rings.get(server) {
            return Some(Destination::Ring(*ring));
        }
        let settings = state.servers.get(server)?.settings();
        let port = settings.port;
        match settings.address {
            Address::V4(ip) => Some(Destination::Udp((ip, port).into())),
            Address::V6(ip) => Some(Destination::Udp((ip, port).into())),
            _ => None,
        }
    }
}
