//! Names resolved while the process runs: `resolvers` sections, the servers
//! whose addresses and ports follow DNS, and what commands and rules ask of
//! it. C: resolvers.c, dns.c
//!
//! - [`wire`], [`answer`]: the messages and the records kept.
//! - [`engine`], [`members`]: one section's resolutions and what they do to
//!   servers, without I/O.
//! - [`apply`], [`net`]: the servers of the proxy and the sockets.

mod answer;
mod apply;
mod context;
mod engine;
mod members;
mod net;
mod show;
pub(crate) use show::Line as Counted;
mod wire;

use std::collections::HashMap;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hap_config::global::Global;
use hap_config::proxy::server::{ProxyProtocol, Server, UseSource};
use hap_config::proxy::{Caps, Proxy};
use hap_config::sections::resolvers::ResolversSections;
use hap_core::addr::Address;
use hap_core::slots::Slots;
use parking_lot::Mutex;
use tokio::sync::Notify;
use tokio::task::spawn_local;

pub use answer::Families;
use answer::{Preference, ServerId};
use apply::Servers;
pub use apply::{change_address, differences};
use engine::{Config, Counters, Engine, Nameserver, Poll, Requester};
pub use engine::{Target, Text};
use members::Member;
use net::{Deliver, Endpoints, Net, Peer, Secured, Told};

use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::runtime::Shared;

/// One `resolvers` section.
struct Section {
    name: Vec<u8>,
    engine: Mutex<Engine>,
    /// Something was asked of its task.
    wake: Notify,
    /// New addresses of servers, in the order the engine gave them, which wait
    /// to be applied (the queue of `server_atomic_sync`).
    unapplied: Mutex<VecDeque<(ServerId, Target, bool)>>,
    endpoints: Vec<Endpoints>,
}

/// All sections of the configuration.
pub struct Resolvers {
    sections: Vec<Section>,
    /// The section of each server which has one.
    members: HashMap<ServerId, usize>,
    /// The `SRV` name of each server which has one.
    services: HashMap<ServerId, Vec<u8>>,
    started: Instant,
    families: DnsFamilies,
    /// Names of `do-resolve` which cannot be asked for.
    failed: AtomicU64,
}

/// `dns-accept-family`
#[derive(Debug, Clone, Copy)]
pub struct DnsFamilies {
    pub auto: bool,
    pub ipv4: bool,
    pub ipv6: bool,
}

impl DnsFamilies {
    /// The families answers may bring now.
    fn active(self) -> Families {
        if self.auto {
            Families {
                ipv4: true,
                ipv6: ipv6_reachable(),
            }
        } else {
            Families {
                ipv4: self.ipv4,
                ipv6: self.ipv6,
            }
        }
    }
}

/// Whether there is a route to IPv6 addresses of the internet
/// (`is_inet6_reachable()`). Nothing is sent.
fn ipv6_reachable() -> bool {
    let to = std::net::SocketAddr::from(([0x2001, 0, 0, 0, 0, 0, 0, 0], 53));
    std::net::UdpSocket::bind("[::]:0").is_ok_and(|socket| socket.connect(to).is_ok())
}

impl Resolvers {
    pub fn new(config: &ResolversSections, proxies: &Slots<Proxy>, global: &Global) -> Resolvers {
        let families = DnsFamilies {
            auto: global.dns_families.auto,
            ipv4: global.dns_families.ipv4,
            ipv6: global.dns_families.ipv6,
        };
        let active = families.active();
        let mut sections: Vec<Section> = config
            .list
            .iter()
            .map(|section| {
                let engine = Engine::new(
                    Config {
                        name: section.name.clone(),
                        hold: section.hold,
                        timeout_resolve: section.timeout_resolve,
                        timeout_retry: section.timeout_retry,
                        retries: section.retries,
                        payload: section.accepted_payload_size,
                        bufsize: global.tune.bufsize as usize,
                        families: active,
                    },
                    section
                        .nameservers
                        .iter()
                        .map(|n| Nameserver {
                            name: n.name.clone(),
                            datagram: n.datagram.is_some(),
                            stream: n.stream.is_some() || n.tcp_fallback,
                            counters: Arc::new(Counters::default()),
                        })
                        .collect(),
                );
                let endpoints = section
                    .nameservers
                    .iter()
                    .map(|n| {
                        let datagram = n
                            .datagram
                            .as_ref()
                            .and_then(|a| Peer::new(&a.address, a.port));
                        let stream = n.stream.as_ref().and_then(|server| {
                            let peer = Peer::new(&server.address.address, server.address.port)?;
                            Some((peer, server.settings.max_conn))
                        });
                        let fallback = datagram.clone().filter(|_| n.tcp_fallback);
                        Endpoints {
                            asked: n.stream.clone(),
                            name: n.name.clone(),
                            stream: stream.or_else(|| fallback.map(|peer| (peer, 0))),
                            datagram,
                        }
                    })
                    .collect();
                Section {
                    name: section.name.clone(),
                    engine: Mutex::new(engine),
                    wake: Notify::new(),
                    unapplied: Mutex::default(),
                    endpoints,
                }
            })
            .collect();
        let mut members = HashMap::new();
        let mut services = HashMap::new();
        let mut srvrqs: HashMap<(usize, Vec<u8>), (usize, usize)> = HashMap::new();
        for (at, proxy) in proxies.iter().enumerate() {
            if proxy.disabled || !proxy.caps.contains(Caps::BE) {
                continue;
            }
            for (number, server) in proxy.servers.iter().enumerate() {
                let Some(name) = &server.settings.resolvers else {
                    continue;
                };
                // The configuration's checks have refused unknown names.
                let Some(section) = sections.iter().position(|s| &s.name == name) else {
                    continue;
                };
                let id = (at, number);
                members.insert(id, section);
                let fqdn = server.address.fqdn.as_ref();
                let record = fqdn.filter(|f| f.starts_with(b"_"));
                let resolve = &server.settings.resolve;
                let engine = sections[section].engine.get_mut();
                engine.members.insert(
                    id,
                    Member {
                        hostname: fqdn.filter(|_| record.is_none()).cloned(),
                        preference: Preference {
                            ipv4: resolve.prefer_ipv4,
                            networks: resolve.preferred_nets.clone(),
                            duplicates: resolve.allow_duplicate_ip,
                        },
                        ignore_weight: resolve.ignore_weight,
                        ..Member::default()
                    },
                );
                let Some(record) = record else {
                    engine.link_server(id, 0);
                    continue;
                };
                services.insert(id, record.clone());
                // The configuration's checks keep them to one section.
                let &mut (of, srvrq) = srvrqs
                    .entry((at, record.clone()))
                    .or_insert_with(|| (section, engine.add_srvrq(at, record, 0)));
                if of == section {
                    let engine = sections[of].engine.get_mut();
                    let named = server.loaded.as_ref().and_then(|l| l.service_host.as_ref());
                    match named {
                        Some(name) => {
                            // `timeout resolve` and every retry from now.
                            let config = &engine.config;
                            let retries = u64::try_from(config.retries).unwrap_or(0);
                            let until = u64::from(config.timeout_resolve)
                                + retries * u64::from(config.timeout_retry);
                            engine.offer_named(srvrq, id, name, until);
                        }
                        None => engine.offer(srvrq, id),
                    }
                }
            }
        }
        Resolvers {
            sections,
            members,
            services,
            started: crate::runtime::timer::on_grid(Instant::now()),
            families,
            failed: AtomicU64::new(0),
        }
    }

    /// `resolv_failed_resolutions`
    /// How many tasks C would have for the sections: one each, three for each
    /// name server and one for each server which follows an `SRV` record.
    pub(crate) fn tasks(&self) -> u64 {
        let nameservers: usize = self.sections.iter().map(|s| s.endpoints.len()).sum();
        (self.sections.len() + 3 * nameservers + self.services.len()) as u64
    }

    pub fn failed_resolutions(&self) -> u64 {
        self.failed.load(Ordering::Relaxed)
    }

    fn now(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// The name a server with a resolver has now; `None` if it has none.
    pub fn hostname(&self, server: ServerId) -> Option<Option<Vec<u8>>> {
        let section = &self.sections[*self.members.get(&server)?];
        let engine = section.engine.lock();
        Some(engine.members.get(&server)?.hostname.clone())
    }

    /// Whether the server has a `resolvers` section, which keeps it from being
    /// removed.
    pub fn uses(&self, server: ServerId) -> bool {
        self.members.contains_key(&server)
    }

    /// The `SRV` name the server is filled from.
    pub fn service(&self, server: ServerId) -> Option<&[u8]> {
        self.services.get(&server).map(Vec::as_slice)
    }

    /// A check could not reach the server: its name may have moved
    /// (`resolv_trigger_resolution()`).
    pub fn trigger(&self, server: ServerId) {
        let Some(&section) = self.members.get(&server) else {
            return;
        };
        let section = &self.sections[section];
        let now = self.now();
        let Some(mut engine) = section.engine.try_lock() else {
            return;
        };
        if let Some(request) = engine.members.get(&server).and_then(|m| m.request) {
            engine.trigger(request, now);
        }
        if engine.wake {
            section.wake.notify_one();
        }
    }
}

/// Lets `work` on the engine of a section, then moves the servers it has given
/// new addresses.
fn with_engine<R>(
    shared: &Arc<Shared>,
    section: usize,
    work: impl FnOnce(&mut Engine, &mut Servers<'_>, u64) -> R,
) -> R {
    let result = ask_engine(shared, section, work);
    apply_addresses(shared, section, usize::MAX);
    result
}

/// [`with_engine`] which leaves the new addresses to wait.
fn ask_engine<R>(
    shared: &Arc<Shared>,
    section: usize,
    work: impl FnOnce(&mut Engine, &mut Servers<'_>, u64) -> R,
) -> R {
    let resolvers = &shared.resolvers;
    let now = resolvers.now();
    let mut world = Servers {
        shared,
        addresses: Vec::new(),
    };
    let this = &resolvers.sections[section];
    let (result, moved) = {
        let mut engine = this.engine.lock();
        let before = engine.expire;
        let result = work(&mut engine, &mut world, now);
        // Under the lock of the engine, so that they keep its order.
        this.unapplied.lock().extend(world.addresses);
        (result, engine.expire != before)
    };
    if moved || this.engine.lock().wake {
        this.wake.notify_one();
    }
    result
}

/// Applies up to `most` of the new addresses. True if some still wait.
fn apply_addresses(shared: &Arc<Shared>, section: usize, most: usize) -> bool {
    let unapplied = &shared.resolvers.sections[section].unapplied;
    for _ in 0..most {
        let Some((server, target, resolved)) = unapplied.lock().pop_front() else {
            return false;
        };
        change_address(shared, server, target, resolved);
    }
    !unapplied.lock().is_empty()
}

/// A stream's wait for the address of a name (`do-resolve`). Dropping it takes
/// the stream off the resolution.
pub struct Resolve {
    shared: Arc<Shared>,
    section: usize,
    request: u64,
    prefer_ipv4: bool,
    wake: Arc<Notify>,
    /// Nothing fresh was there to take, so there is a first turn to wait.
    asked: bool,
}

impl std::fmt::Debug for Resolve {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Resolve")
            .field("request", &self.request)
            .finish_non_exhaustive()
    }
}

impl Resolve {
    /// Asks the section `section` for `name`; `None` if it is no name.
    pub fn new(
        shared: &Arc<Shared>,
        section: &[u8],
        name: &[u8],
        prefer_ipv4: bool,
    ) -> Option<Resolve> {
        let resolvers = &shared.resolvers;
        let section = resolvers.sections.iter().position(|s| s.name == section)?;
        let limit = shared.global.tune.bufsize as usize;
        let Some(labels) = wire::to_labels(name, limit) else {
            resolvers.failed.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        let wake = Arc::new(Notify::new());
        let (request, asked) = with_engine(shared, section, |engine, _, now| {
            let request = engine.add_request(Requester::Stream(wake.clone()));
            let kind = engine.address_type(prefer_ipv4);
            engine.attach(request, Some(labels), kind, now);
            let cached = engine.cached(request, now);
            if !cached {
                engine.trigger(request, now);
            }
            (request, !cached)
        });
        Some(Resolve {
            shared: shared.clone(),
            section,
            request,
            prefer_ipv4,
            wake,
            asked,
        })
    }

    /// The address found, if any; `None` while it is to be waited for.
    pub fn poll(&mut self) -> Option<Option<IpAddr>> {
        if std::mem::take(&mut self.asked) {
            return None;
        }
        let engine = &self.shared.resolvers.sections[self.section].engine;
        match engine.lock().poll(self.request, self.prefer_ipv4) {
            Poll::Wait => None,
            Poll::Done(address) => Some(address),
            Poll::Gone => Some(None),
        }
    }

    /// Fires when there may be something new to poll.
    pub fn wake(&self) -> Arc<Notify> {
        self.wake.clone()
    }
}

impl Drop for Resolve {
    fn drop(&mut self) {
        release(&self.shared, self.section, self.request);
    }
}

/// A resolution of the `TXT` records of a name, whose ends the reader is told
/// of until this is dropped. C: `acme_rslv_start()`
pub struct Lookup {
    shared: Arc<Shared>,
    section: usize,
    request: u64,
}

impl std::fmt::Debug for Lookup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Lookup")
            .field("request", &self.request)
            .finish_non_exhaustive()
    }
}

/// Why there is no [`Lookup`].
pub enum NoLookup {
    Section,
    Name,
}

impl Lookup {
    pub fn new(
        shared: &Arc<Shared>,
        section: &[u8],
        name: &[u8],
        reader: Arc<dyn Text>,
    ) -> Result<Lookup, NoLookup> {
        let sections = &shared.resolvers.sections;
        let section = sections
            .iter()
            .position(|s| s.name == section)
            .ok_or(NoLookup::Section)?;
        // `DNS_MAX_NAME_SIZE + 1`
        let labels = wire::to_labels(name, 256).ok_or(NoLookup::Name)?;
        let request = with_engine(shared, section, |engine, _, now| {
            let request = engine.add_request(Requester::Text(reader));
            engine.attach(request, Some(labels), wire::TYPE_TXT, now);
            engine.trigger(request, now);
            request
        });
        Ok(Lookup {
            shared: shared.clone(),
            section,
            request,
        })
    }
}

impl Drop for Lookup {
    fn drop(&mut self) {
        release(&self.shared, self.section, self.request);
    }
}

/// Takes a request off its resolution.
fn release(shared: &Arc<Shared>, section: usize, request: u64) {
    with_engine(shared, section, |engine, world, now| {
        engine.unlink(world, request, now);
        engine.requests.remove(&request);
    });
}

/// What [`set_fqdn`] refuses.
pub enum Refused {
    /// The server has no `resolvers` section.
    NoResolution,
    /// An `SRV` record gives it its name.
    Service,
}

/// `set server <b>/<s> fqdn`: what is to be said.
pub fn set_fqdn(shared: &Arc<Shared>, server: ServerId, name: &[u8]) -> Result<Vec<u8>, Refused> {
    let resolvers = &shared.resolvers;
    let Some(&section) = resolvers.members.get(&server) else {
        return Err(Refused::NoResolution);
    };
    if resolvers.services.contains_key(&server) {
        return Err(Refused::Service);
    }
    Ok(with_engine(shared, section, |engine, world, now| {
        if let Some(member) = engine.members.get_mut(&server) {
            member.no_resolution = false;
        }
        engine.update_fqdn(world, server, name, "stats socket command", now)
    }))
}

#[derive(Clone)]
struct Inbox {
    shared: Arc<Shared>,
    section: usize,
    net: Rc<std::cell::OnceCell<std::rc::Weak<Net<Inbox>>>>,
}

impl Deliver for Inbox {
    fn deliver(&self, nameserver: usize, stream: bool, messages: &[Vec<u8>]) {
        let Some(mut net) = self.net.get().and_then(std::rc::Weak::upgrade) else {
            return;
        };
        ask_engine(&self.shared, self.section, |engine, world, now| {
            for message in messages {
                engine.response(world, &mut net, (nameserver, stream), message, now);
            }
            engine.update_expire(now);
        });
        // Those of datagrams are applied between reads of the socket.
        if stream {
            apply_addresses(&self.shared, self.section, usize::MAX);
        }
    }

    fn apply(&self) -> bool {
        apply_addresses(&self.shared, self.section, EVENTS_AT_ONCE)
    }

    /// C: dns_connect_nameserver, which names the name server twice.
    fn unreachable(&self, name: &[u8]) {
        let name = String::from_utf8_lossy(name);
        let line =
            format!("DNS : section '{name}': can't connect socket for nameserver '{name}'.\n");
        let logs = &self.shared.logs;
        logs.send_global(WARNING, line.as_bytes(), self.shared.local_time);
    }
}

/// `EVENT_HDL_MAX_AT_ONCE`: the addresses applied before C looks at its
/// sockets again.
const EVENTS_AT_ONCE: usize = 100;

/// The level of `LOG_WARNING`.
const WARNING: u8 = 4;

/// What the line of the name server `at` asks of its connections. A line with
/// `ssl` whose client the start has not made is not connected to at all, and
/// neither is one whose `source` takes its address from a client.
fn dialed(
    shared: &Arc<Shared>,
    at: (usize, usize),
    server: &Server,
    timeout: u32,
) -> Option<Secured> {
    let settings = &server.settings;
    let tls = match settings.ssl.enabled {
        1 => Some(shared.tls.resolvers.of_traffic(at.0, at.1)?),
        _ => None,
    };
    // No client's connection is behind this one.
    let taken_over = match &settings.source.usesrc {
        Some(UseSource::Address(address)) => match address.address {
            Address::V4(ip) => Some((ip, address.port as u16).into()),
            Address::V6(ip) => Some((ip, address.port as u16).into()),
            _ => None,
        },
        Some(_) => return None,
        None => None,
    };
    let ports = crate::server::connect::port_range(settings);
    let mut options = crate::server::connect::options(
        &shared.global,
        shared.max_fd,
        None,
        &server.address,
        settings,
        ports.as_ref(),
    );
    options.source = crate::server::connect::bind_of(None, settings, ports.as_ref(), taken_over);
    options.socks4 = settings.socks4_proxy();
    // `option tcp-smart-connect`, which the proxy of the section has: the
    // first ACK waits for what there is to send.
    let pp = ProxyProtocol::V1 | ProxyProtocol::V2;
    options.delay_ack = settings.proxy_protocol.intersects(pp) || settings.socks4.is_some();
    let prepare = {
        let shared = shared.clone();
        let server = server.clone();
        move |local, peer| {
            Some(Told {
                header: context::proxy_header(&shared, &server, timeout, local, peer)?,
                name: context::server_name(&shared, &server, timeout, local, peer),
            })
        }
    };
    Some(Secured {
        address: server.address.address.clone(),
        port: u16::try_from(server.address.port).unwrap_or(0),
        options,
        prepare: Box::new(prepare),
        tls,
        connections: shared.tls.connections.clone(),
    })
}

/// The task of one section (`process_resolvers()`).
async fn run(shared: Arc<Shared>, section: usize) {
    let this = &shared.resolvers.sections[section];
    let inbox = Inbox {
        shared: shared.clone(),
        section,
        net: Rc::default(),
    };
    let (counters, connect) = {
        let engine = this.engine.lock();
        let counters: Vec<_> = engine
            .nameservers
            .iter()
            .map(|n| n.counters.clone())
            .collect();
        (counters, engine.config.timeout_resolve)
    };
    // The streams are in the order of the name servers which have one.
    let streams = this.endpoints.iter().enumerate();
    let secured = streams
        .filter(|(_, endpoints)| endpoints.stream.is_some())
        .map(|(number, endpoints)| {
            let server = endpoints.asked.as_deref()?;
            Some(dialed(&shared, (section, number), server, connect))
        });
    let net = Rc::new(Net::new(
        &this.endpoints,
        counters.into_iter(),
        secured,
        Duration::from_millis(connect.into()),
        inbox.clone(),
    ));
    let _ = inbox.net.set(Rc::downgrade(&net));
    let auto = shared.resolvers.families.auto;
    let mut checked = Instant::now();
    loop {
        // How well IPv6 works is looked at again now and then.
        let families = (auto && checked.elapsed() >= Duration::from_secs(30)).then(|| {
            checked = Instant::now();
            shared.resolvers.families.active()
        });
        with_engine(&shared, section, |engine, world, now| {
            if let Some(families) = families {
                engine.config.families = families;
            }
            let mut net = net.clone();
            engine.wake = false;
            engine.process(world, &mut net, now);
        });
        // Until the time it has set, or something asks for it to run. An
        // answer may move that time without doing so.
        loop {
            let expire = this.engine.lock().expire;
            let left = |at: u64| at.saturating_sub(shared.resolvers.now()).max(1);
            let sleep = async {
                match expire {
                    Some(at) => crate::runtime::timer::sleep(Duration::from_millis(left(at))).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                () = sleep => break,
                () = this.wake.notified() => {
                    if this.engine.lock().wake {
                        break;
                    }
                }
            }
        }
    }
}

/// Starts the sections which thread `thread` of `threads` looks after.
pub fn start(shared: &Arc<Shared>, thread: usize, threads: usize) {
    for section in 0..shared.resolvers.sections.len() {
        if section % threads.max(1) == thread {
            spawn_local(run(shared.clone(), section));
        }
    }
}
