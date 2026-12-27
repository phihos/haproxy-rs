//! What the `server` line and its backend ask of every connection to the
//! server, and the address `usesrc` takes over from a request.
//! C: proto_tcp.c: tcp_connect_server, backend.c: alloc_bind_address

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::RawFd;
use std::sync::Arc;

use hap_config::global::Global;
use hap_config::proxy::server::{Namespace, ServerSettings, UseSource};
use hap_config::proxy::{Mode, Proxy, Server};
use hap_core::addr::{Address, ParsedAddr};
use hap_core::ip::parse_ipv4_unchecked;
use hap_core::netns::Netns;
use hap_net::{ConnectError, ConnectOptions, PortRange, Priority, SourceBind, Transparent, tlv};
use hap_sample::logformat::LogAddress;

use super::state::ServerState;
use crate::runtime::Shared;
use crate::stream::Stream;

/// The `source` which applies: the server's, else its backend's
/// (`CO_SRC_BIND`).
struct Source<'a> {
    address: &'a ParsedAddr,
    interface: Option<&'a [u8]>,
    usesrc: Option<&'a UseSource>,
    /// What `usesrc hdr_ip()` reads, with its occurrence.
    header: Option<(&'a [u8], i32)>,
    /// Whether it is the server's own, which alone has a range of ports.
    own: bool,
}

fn source<'a>(backend: Option<&'a Proxy>, settings: &'a ServerSettings) -> Option<Source<'a>> {
    let own = &settings.source;
    if let Some(address) = &own.address {
        let header = match &own.usesrc {
            Some(UseSource::Header { name, occurrence }) => Some((name.as_slice(), *occurrence)),
            _ => None,
        };
        return Some(Source {
            address,
            interface: own.interface.as_deref(),
            usesrc: own.usesrc.as_ref(),
            header,
            own: true,
        });
    }
    let shared = &backend?.connections.source;
    Some(Source {
        address: shared.address.as_ref()?,
        interface: shared.interface.as_deref(),
        usesrc: shared.usesrc.as_ref(),
        header: shared.header(),
        own: false,
    })
}

/// The ports a server connects from, if its `source` has a range.
pub(crate) fn port_range(settings: &ServerSettings) -> Option<Arc<PortRange>> {
    let (low, high) = settings.source.ports?;
    Some(PortRange::new(low, high))
}

/// What `usesrc` puts in place of our address; `None` inside for one which is
/// no internet address, such as that of a client of a UNIX socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TakenOver(pub Option<SocketAddr>);

impl TakenOver {
    pub(crate) fn logged(self) -> LogAddress {
        self.0.map_or(LogAddress::Unix, LogAddress::Ip)
    }
}

/// An address that `usesrc` needs and the request does not give
/// (`SRV_STATUS_INTERNAL`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoAddress;

/// The value of the header of a name, by its occurrence.
pub type Header<'a> = &'a dyn Fn(&[u8], i32) -> Option<Vec<u8>>;

/// The request whose address may be taken over.
pub struct Request<'a> {
    /// Where the client connects from, as `set-src` has left it; `None` if
    /// that is no internet address.
    pub client: Option<SocketAddr>,
    /// The occurrence of the header of a name, of an HTTP stream.
    pub header: Header<'a>,
    pub http: bool,
}

fn inet(address: &ParsedAddr) -> Option<SocketAddr> {
    let port = u16::try_from(address.port).unwrap_or(0);
    let ip = match address.address {
        Address::V4(ip) => IpAddr::V4(ip),
        Address::V6(ip) => IpAddr::V6(ip),
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

/// The address the connection is to be made from in place of ours, which is
/// part of what the connection is and what `bc_src` and `%Bi` say of it, also
/// if the socket is bound to another one. `None` without `usesrc`.
pub fn taken_over(
    backend: &Proxy,
    server: &Server,
    request: &Request<'_>,
) -> Result<Option<TakenOver>, NoAddress> {
    let Some(source) = source(Some(backend), &server.settings) else {
        return Ok(None);
    };
    Ok(match source.usesrc {
        None => None,
        Some(UseSource::Address(address)) => Some(TakenOver(inet(address))),
        Some(UseSource::Client) => Some(TakenOver(request.client)),
        // The port is always zero, or it would be part of the key.
        Some(UseSource::ClientIp) => Some(TakenOver(
            request.client.map(|a| SocketAddr::new(a.ip(), 0)),
        )),
        Some(UseSource::Header { .. }) => {
            let Some((name, occurrence)) = source.header.filter(|h| h.1 != 0 && request.http)
            else {
                return Err(NoAddress);
            };
            let value = (request.header)(name, occurrence).ok_or(NoAddress)?;
            let ip = Ipv4Addr::from(parse_ipv4_unchecked(&value));
            Some(TakenOver(Some(SocketAddr::new(ip.into(), 0))))
        }
    })
}

/// What `tcp_bind_socket()` is given: the `source` which applies, and the
/// address `taken_over` from the request.
pub fn bind_of(
    backend: Option<&Proxy>,
    settings: &ServerSettings,
    ports: Option<&Arc<PortRange>>,
    taken_over: Option<SocketAddr>,
) -> Option<SourceBind> {
    let source = source(backend, settings)?;
    let bound = inet(source.address);
    let what = match source.usesrc {
        Some(UseSource::Client | UseSource::Address(_)) => Transparent::AddressAndPort,
        _ => Transparent::AddressOnly,
    };
    Some(SourceBind {
        address: bound.map(|a| a.ip()),
        port: bound.map_or(0, |a| a.port()),
        port_range: ports.filter(|_| source.own).cloned(),
        interface: source.interface.map(<[u8]>::to_vec),
        // `is_inet_addr()` looks at the address only.
        transparent: taken_over
            .filter(|a| !a.ip().is_unspecified())
            .map(|a| (what, a)),
    })
}

/// What `usesrc` takes over where no client or request is behind a
/// connection: an address it names, and nothing else (`alloc_bind_address`).
pub(crate) fn clientless_taken(
    backend: Option<&Proxy>,
    settings: &ServerSettings,
) -> Result<Option<SocketAddr>, NoAddress> {
    match source(backend, settings).and_then(|s| s.usesrc) {
        None => Ok(None),
        Some(UseSource::Address(address)) => Ok(inet(address)),
        Some(_) => Err(NoAddress),
    }
}

/// The `source` of the connections which no client is behind, those of peers,
/// rings and log backends, of which one with a [`NoAddress`] is never made.
pub(crate) fn clientless_source(
    backend: Option<&Proxy>,
    settings: &ServerSettings,
    ports: Option<&Arc<PortRange>>,
) -> Result<Option<SourceBind>, NoAddress> {
    let taken = clientless_taken(backend, settings)?;
    Ok(bind_of(backend, settings, ports, taken))
}

/// The options of a connection to a server which follow from the
/// configuration: of its `server` line and, but for the servers of rings and
/// peers, of its backend. What depends on the request or on the caller is
/// added to them: the address taken over, marks, SOCKS4 and delayed
/// acknowledgements.
pub(crate) fn options(
    global: &Global,
    max_fd: Option<RawFd>,
    backend: Option<&Proxy>,
    address: &ParsedAddr,
    settings: &ServerSettings,
    ports: Option<&Arc<PortRange>>,
) -> ConnectOptions {
    let tune = &global.tune;
    let size = |value: u32| (value != 0).then_some(value as i32);
    ConnectOptions {
        mptcp: address.alt,
        keepalive: backend.and_then(crate::stream::options::server_keep_alive),
        source: bind_of(backend, settings, ports, None),
        congestion: settings.congestion_control.clone(),
        md5sig: settings.tcp_md5sig.clone(),
        tcp_user_timeout: settings.tcp_user_timeout,
        sndbuf: size(tune.server_sndbuf),
        rcvbuf: size(tune.server_rcvbuf),
        notsent_lowat: size(tune.server_notsent_lowat),
        max_fd,
        netns: match &settings.namespace {
            Namespace::Named(netns) => Some(netns.clone()),
            // `*` without a client's connection is our own namespace.
            Namespace::Default | Namespace::FromProxyProtocol => None,
        },
        ..ConnectOptions::default()
    }
}

/// The namespace of the client's connection (`conn->proxy_netns`): the one a
/// PROXY protocol header has named last of those the configuration knows,
/// else that of the `bind` line.
pub(crate) fn client_netns(stream: &Stream<'_>) -> Option<Arc<Netns>> {
    // What an SPOE agent is talked to with has no client.
    if stream.shared.proxies[stream.backend].mode == Mode::Spop {
        return None;
    }
    let session = &stream.session;
    let known = |name: &[u8]| stream.shared.netns.iter().find(|n| n.name == name);
    let mut told = session.tlvs.iter().rev().filter(|t| t.kind == tlv::NETNS);
    told.find_map(|t| known(&t.value).cloned())
        .or_else(|| stream.shared.listeners.get(session.socket)?.netns.clone())
}

/// [`options`] for a server of a backend.
pub(crate) fn of_server(
    shared: &Shared,
    backend: &Proxy,
    server: &Server,
    state: &ServerState,
) -> ConnectOptions {
    options(
        &shared.global,
        shared.max_fd,
        Some(backend),
        &server.address,
        &server.settings,
        state.source_ports.as_ref(),
    )
}

/// Says what C says of a connection to a server of `backend` which could not
/// be begun.
pub(crate) fn report(shared: &Shared, backend: &Proxy, error: ConnectError) {
    if let Some((priority, line)) = say(shared, &backend.name, error) {
        let level = match priority {
            Priority::Emergency => crate::log::EMERG,
            Priority::Error => crate::log::ERR,
        };
        crate::log::proxy_event(shared, backend, level, &line);
    }
}

/// What of it is printed; returned is what goes to the backend's logs, which
/// the proxy of a `ring` or `peers` section does not have.
pub(crate) fn say(shared: &Shared, name: &[u8], error: ConnectError) -> Option<(Priority, String)> {
    let name = String::from_utf8_lossy(name);
    let report = error.report(&name, shared.max_fd.unwrap_or_default());
    if let Some(line) = report.console
        && !shared.quiet
    {
        eprintln!("{line}");
    }
    if let Some(alert) = report.alert {
        crate::usermsgs::say("ALERT", b"", alert.as_bytes(), false);
    }
    report.log
}

/// [`taken_over`] for a stream, which `set-src` may have given another
/// client address and whose request may have headers.
pub(crate) fn taken_over_from(
    stream: &Stream<'_>,
    server: usize,
) -> Result<Option<TakenOver>, NoAddress> {
    let backend = &stream.shared.proxies[stream.backend];
    let request = &stream.request;
    let header = |name: &[u8], occurrence| {
        let at = request.header_occurrence(name, occurrence, None, false)?;
        Some(request.header_value(&at).to_vec())
    };
    taken_over(
        backend,
        &backend.servers[server],
        &Request {
            client: stream.client.source,
            header: &header,
            http: backend.mode == Mode::Http,
        },
    )
}

#[cfg(test)]
mod tests {
    use hap_config::cond::Facts;
    use hap_config::diag::Diagnostics;
    use hap_config::env::Environment;
    use hap_config::load::ConfigFile;
    use hap_config::parse::Parser;

    use super::*;
    use crate::tests::TestSystem;

    fn taken(text: &str, client: &str, header: &str) -> Result<Option<TakenOver>, NoAddress> {
        let config = format!("defaults\n mode http\nbackend b\n {text}\n");
        let mut parser = Parser::new(
            Facts::of_this_build(Default::default()),
            Box::new(TestSystem),
        );
        let mut env = Environment::new(std::iter::empty());
        let (mut diag, _, errors) = Diagnostics::captured();
        let files = [ConfigFile {
            name: b"t.cfg".to_vec(),
            content: config.into_bytes(),
        }];
        let read = hap_config::read::read(&files, &mut parser, &mut env, &mut diag, false);
        assert!(read.is_ok(), "{}", errors.text());
        parser.check_validity(&mut diag);
        assert!(parser.resolve_servers(&mut diag), "{}", errors.text());
        let backend = parser.proxies.list.pop().expect("the backend");
        let value = header.as_bytes().to_vec();
        let header = |_: &[u8], _| (!value.is_empty()).then(|| value.clone());
        taken_over(
            &backend,
            &backend.servers[0],
            &Request {
                client: client.parse().ok(),
                header: &header,
                http: true,
            },
        )
    }

    #[test]
    fn what_usesrc_takes_over() {
        let at = |a: &str| Ok(Some(TakenOver(a.parse().ok())));
        let line = "server a 127.0.0.1:80 source 0.0.0.0 usesrc client";
        assert_eq!(taken(line, "10.0.0.1:4000", ""), at("10.0.0.1:4000"));
        let line = "server a 127.0.0.1:80 source 0.0.0.0 usesrc clientip";
        assert_eq!(taken(line, "10.0.0.1:4000", ""), at("10.0.0.1:0"));
        let line = "source 0.0.0.0 usesrc 10.1.2.3:7\n server a 127.0.0.1:80";
        assert_eq!(taken(line, "10.0.0.1:4000", ""), at("10.1.2.3:7"));
        // The server's own `source` replaces the backend's altogether.
        let line = "source 0.0.0.0 usesrc client\n server a 127.0.0.1:80 source 0.0.0.0";
        assert_eq!(taken(line, "10.0.0.1:4000", ""), Ok(None));
        let line = "source 0.0.0.0 usesrc hdr_ip(x)\n server a 127.0.0.1:80";
        assert_eq!(taken(line, "", "127.0.0.7"), at("127.0.0.7:0"));
        assert_eq!(taken(line, "", ""), Err(NoAddress));
    }
}
