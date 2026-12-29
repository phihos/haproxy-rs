//! The passive side: `tcp-request session attach-srv`.
//! C: tcp_act.c: tcp_action_attach_srv; mux_h2.c: h2_conn_reverse,
//! conn_reverse

use std::sync::Arc;

use hap_config::proxy::Caps;
use hap_core::addr::Address;
use hap_core::number::atol;
use hap_net::Transport;
use hap_sample::logformat::LogAddress;
use hap_sample::{Expr, SmpType, opt};

use crate::h2::backend;
use crate::h2::{Conn, Demux};
use crate::runtime::Shared;
use crate::server::idle::{Key, Lease, Place};
use crate::session::Session;
use crate::stream::Stream;

/// What the rule has asked of a session.
#[derive(Debug, Clone)]
pub(crate) struct Attach {
    /// The server, if it is still there.
    server: Option<Place>,
    /// The value of the rule's `name`, which `pool-conn-name` of a request is
    /// to match.
    name: Option<Vec<u8>>,
}

/// Runs `attach-srv`. A later rule replaces the server; the name stays unless
/// the later one has a value.
pub(crate) fn attach_srv(stream: &mut Stream<'_>, path: &[u8], name: Option<&Expr>) {
    let server = lookup(&stream.shared, path);
    let name = name
        .and_then(|expr| expr.fetch_as(opt::DIR_REQ | opt::FINAL, SmpType::Str, stream))
        .map(|sample| sample.data.bytes().to_vec());
    let attach = stream.session.attach.get_or_insert_with(|| {
        Box::new(Attach {
            server: None,
            name: None,
        })
    });
    attach.server = server;
    if name.is_some() {
        attach.name = name;
    }
}

/// `<backend>/<server>`, each by name or by number after `#`.
fn lookup(shared: &Shared, path: &[u8]) -> Option<Place> {
    let at = path.iter().position(|&c| c == b'/')?;
    let (backend, server) = (&path[..at], &path[at + 1..]);
    let backend = crate::cli::proxies::find(shared, backend, Caps::BE)?;
    let servers = &shared.proxies[backend].servers;
    let found = match server.strip_prefix(b"#") {
        Some(number) => {
            let number = u32::try_from(atol(number)).ok();
            servers.live().find(|(_, s)| Some(s.id) == number)
        }
        None => servers.live().find(|(_, s)| s.name == server),
    };
    found.map(|(server, _)| Place { backend, server })
}

/// Turns the connection of a frontend into one of the server, on the thread
/// which has it: `conn` and `demux` as they are after the client's SETTINGS,
/// `output` what is still to be written.
pub(crate) fn attached(
    shared: &Arc<Shared>,
    session: &Session,
    attach: Attach,
    mut transport: Transport,
    conn: Conn,
    demux: Demux,
    output: Vec<u8>,
) {
    let Some(place) = attach.server else {
        return;
    };
    let server = &shared.proxies[place.backend].servers[place.server];
    let key = Key {
        address: Address::Rhttp,
        port: 0,
        name: attach.name.filter(|name| !name.is_empty()),
        proxy: Vec::new(),
        source: None,
        mark: None,
        tos: None,
    };
    let mut lease = Lease::new(shared, place, key, false);
    lease.reversed = true;
    // Source and destination change places.
    let address =
        |a: Option<std::net::SocketAddr>| Some(a.map_or(LogAddress::Unix, LogAddress::Ip));
    let ends = session.connection();
    // C has the address the client came to only if something asked for it
    // before this (`conn_get_dst`), which a PROXY protocol header answers.
    // Else the source is what nothing fills in for such a server.
    let local = if session.rcvd_proxy || session.private.local_asked() {
        address(ends.destination)
    } else {
        Some(LogAddress::Unspecified)
    };
    lease.log_addresses = (local, address(ends.source));
    lease.tls = session.tls.as_deref().map(|data| Arc::new(data.clone()));
    lease.probe = Some(transport.probe());
    backend::reversed(
        shared,
        session.thread,
        transport,
        conn,
        demux,
        output,
        lease,
        server.settings.max_reuse,
    );
}
