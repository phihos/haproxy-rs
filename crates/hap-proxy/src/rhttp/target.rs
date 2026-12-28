//! The server a `bind rhttp@<backend>/<server>` connects to.
//! C: proto_rhttp.c: rhttp_bind_listener

use hap_config::proxy::server::UseSource;
use hap_config::proxy::{Caps, Proxy};
use hap_core::addr::Address;
use hap_core::number::atol;

/// The backend and server of `name`, or why a listener cannot use it.
pub fn target(proxies: &[Proxy], name: &[u8]) -> Result<(usize, usize), Vec<u8>> {
    let slash = name.iter().position(|&c| c == b'/');
    let (backend, server) = match slash {
        Some(at) => (&name[..at], &name[at + 1..]),
        None => (name, &[][..]),
    };
    let both = [backend, b"/", server].concat();
    let refuse = |parts: &[&[u8]]| Err(parts.concat());
    if server.is_empty() {
        // C has cut the name at the slash by now.
        return refuse(&[b"Invalid server name: '", backend, b"'."]);
    }
    let fits = |p: &Proxy| {
        p.caps.contains(Caps::BE)
            && by_number(backend).map_or(p.name == backend, |n| i64::from(p.uuid) == n)
    };
    let Some(found) = proxies.iter().position(fits) else {
        return refuse(&[b"No such backend: '", backend, b"'."]);
    };
    let proxy = &proxies[found];
    let at = proxy
        .servers
        .iter()
        .position(|s| by_number(server).map_or(s.name == server, |n| i64::from(s.id) == n));
    let Some(at) = at else {
        return refuse(&[b"No such server: '", &both, b"'."]);
    };
    let line = &proxy.servers[at];
    let address = &line.address.address;
    if *address == Address::Rhttp {
        return refuse(&[
            b"Cannot use reverse HTTP server '",
            &both,
            b"' as target to a reverse bind.",
        ]);
    }
    let unspecified = line.address.fqdn.is_none()
        && match address {
            Address::V4(ip) => ip.is_unspecified(),
            Address::V6(ip) => ip.is_unspecified(),
            _ => false,
        };
    if line.map_ports || unspecified {
        return refuse(&[
            b"Cannot use transparent server '",
            &both,
            b"' as target to a reverse bind.",
        ]);
    }
    let settings = &line.settings;
    let by_proto = settings.mux.is_some_and(|m| m.name == "h2");
    let by_alpn = settings.ssl.enabled == 1 && settings.ssl.alpn.as_deref() == Some(b"\x02h2");
    if !by_proto && !by_alpn {
        return refuse(&[
            b"Cannot reverse connect with server '",
            &both,
            b"' unless HTTP/2 is activated on it with either proto or alpn keyword.",
        ]);
    }
    let per_client = |usesrc: &Option<UseSource>| {
        usesrc
            .as_ref()
            .is_some_and(|u| !matches!(u, UseSource::Address(_)))
    };
    if per_client(&settings.source.usesrc) || per_client(&proxy.connections.source.usesrc) {
        return refuse(&[
            b"Cannot reverse connect with server '",
            &both,
            b"' which uses dynamic source address setting.",
        ]);
    }
    Ok((found, at))
}

fn by_number(name: &[u8]) -> Option<i64> {
    name.strip_prefix(b"#").map(atol)
}
