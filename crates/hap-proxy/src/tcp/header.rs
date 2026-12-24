//! The PROXY protocol header a server with `send-proxy` or `send-proxy-v2`
//! is sent first.
//! C: connection.c: conn_send_proxy, make_proxy_line

use hap_config::proxy::server::{ProxyProtocol, Server};
use hap_net::{ProxyV2, SslTlv, make_proxy_v1, make_proxy_v2};

use crate::log;
use crate::stream::Stream;

const PP2_TYPE_AUTHORITY: u8 = 0x02;

/// The header for `server`: empty if it wants none, `None` if it does not fit
/// in a buffer, which fails the connection.
pub fn build(server: &Server, stream: &mut Stream<'_>) -> Option<Vec<u8>> {
    let options = server.settings.proxy_protocol;
    if !options.intersects(ProxyProtocol::V1 | ProxyProtocol::V2) {
        return Some(Vec::new());
    }
    let limit = stream.shared.global.tune.bufsize as usize;
    let addresses = stream.client.source.zip(stream.client.destination);
    if !options.contains(ProxyProtocol::V2) {
        return make_proxy_v1(addresses, limit);
    }
    let values: Vec<(u8, Option<Vec<u8>>)> = server
        .settings
        .tlvs
        .iter()
        .map(|tlv| {
            let format = tlv.compiled.as_deref();
            (tlv.id, format.map(|f| f.render(stream, limit)))
        })
        .collect();
    let custom: Vec<(u8, Option<&[u8]>)> = values
        .iter()
        .map(|(id, value)| (*id, value.as_deref()))
        .collect();
    // Empty without a `unique-id-format`.
    let unique_id = options
        .contains(ProxyProtocol::UNIQUE_ID)
        .then(|| log::unique_id(stream).unwrap_or_default());
    let authority = stream
        .session
        .tlvs
        .iter()
        .find(|tlv| tlv.kind == PP2_TYPE_AUTHORITY)
        .map(|tlv| tlv.value.as_slice());
    let header = ProxyV2 {
        addresses,
        custom: &custom,
        crc32c: options.contains(ProxyProtocol::CRC32C),
        alpn: None,
        authority: authority.filter(|_| options.contains(ProxyProtocol::AUTHORITY)),
        unique_id: unique_id.as_deref(),
        ssl: options
            .contains(ProxyProtocol::SSL)
            .then_some(SslTlv { session: None }),
        netns: None,
    };
    make_proxy_v2(&header, limit)
}
