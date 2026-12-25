//! What a connection to a server asks of the runtime. Its IDs need no table:
//! it has a socket of its own.

use hap_net::Transcript;
use hap_quic::connection::{Host as Needs, ServerTls};
use hap_quic::{Cid, Version};

use super::super::host::records;
use super::super::wall_seconds;

/// The runtime's side of one connection to a server.
#[derive(Default)]
pub(super) struct Host {
    /// The ClientHello and the ServerHello as records of TLS over TCP carry
    /// them, which is what the fetches read.
    pub(super) transcript: Transcript,
}

impl Needs for Host {
    fn random(&mut self, out: &mut [u8]) {
        hap_tls::connection::random_bytes(out);
    }

    fn wall_seconds(&self) -> u32 {
        wall_seconds()
    }

    fn issue_cid(&mut self) -> Option<Cid> {
        let mut bytes = [0; 8];
        hap_tls::connection::random_bytes(&mut bytes).then(|| Cid::random(bytes))
    }

    fn retire_cid(&mut self, _: Cid) {}

    /// Only a server takes a ClientHello.
    fn accept_tls(&mut self, _: &[u8], _: Version, _: Vec<u8>) -> Result<ServerTls, u8> {
        Err(80)
    }

    fn client_initial(&mut self, sent: bool, data: &[u8]) {
        let into = match sent {
            true => &mut self.transcript.sent,
            false => &mut self.transcript.received,
        };
        into.extend(records(data));
    }
}
