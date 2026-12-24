//! Connections to servers: the address and the connect timeout,
//! and in [`idle`] and [`reuse`] those kept for later requests.
//! C: backend.c: connect_server, back_handle_st_cer

pub mod idle;
pub mod queue;
pub mod reuse;
pub mod shutdown;
pub mod state;
#[cfg(test)]
mod tests;
pub mod tls;

use state::Settings;

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use hap_config::proxy::Proxy;
use hap_core::addr::Address;
use hap_net::{ConnectOptions, Transport, connect};
use hap_sample::logformat::LogAddress;
use tokio::time::timeout;

use crate::log::Record;

/// Why no connection could be had, which decides the termination state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// The connect timeout expired (`sC`).
    Timeout,
    /// The server refused or could not be reached (`SC`).
    Refused,
    /// The client gave up while another attempt was waited for.
    Aborted,
    /// The server's certificate is not for the name that was sent: `SC` as a
    /// refusal, and no other attempt is made (`CO_ER_SSL_MISMATCH_SNI`).
    WrongName,
}

/// Where a server is for a client that connected to `client_destination`.
pub fn destination(server: &Settings, client_destination: Option<SocketAddr>) -> (Address, u16) {
    let mut address = server.address.clone();
    let mut port = server.port;
    if server.map_ports {
        port = port.wrapping_add(client_destination.map_or(0, |a| a.port()));
    }
    // An unspecified address is that of the client's connection.
    let unspecified = match address {
        Address::V4(ip) => ip.is_unspecified(),
        Address::V6(ip) => ip.is_unspecified(),
        _ => false,
    };
    if unspecified && let Some(to) = client_destination {
        address = match to.ip() {
            IpAddr::V4(ip) => Address::V4(ip),
            IpAddr::V6(ip) => Address::V6(ip),
        };
    }
    (address, port)
}

/// One attempt to connect to `server` within `timeout connect`, given up if
/// `abort` completes first. Retrying is the caller's, which may choose another
/// server for it. With `tls` the handshake is part of the attempt.
pub async fn open(
    backend: &Proxy,
    server: &Settings,
    client_destination: Option<SocketAddr>,
    options: &ConnectOptions,
    record: &mut Record,
    tls: Option<&tls::Attempt>,
    abort: impl Future<Output = ()>,
) -> Result<Transport, Failure> {
    let (address, port) = destination(server, client_destination);
    record.server_address = Some(match address {
        Address::V4(ip) => LogAddress::Ip((ip, port).into()),
        Address::V6(ip) => LogAddress::Ip((ip, port).into()),
        _ => LogAddress::Unix,
    });
    let limit = millis(backend.timeouts.connect);
    let attempt = async {
        match connect(&address, port, options) {
            Ok(connecting) => {
                if let Ok(local) = connecting.local_address() {
                    record.source_address =
                        Some(local.inet().map_or(LogAddress::Unix, LogAddress::Ip));
                }
                let mut transport = connecting
                    .established()
                    .await
                    .map_err(|_| Failure::Refused)?;
                if let Some(tls) = tls {
                    tls.run(&mut transport, limit).await?;
                }
                Ok(transport)
            }
            Err(_) => Err(Failure::Refused),
        }
    };
    let limited = async {
        match limit {
            Some(limit) => timeout(limit, attempt)
                .await
                .unwrap_or(Err(Failure::Timeout)),
            None => attempt.await,
        }
    };
    tokio::select! {
        biased;
        opened = limited => opened,
        () = abort => Err(Failure::Aborted),
    }
}

/// A `timeout` setting, where 0 is none.
pub fn millis(value: u32) -> Option<Duration> {
    (value != 0).then(|| Duration::from_millis(value.into()))
}
