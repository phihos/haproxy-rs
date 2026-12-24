//! Connections to servers: the address, the connect timeout and the retries.
//! Idle connections and their reuse plug in here.
//! C: backend.c: connect_server, back_handle_st_cer

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use hap_config::proxy::{Proxy, Server};
use hap_core::addr::Address;
use hap_net::{ConnectOptions, Transport, connect};
use hap_sample::logformat::LogAddress;
use tokio::time::{sleep, timeout};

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
}

/// Where `server` is for a client that connected to `client_destination`.
fn destination(server: &Server, client_destination: Option<SocketAddr>) -> (Address, u16) {
    let mut address = match server.resolved {
        Some(IpAddr::V4(ip)) => Address::V4(ip),
        Some(IpAddr::V6(ip)) => Address::V6(ip),
        None => server.address.address.clone(),
    };
    let mut port = server.address.port as u16;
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

/// Connects to `server`, trying `retries` times more. A refused attempt is
/// repeated after a second, or the connect timeout if that is shorter, unless
/// `abort` completes first.
pub async fn open(
    backend: &Proxy,
    server: &Server,
    client_destination: Option<SocketAddr>,
    options: &ConnectOptions,
    record: &mut Record,
    abort: impl Future<Output = ()>,
) -> Result<Transport, Failure> {
    tokio::pin!(abort);
    let (address, port) = destination(server, client_destination);
    record.server_address = Some(match address {
        Address::V4(ip) => LogAddress::Ip((ip, port).into()),
        Address::V6(ip) => LogAddress::Ip((ip, port).into()),
        _ => LogAddress::Unix,
    });
    let limit = millis(backend.timeouts.connect);
    let mut retries = backend.retries.max(0);
    loop {
        let attempt = async {
            match connect(&address, port, options) {
                Ok(connecting) => {
                    if let Ok(local) = connecting.local_address() {
                        record.source_address =
                            Some(local.inet().map_or(LogAddress::Unix, LogAddress::Ip));
                    }
                    connecting.established().await
                }
                Err(error) => Err(error),
            }
        };
        let failure = match limit {
            Some(limit) => match timeout(limit, attempt).await {
                Ok(Ok(transport)) => return Ok(transport),
                Ok(Err(_)) => Failure::Refused,
                Err(_) => Failure::Timeout,
            },
            None => match attempt.await {
                Ok(transport) => return Ok(transport),
                Err(_) => Failure::Refused,
            },
        };
        if retries == 0 {
            return Err(failure);
        }
        retries -= 1;
        record.retries += 1;
        if failure == Failure::Refused {
            let second = Duration::from_secs(1);
            tokio::select! {
                () = sleep(limit.map_or(second, |l| l.min(second))) => {}
                () = &mut abort => return Err(Failure::Aborted),
            }
        }
    }
}

/// A `timeout` setting, where 0 is none.
pub fn millis(value: u32) -> Option<Duration> {
    (value != 0).then(|| Duration::from_millis(value.into()))
}
