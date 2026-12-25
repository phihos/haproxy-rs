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
use std::sync::Arc;
use std::time::Duration;

use hap_config::proxy::Proxy;
use hap_core::addr::Address;
use hap_net::{ConnectOptions, ErrorCode, Transport, connect};
use hap_sample::logformat::LogAddress;
use hap_tls::connection::ConnectionData;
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

/// What is known of the connection to a server a stream has
/// (`sc_conn(strm->scb)`), which `bc_*`, `ssl_bc_*` and `ssl_s_*` read.
#[derive(Debug, Clone)]
pub struct ServerConn {
    /// With `ssl`; shared by the streams a kept connection serves.
    pub tls: Option<Arc<ConnectionData>>,
    /// `conn->err_code`; none while the connection is being made, also if it
    /// was given up then.
    pub error: Option<ErrorCode>,
}

/// One attempt at a connection, and what is learned of it even if it is
/// cancelled.
pub struct Opening {
    pub tls: Option<tls::Attempt>,
    /// Whether there is a connection at all.
    made: bool,
    error: Option<ErrorCode>,
}

impl Opening {
    pub fn new(tls: Option<tls::Attempt>) -> Opening {
        Opening {
            tls,
            made: false,
            error: None,
        }
    }

    /// The connection the stream is left with, with `transport` if the attempt
    /// succeeded.
    pub fn connection(&self, transport: Option<&Transport>) -> Option<ServerConn> {
        if !self.made {
            return None;
        }
        let tls = match &self.tls {
            // Nothing is left of one which `maxsslconn` refused.
            Some(tls) => Some(Arc::new(tls.data(transport, self.error.is_none())?)),
            None => None,
        };
        Some(ServerConn {
            tls,
            error: self.error,
        })
    }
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
/// server for it. With TLS the handshake is part of the attempt.
pub async fn open(
    backend: &Proxy,
    server: &Settings,
    client_destination: Option<SocketAddr>,
    options: &ConnectOptions,
    record: &mut Record,
    opening: &mut Opening,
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
                opening.made = true;
                if let Ok(local) = connecting.local_address() {
                    record.source_address =
                        Some(local.inet().map_or(LogAddress::Unix, LogAddress::Ip));
                }
                let mut transport = connecting.established().await.map_err(|why| {
                    opening.error = Some(why.code());
                    Failure::Refused
                })?;
                if let Some(tls) = &mut opening.tls
                    && let Err(failure) = tls.run(&mut transport, limit).await
                {
                    opening.error = Some(tls.error());
                    return Err(failure);
                }
                opening.error = Some(ErrorCode::None);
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
