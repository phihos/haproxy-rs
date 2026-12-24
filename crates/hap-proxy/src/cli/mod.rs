//! `stats socket` connections. The command line interface is not there yet:
//! a connection is accepted, told so and closed.

use std::time::Duration;

use hap_net::Transport;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

const ANSWER: &[u8] = b"The CLI is not implemented yet.\n\n";

pub async fn run(mut transport: Transport) {
    let mut command = [0; 1024];
    // The command is read so that closing does not reset the connection.
    let limit = Duration::from_secs(10);
    let _ = timeout(limit, transport.read(&mut command)).await;
    let _ = timeout(limit, transport.write_all(ANSWER)).await;
    let _ = transport.shutdown().await;
}
