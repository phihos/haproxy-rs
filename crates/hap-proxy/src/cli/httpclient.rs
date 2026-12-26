//! `httpclient <method> <uri>` of the command line, in expert mode.
//! C: httpclient_cli.c

use std::io::Write as _;

use hap_config::bind::AccessLevel;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};

use super::command::{Answer, Args, Client, Command, Reply, Restriction, error};
use super::current_thread;
use super::{wait, write_all};
use crate::httpclient::{Body, Event, Exchange, Head, Request};

pub(super) const COMMANDS: &[Command] = &[Command {
    words: &["httpclient"],
    usage: "httpclient <method> <URI>               : launch an HTTP request",
    restriction: Restriction::Expert,
    run: httpclient,
}];

fn httpclient(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let mut at = 1;
    let first = args.get(at);
    if first.starts_with(b"-") {
        if first != b"--" {
            let word = String::from_utf8_lossy(first);
            return Err(refused(&format!(": Unknown '{word}' optional keyword")));
        }
        at += 1;
    }
    let (method, url) = (args.get(at), args.get(at + 1));
    if method.is_empty() || url.is_empty() {
        return Err(refused(": not enough parameters"));
    }
    let mut request = Request::new(method, url);
    if let Some(payload) = args.payload {
        let end = payload.iter().position(|&b| b == 0);
        request.body = Body::Whole(payload[..end.unwrap_or(payload.len())].to_vec());
    }
    let started = client
        .shared
        .http_client
        .and_then(|http| http.start(&client.shared, current_thread(), request).ok());
    match started {
        Some(exchange) => Ok(Reply::Http(exchange)),
        None => Err(refused("")),
    }
}

fn refused(why: &str) -> Reply {
    error(format!("Can't start the HTTP client{why}.\n"))
}

/// Sends the response to the client of the command line as it comes, and
/// returns what ends the answer. `Err` if the connection is lost.
///
/// A client which has closed its side is not missed, and nothing limits how
/// long the server may take.
pub(super) async fn answer<R, W>(
    mut exchange: Exchange,
    input: wait::Input<'_, R>,
    writer: &mut W,
    limit: Option<std::time::Duration>,
) -> Result<(), ()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    loop {
        let room = input.chunk.len().saturating_sub(input.buffer.len());
        let event = tokio::select! {
            event = exchange.next() => event,
            read = input.reader.read(&mut input.chunk[..room]), if room > 0 && !*input.ended => {
                match read {
                    Ok(0) => *input.ended = true,
                    Ok(n) => input.buffer.extend_from_slice(&input.chunk[..n]),
                    Err(_) => return Err(()),
                }
                continue;
            }
        };
        let part = match event {
            Some(Event::Head(head)) => head_text(&head),
            Some(Event::Body { data, .. }) => data,
            None => return Ok(()),
        };
        write_all(writer, &part, limit).await.map_err(drop)?;
    }
}

fn head_text(head: &Head) -> Vec<u8> {
    let mut out = head.version.clone();
    let _ = write!(out, " {} ", head.status);
    out.extend_from_slice(&head.reason);
    out.push(b'\n');
    for (name, value) in &head.headers {
        out.extend_from_slice(name);
        out.extend_from_slice(b": ");
        out.extend_from_slice(value);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}
