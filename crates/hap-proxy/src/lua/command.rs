//! The commands of the command line which scripts register (`hlua_cli_parse_fct`, `hlua_cli_io_handler_fct`).
//! The function reads and writes the connection of the client as an `AppletTCP`.

use std::sync::Arc;
use std::time::Duration;

use crate::runtime::timer::{sleep, sleep_until};
use hap_lua::api::{Applet, Call, Outcome, ResponseHead, ServiceCall, StreamContext, Wake};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::time::Instant;

use super::cli_stream::{CliStream, CliVars};
use super::events::Waker;
use super::task::TaskHost;
use super::{Engine, send_error, turn};
use crate::h1::write_all;
use crate::runtime::Shared;
use crate::stream::registry::Entry;

/// A command a line of the client names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Found {
    state: usize,
    words: Vec<Vec<u8>>,
    /// All words of the line, which the function is given.
    given: Vec<Vec<u8>>,
}

impl Engine {
    /// The words and the `help` line of every registered command, of the shared state and of a thread's.
    pub(crate) fn commands(&self, thread: usize) -> impl Iterator<Item = &(Vec<Vec<u8>>, Vec<u8>)> {
        let states = [0, thread + 1];
        let slots = states.into_iter().filter_map(|at| self.states.get(at));
        slots.flat_map(|slot| slot.commands.iter())
    }

    /// The first command whose words `line` begins with (`cli_find_kw`).
    pub(crate) fn command(&self, thread: usize, line: &[Vec<u8>]) -> Option<Found> {
        [0, thread + 1].into_iter().find_map(|state| {
            let mut commands = self.states.get(state)?.commands.iter();
            let (words, _) = commands.find(|(words, _)| {
                !words.is_empty() && line.len() >= words.len() && line.starts_with(words)
            })?;
            Some(Found {
                state,
                words: words.clone(),
                given: line.iter().take_while(|w| !w.is_empty()).cloned().collect(),
            })
        })
    }
}

/// The connection of the client, as the running command has it.
pub(crate) struct Connection<'a, R, W> {
    pub reader: &'a mut R,
    pub writer: &'a mut W,
    /// What the client has sent after the command line.
    pub buffer: &'a mut Vec<u8>,
    pub chunk: &'a mut [u8],
    /// The client has closed its side.
    pub ended: &'a mut bool,
    /// What may be held of either direction.
    pub size: usize,
    /// `stats timeout`
    pub limit: Option<Duration>,
    /// The connection among the streams.
    pub entry: &'a Arc<Entry>,
    /// What asks the system about the socket.
    pub probe: &'a hap_net::Probe,
    /// The variables of its stream.
    pub vars: &'a mut CliVars,
}

struct Buffers<'a> {
    input: &'a mut Vec<u8>,
    ended: bool,
    output: &'a mut Vec<u8>,
    size: usize,
}

impl Applet for Buffers<'_> {
    fn input(&self) -> &[u8] {
        self.input
    }

    fn consume(&mut self, count: usize) {
        self.input.drain(..count.min(self.input.len()));
    }

    fn input_ended(&self) -> bool {
        self.ended
    }

    fn input_full(&self) -> bool {
        self.input.len() >= self.size
    }

    fn write(&mut self, data: &[u8]) -> usize {
        let taken = data.len().min(self.size.saturating_sub(self.output.len()));
        self.output.extend_from_slice(&data[..taken]);
        taken
    }

    fn respond(&mut self, _: ResponseHead) -> bool {
        false
    }

    fn responded(&self) -> bool {
        false
    }
}

/// Runs the function of `found` until it ends; `Err` when the client can no longer be written to.
pub(crate) async fn run<R, W>(
    shared: &Arc<Shared>,
    found: Found,
    connection: Connection<'_, R, W>,
) -> Result<(), ()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let name = [&b"<lua.cli."[..], &found.words.join(&b'.'), b">"].concat();
    let failed = |text: &[u8]| {
        let message = [b"Lua cli '", &name[..], b"': ", text, b"."].concat();
        send_error(shared, None, &[&message]);
    };
    let call = Call {
        args: found.given,
        http: false,
        service: Some(Box::new(ServiceCall {
            name: name.clone(),
            request: None,
        })),
    };
    let started = shared
        .lua
        .lock(found.state)
        .and_then(|mut state| state.start_command(&found.words, call));
    let mut coroutine = match started {
        Some(Ok(coroutine)) => coroutine,
        Some(Err(_)) => {
            failed(b"out of memory error");
            return Ok(());
        }
        None => {
            failed(b"can't initialize Lua context");
            return Ok(());
        }
    };
    let Connection {
        reader,
        writer,
        buffer,
        chunk,
        ended,
        size,
        limit,
        entry,
        probe,
        vars,
    } = connection;
    let waker = Arc::new(Waker::default());
    let mut context = StreamContext::default();
    let mut output = Vec::new();
    // Whether the client has closed its side, rather than only been silent for too long.
    let mut shut = *ended;
    // When the client last sent something or was sent something.
    let mut active = Instant::now();
    let result = loop {
        let outcome = {
            let Some(mut state) = shared.lua.lock(found.state) else {
                break Ok(());
            };
            let mut applet = Buffers {
                input: &mut *buffer,
                ended: *ended,
                output: &mut output,
                size,
            };
            let mut host = TaskHost {
                shared,
                waker: &waker,
                applet: Some(&mut applet),
                stream: Some(CliStream {
                    shared,
                    entry,
                    probe,
                    shut,
                    vars: &mut *vars,
                }),
            };
            state.resume(&mut coroutine, &mut context, &mut host, true)
        };
        crate::clock::renew();
        let wrote = !output.is_empty();
        if write_all(writer, &output, limit).await.is_err() {
            break Err(());
        }
        output.clear();
        if wrote {
            active = Instant::now();
        }
        let wake = match outcome {
            Outcome::Again(wake) => wake,
            Outcome::Done { .. } => break Ok(()),
            Outcome::Error(text) | Outcome::Panic(text) => {
                failed(&text);
                break Ok(());
            }
            Outcome::Timeout => {
                failed(b"execution timeout");
                break Ok(());
            }
            Outcome::BurstTimeout => {
                failed(b"burst timeout");
                break Ok(());
            }
            Outcome::OutOfMemory => {
                failed(b"out of memory error");
                break Ok(());
            }
            Outcome::NotAllowed => {
                failed(b"yield not allowed");
                break Ok(());
            }
        };
        let time = match wake {
            Wake::Now => {
                turn().await;
                continue;
            }
            Wake::After(millis) => Some(Duration::from_millis(millis)),
            // There is room again for what it could not write.
            Wake::Sent | Wake::Event if wrote => {
                turn().await;
                continue;
            }
            Wake::Sent | Wake::Event => None,
        };
        let room = size.saturating_sub(buffer.len()).min(chunk.len());
        // The read timeout of the CLI's stream: after `limit` without any of the two, the command has the end
        // of its input, also while it does not look at it. It can still answer.
        let listening = !*ended && room > 0;
        let silent = limit.map(|limit| active + limit);
        tokio::select! {
            () = sleep(time.unwrap_or_default()), if time.is_some() => {}
            () = waker.raised() => {}
            read = reader.read(&mut chunk[..room]), if listening => match read {
                Ok(0) => (*ended, shut) = (true, true),
                Ok(n) => {
                    buffer.extend_from_slice(&chunk[..n]);
                    active = Instant::now();
                }
                Err(_) => break Err(()),
            },
            () = sleep_until(silent.unwrap_or(active)), if listening && silent.is_some() => *ended = true,
        }
    };
    if let Some(mut state) = shared.lua.lock(found.state) {
        state.finish(coroutine);
    }
    result
}
