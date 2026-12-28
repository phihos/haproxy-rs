//! One client of the master CLI, or of the socket pair of a new worker: its
//! commands one at a time, each to the master itself or to a worker.
//! C: cli.c: pcli_wait_for_request, pcli_wait_for_response

use std::future::{Future, poll_fn};
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream as StdStream;
use std::rc::Rc;

use hap_config::bind::AccessLevel;
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::socket::{AddressFamily, SockFlag, SockType, socketpair};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::Notify;

use super::applet::Applet;
use super::request::{Session, Step};
use super::{Connected, Master};

const NO_TARGET: &[u8] = b"Can't connect to the target CLI!\n";

/// The process a command goes to.
enum Target {
    Master(Box<Applet>),
    Worker(UnixStream),
}

/// Whether the session goes on.
type Flow = Result<(), Closed>;

struct Closed;

impl From<io::Error> for Closed {
    fn from(_: io::Error) -> Closed {
        Closed
    }
}

struct Client<S> {
    master: Rc<Master>,
    stream: S,
    /// What has arrived and is not yet taken.
    buffer: Vec<u8>,
    ended: bool,
    /// The end of the input was to be seen with what the last read which had
    /// to wait has brought, and no command has gone on since.
    end_seen: bool,
    /// Something had come before the first read, which C then takes without a
    /// look at the end.
    early: bool,
    session: Session,
    /// The level of the socket the client came in on.
    level: AccessLevel,
    /// Told when `_send_status` has arrived.
    origin: Option<Rc<Notify>>,
    /// Its place among the clients, which ends with it.
    connected: Connected,
}

/// Serves `stream`, to a socket of the level `level`, after `preload`.
pub async fn run<S>(
    master: Rc<Master>,
    stream: S,
    (level, listener): (AccessLevel, u32),
    origin: Option<Rc<Notify>>,
    preload: &[u8],
) where
    S: AsyncRead + AsyncWrite + AsFd + AsRawFd + Unpin,
{
    master.count(1, 1);
    let connected = Master::connect_client(&master, stream.as_raw_fd(), listener);
    let mut client = Client {
        master,
        stream,
        buffer: preload.to_vec(),
        ended: false,
        end_seen: false,
        early: false,
        session: Session::new(level),
        level,
        origin,
        connected,
    };
    client.early = ready(client.stream.as_fd(), PollFlags::POLLIN);
    // Every way out ends the connection, by dropping it.
    let _ = client.serve().await;
}

/// Whether `events` can be seen on `fd` now. For the end of the input, errors
/// count too: the flag is one nix does not know.
fn ready(fd: BorrowedFd, events: PollFlags) -> bool {
    let mut fds = [PollFd::new(fd, events)];
    poll(&mut fds, PollTimeout::ZERO).is_ok_and(|ready| ready > 0)
}

/// A connection to the `master-socket` of the worker at the other end of `ipc`.
fn connect(ipc: std::os::fd::RawFd) -> io::Result<UnixStream> {
    let (ours, theirs): (OwnedFd, OwnedFd) = socketpair(
        AddressFamily::Unix,
        SockType::Stream,
        None,
        SockFlag::SOCK_CLOEXEC,
    )?;
    hap_net::send_fd(ipc, &theirs.as_fd().as_raw_fd())?;
    let ours = StdStream::from(ours);
    ours.set_nonblocking(true)?;
    UnixStream::from_std(ours)
}

impl<S> Client<S>
where
    S: AsyncRead + AsyncWrite + AsFd + AsRawFd + Unpin,
{
    /// Reads until there is more in the buffer. A buffer which is full without
    /// a command becomes `help`.
    async fn read_more(&mut self) -> Flow {
        if self.ended {
            return Err(Closed);
        }
        if self.buffer.len() >= self.master.request_room() {
            self.buffer.clear();
            self.buffer.extend_from_slice(b"help\n");
            return Ok(());
        }
        let room = self.master.request_room() - self.buffer.len();
        let mut chunk = vec![0; room];
        let mut waited = false;
        let read = {
            let mut reading = std::pin::pin!(self.stream.read(&mut chunk));
            poll_fn(|context| {
                let read = reading.as_mut().poll(context);
                waited |= read.is_pending();
                read
            })
            .await?
        };
        let early = std::mem::take(&mut self.early);
        self.end_seen = waited
            && !early
            && read > 0
            && ready(
                self.stream.as_fd(),
                PollFlags::from_bits_retain(nix::libc::POLLRDHUP),
            );
        self.buffer.extend_from_slice(&chunk[..read]);
        let seen = self.connected.seen();
        seen.read.set(seen.read.get() + read as u64);
        self.ended = read == 0;
        // Nothing new: what is there has been looked at.
        if self.ended { Err(Closed) } else { Ok(()) }
    }

    async fn write(&mut self, data: &[u8]) -> Flow {
        if !data.is_empty() {
            self.stream.write_all(data).await?;
            let seen = self.connected.seen();
            seen.written.set(seen.written.get() + data.len() as u64);
        }
        Ok(())
    }

    fn step(&mut self) -> Step {
        let procs = self.master.procs.borrow();
        self.session.step(&mut self.buffer, |prefix| {
            super::procs::prefix_to_pid(&procs, prefix)
        })
    }

    async fn prompt(&mut self) -> Flow {
        let text = self.session.write_prompt(
            || self.master.prompt_state(),
            |pid| self.master.worker_uptime(pid),
        );
        self.write(&text).await
    }

    async fn serve(&mut self) -> Flow {
        loop {
            match self.step() {
                Step::More => self.read_more().await?,
                Step::Done => self.prompt().await?,
                Step::Quit => {
                    self.prompt().await?;
                    return Err(Closed);
                }
                Step::Error(message) => {
                    self.write(&message).await?;
                    self.buffer.clear();
                    self.prompt().await?;
                    // C: pcli_wait_for_request
                    if self.end_seen {
                        std::future::pending::<()>().await;
                    }
                }
                Step::Forward { data, target, both } => {
                    // What a new worker says of itself is none.
                    if !data.starts_with(b"_send_status") {
                        self.master.count(0, 1);
                    }
                    self.end_seen &= both;
                    self.forward(data, target, both).await?;
                    self.prompt().await?;
                }
            }
        }
    }

    fn target(&self, pid: i32) -> Option<Target> {
        if pid == 0 {
            let mut applet = Applet::new(self.level, self.master.bufsize, self.master.max_payload);
            applet.asker = self.connected.number();
            return Some(Target::Master(Box::new(applet)));
        }
        let ipc = self.master.worker_ipc(pid)?;
        connect(ipc).ok().map(Target::Worker)
    }

    /// Sends a command to its process and the answer back.
    async fn forward(&mut self, data: Vec<u8>, target: Option<i32>, both: bool) -> Flow {
        let Some(mut target) = self.target(target.unwrap_or(self.session.target)) else {
            self.write(NO_TARGET).await?;
            return Err(Closed);
        };
        if both {
            return self.both_ways(target, data).await;
        }
        let mut request = data;
        if self.session.payload.is_some() {
            self.payload(&mut target, &mut request).await?;
        }
        match target {
            Target::Master(mut applet) => self.ask_master(&mut applet, request).await,
            Target::Worker(mut worker) => {
                // A worker which is gone says so by what is read.
                let _ = worker.write_all(&request).await;
                let _ = worker.shutdown().await;
                self.relay(&mut worker).await
            }
        }
    }

    /// Takes the lines of a payload. The process gets them as they come, the
    /// last one is left in `request`.
    async fn payload(&mut self, target: &mut Target, request: &mut Vec<u8>) -> Flow {
        loop {
            match target {
                Target::Worker(worker) => {
                    let _ = worker.write_all(request).await;
                }
                // The master may refuse the command line itself, at once.
                Target::Master(applet) => {
                    let outcome = applet.feed(&self.master, request).await;
                    self.write(&outcome.output).await?;
                    if outcome.close {
                        return Err(Closed);
                    }
                }
            }
            request.clear();
            self.prompt().await?;
            let line = loop {
                match self.step() {
                    Step::Forward { data, .. } => break data,
                    _ => self.read_more().await?,
                }
            };
            request.extend(line);
            if self.session.payload.is_none() {
                return Ok(());
            }
        }
    }

    async fn ask_master(&mut self, applet: &mut Applet, mut request: Vec<u8>) -> Flow {
        let outcome = applet.feed(&self.master, &mut request).await;
        if outcome.ready
            && let Some(origin) = &self.origin
        {
            origin.notify_one();
        }
        let written = self.write(&outcome.output).await;
        if let Some(hard) = outcome.reload {
            // The next master answers. It reloads even if the client cannot
            // be handed over.
            self.master.reload(hard, Some(self.stream.as_raw_fd()));
            return Err(Closed);
        }
        written
    }

    /// Copies what a worker answers until it closes.
    async fn relay(&mut self, worker: &mut UnixStream) -> Flow {
        let mut chunk = vec![0; 16 * 1024];
        loop {
            match worker.read(&mut chunk).await {
                Ok(0) => return Ok(()),
                Ok(read) => self.stream.write_all(&chunk[..read]).await?,
                Err(_) => {
                    self.write(NO_TARGET).await?;
                    return Err(Closed);
                }
            }
        }
    }

    /// `@@`: everything both ways until the process closes.
    async fn both_ways(&mut self, target: Target, data: Vec<u8>) -> Flow {
        match target {
            Target::Master(mut applet) => {
                let mut request = data;
                // C: what the client had ended when `@@master` was taken.
                let ended = ready(
                    self.stream.as_fd(),
                    PollFlags::from_bits_retain(nix::libc::POLLRDHUP),
                );
                loop {
                    let whole = request.is_empty() || request.ends_with(b"\n");
                    let outcome = applet.feed(&self.master, &mut request).await;
                    self.write(&outcome.output).await?;
                    if let Some(hard) = outcome.reload {
                        self.master.reload(hard, Some(self.stream.as_raw_fd()));
                        return Err(Closed);
                    }
                    if outcome.close {
                        return Ok(());
                    }
                    if self.buffer.is_empty() {
                        if whole && (ended || self.end_seen) {
                            std::future::pending::<()>().await;
                        }
                        self.read_more().await?;
                    }
                    request.append(&mut self.buffer);
                }
            }
            Target::Worker(worker) => {
                let (mut from_worker, mut to_worker) = worker.into_split();
                let mut pending = data;
                let mut client_chunk = vec![0; 16 * 1024];
                let mut worker_chunk = vec![0; 16 * 1024];
                let (mut from_client, mut to_client) = tokio::io::split(&mut self.stream);
                // Each way goes on while the other waits.
                let upward = async {
                    loop {
                        if to_worker.write_all(&pending).await.is_err() {
                            break;
                        }
                        match from_client.read(&mut client_chunk).await {
                            Ok(read) if read > 0 => pending = client_chunk[..read].to_vec(),
                            _ => break,
                        }
                    }
                    let _ = to_worker.shutdown().await;
                    // The worker's end decides when this is over.
                    std::future::pending::<()>().await;
                };
                let downward = async {
                    loop {
                        match from_worker.read(&mut worker_chunk).await {
                            Ok(0) | Err(_) => return Ok(()),
                            Ok(read) => to_client.write_all(&worker_chunk[..read]).await?,
                        }
                    }
                };
                tokio::select! {
                    () = upward => Ok(()),
                    done = downward => done,
                }
            }
        }
    }
}
