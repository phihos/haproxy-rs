//! The task of a FastCGI connection: reads and writes its records, and waits
//! with it while it has no stream.

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use hap_net::{Connecting, Detached, DetachedConnecting, Transport};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::spawn_local;
use tokio::time::{Instant, sleep_until};

use super::{Conn, Link, connection};
use crate::runtime::Shared;
use crate::server::idle::{Claim, Handed, Lease, Place, Waiting};
use crate::server::millis;
use crate::server::mux::{self, Server};

/// `LOG_ERR`
const LOG_ERR: u8 = 3;

/// A connection without streams on its way to the stream which takes it.
pub struct Parked {
    transport: Moving,
    conn: Box<Conn>,
    input: Vec<u8>,
    output: Vec<u8>,
}

enum Moving {
    Here(Transport),
    Away(Detached),
    /// Still on its way to the server.
    Connecting(DetachedConnecting),
}

impl Parked {
    /// The lease of the connection, which the lists give its count back.
    pub fn lease(&mut self) -> Option<&mut Lease> {
        self.conn.listing.as_mut().and_then(|s| s.lease.as_mut())
    }
}

/// A connection which is being made, and can be shared already. Dropped
/// without [`Pending::established`], it never comes to be.
pub struct Pending {
    server: Option<(Rc<Server>, Link)>,
}

impl Pending {
    pub fn new(shared: &Arc<Shared>, lease: Lease, max_reuse: i32) -> Option<Pending> {
        let mut conn = connection(shared, lease.place, Some(lease), max_reuse)?;
        if let Some(listing) = &mut conn.listing {
            listing.connecting = Some(Arc::default());
        }
        let link: Link = Rc::new(RefCell::new(conn));
        Some(Pending {
            server: Some((Server::fcgi(shared, link.clone()), link)),
        })
    }

    pub fn server(&self) -> Option<&Rc<Server>> {
        self.server.as_ref().map(|(server, _)| server)
    }

    /// Starts the protocol on the connection, `learn` adding what is known of
    /// it now.
    pub fn established(
        mut self,
        transport: Transport,
        learn: impl FnOnce(&mut Lease),
    ) -> Option<Rc<Server>> {
        let (server, link) = self.server.take()?;
        let connecting = {
            let mut conn = link.borrow_mut();
            let listing = conn.listing.as_mut()?;
            if let Some(lease) = &mut listing.lease {
                learn(lease);
            }
            listing.connecting.take()
        };
        if let Some(connecting) = connecting {
            connecting.notify_waiters();
        }
        launch(&server, &link, transport, Vec::new(), Vec::new());
        Some(server)
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        let Some((server, link)) = self.server.take() else {
            return;
        };
        server.unlist();
        let connecting = {
            let mut conn = link.borrow_mut();
            conn.close();
            conn.listing.as_mut().and_then(|listing| {
                listing.closed = true;
                listing.closing = true;
                listing.connecting.take()
            })
        };
        if let Some(connecting) = connecting {
            connecting.notify_waiters();
        }
    }
}

/// A connection which is still being made. As in C requests are written at
/// once, and a server which cannot be reached fails them as one which closes
/// does. `first` goes out ahead of the records.
pub fn start_connecting(
    shared: &Arc<Shared>,
    lease: Lease,
    max_reuse: i32,
    connecting: Connecting,
    first: Vec<u8>,
) -> Option<Rc<Server>> {
    let mut conn = connection(shared, lease.place, Some(lease), max_reuse)?;
    conn.unconnected = true;
    conn.out.splice(0..0, first);
    let link: Link = Rc::new(RefCell::new(conn));
    let server = Server::fcgi(shared, link.clone());
    spawn_local(connect(server.clone(), link, connecting));
    Some(server)
}

/// The connection of a health check.
pub fn start_check(shared: &Arc<Shared>, transport: Transport, place: Place) -> Option<Rc<Server>> {
    let conn = connection(shared, place, None, -1)?;
    Some(spawn(shared, transport, conn, Vec::new(), Vec::new()))
}

enum Connect {
    Claimed(Option<Claim>),
    Done(bool),
    Woken,
}

async fn connect(server: Rc<Server>, link: Link, mut connecting: Connecting) {
    let wake = link.borrow().wake.clone();
    let transport = loop {
        let (unwanted, mut parked) = {
            let mut conn = link.borrow_mut();
            let closing = conn.listing.as_ref().is_none_or(|s| s.closing);
            (conn.attached == 0 && closing, take_parked(&mut conn))
        };
        if unwanted {
            break None;
        }
        let event = tokio::select! {
            biased;
            claimed = claimed(&mut parked) => Connect::Claimed(claimed),
            result = connecting.ready() => Connect::Done(result.is_ok()),
            () = wake.notified() => Connect::Woken,
        };
        let claim = matches!(event, Connect::Claimed(_));
        if put_back(&link, parked, claim) {
            continue;
        }
        match event {
            Connect::Claimed(Some(claim)) => {
                return hand_over(
                    &link,
                    Moving::Connecting(connecting.detach()),
                    claim,
                    &server,
                );
            }
            // Purged or cleared.
            Connect::Claimed(None) => break None,
            Connect::Done(established) => break established.then(|| connecting.into_transport()),
            Connect::Woken => {}
        }
    };
    let Some(mut transport) = transport else {
        server.unlist();
        {
            let mut conn = link.borrow_mut();
            conn.ended = true;
            conn.close();
            if let Some(listing) = &mut conn.listing {
                listing.closed = true;
                listing.closing = true;
            }
        }
        forget(&server, &link, &mut None);
        return;
    };
    {
        let mut conn = link.borrow_mut();
        conn.unconnected = false;
        if let Some(lease) = conn.listing.as_mut().and_then(|s| s.lease.as_mut()) {
            lease.probe = Some(transport.probe());
        }
    }
    launch(&server, &link, transport, Vec::new(), Vec::new());
}

/// What the task is to listen for while the connection waits.
fn take_parked(conn: &mut Conn) -> Option<Waiting> {
    let listing = conn.listing.as_mut()?;
    let parked = listing.parked.take();
    // One which is there is newer than any taking back.
    listing.reclaimed &= parked.is_none();
    parked
}

/// The claim of the connection, while it waits for its next stream.
async fn claimed(parked: &mut Option<Waiting>) -> Option<Claim> {
    match parked {
        Some((receiver, _)) => receiver.await.ok(),
        None => std::future::pending().await,
    }
}

/// Keeps what was not answered for the next turn. True if a stream of the
/// thread has taken the connection back and a claim is therefore stale.
fn put_back(link: &Link, parked: Option<Waiting>, claim: bool) -> bool {
    let mut conn = link.borrow_mut();
    let Some(listing) = conn.listing.as_mut() else {
        return false;
    };
    if std::mem::take(&mut listing.reclaimed) {
        return claim;
    }
    if !claim && let Some(parked) = parked {
        listing.parked = Some(parked);
    }
    false
}

/// Takes the name of a parked connection off the lists.
fn forget(server: &Server, link: &Link, parked: &mut Option<Waiting>) {
    mux::unparked(server.id);
    let parked = parked.take().or_else(|| {
        link.borrow_mut()
            .listing
            .as_mut()
            .and_then(|s| s.parked.take())
    });
    if let Some((_, id)) = parked {
        let place = link.borrow().listing.as_ref().map(|s| s.place);
        if let Some(place) = place {
            crate::server::idle::unpark(server.shared(), place, id);
        }
    }
}

/// Gives a waiting connection to the stream which asked for it.
fn give(link: &Link, transport: Moving, input: Vec<u8>, output: Vec<u8>, claim: Claim) {
    let (app, bufsize) = {
        let conn = link.borrow();
        (conn.app.clone(), conn.bufsize)
    };
    let Some(place) = link.borrow().listing.as_ref().map(|s| s.place) else {
        return;
    };
    let empty = Conn::new(app, bufsize, -1, mux::Listing::new(place, None));
    let mut conn = std::mem::replace(&mut *link.borrow_mut(), empty);
    link.borrow_mut().listing = None;
    if let Some(listing) = &mut conn.listing {
        listing.parked = None;
    }
    let parked = Parked {
        transport,
        conn: Box::new(conn),
        input,
        output,
    };
    // Nobody waits any more: the connection goes with the reply.
    let _ = claim
        .reply
        .send(Handed::Multiplexed(Box::new(mux::Parked::Fcgi(parked))));
}

fn hand_over(link: &Link, transport: Moving, claim: Claim, server: &Server) {
    mux::unparked(server.id);
    give(link, transport, Vec::new(), Vec::new(), claim);
}

/// Takes up a connection which was waiting; `None` if it cannot be.
pub fn resume(shared: &Arc<Shared>, parked: Parked) -> Option<Rc<Server>> {
    let Parked {
        transport,
        conn,
        input,
        output,
    } = parked;
    let transport = match transport {
        Moving::Here(transport) => transport,
        Moving::Away(detached) => detached.attach().ok()?,
        Moving::Connecting(detached) => {
            let connecting = detached.attach().ok()?;
            let link: Link = Rc::new(RefCell::new(*conn));
            let server = Server::fcgi(shared, link.clone());
            spawn_local(connect(server.clone(), link, connecting));
            return Some(server);
        }
    };
    Some(spawn(shared, transport, *conn, input, output))
}

fn launch(
    server: &Rc<Server>,
    link: &Link,
    mut transport: Transport,
    input: Vec<u8>,
    output: Vec<u8>,
) {
    // Unsent data is not waited for with more.
    let _ = transport.more_flag();
    spawn_local(run(server.clone(), link.clone(), transport, input, output));
}

fn spawn(
    shared: &Arc<Shared>,
    transport: Transport,
    conn: Conn,
    input: Vec<u8>,
    output: Vec<u8>,
) -> Rc<Server> {
    let link: Link = Rc::new(RefCell::new(conn));
    let server = Server::fcgi(shared, link.clone());
    launch(&server, &link, transport, input, output);
    server
}

enum Event {
    Read(usize),
    Wrote(usize),
    Woken,
    Claimed(Option<Claim>),
    TimedOut,
}

async fn run(
    server: Rc<Server>,
    link: Link,
    transport: Transport,
    mut input: Vec<u8>,
    mut output: Vec<u8>,
) {
    let shared = server.shared().clone();
    let (wake, bufsize, app) = {
        let conn = link.borrow();
        (conn.wake.clone(), conn.bufsize, conn.app.clone())
    };
    let Some(place) = link.borrow().listing.as_ref().map(|s| s.place) else {
        return;
    };
    let write_limit = millis(shared.proxies[place.backend].timeouts.server);
    let log = shared.logs.own(&app.loggers);
    let (mut reader, mut writer) = tokio::io::split(transport);
    let mut written = 0;
    // Since when what is left to write has not moved, with no stream to wait
    // for it.
    let mut stalled: Option<Instant> = None;
    // The claim of who took the connection over, to be answered.
    let mut claim: Option<Claim> = None;
    // Something has been read or written since the last turn.
    let mut active = false;
    loop {
        let mut errors = Vec::new();
        let mut parked = {
            let mut conn = link.borrow_mut();
            conn.demux(&mut input, &mut errors);
            if conn.max_id > 0 && shared.closing(place.backend) {
                conn.abort_all();
            }
            if conn.over() {
                conn.wake_streams();
            }
            if written == output.len() && !conn.out.is_empty() {
                output = std::mem::take(&mut conn.out);
                written = 0;
                conn.writing = output.len();
            }
            take_parked(&mut conn)
        };
        for message in errors {
            shared
                .logs
                .send_app(&log, &app.name, LOG_ERR, &message, shared.local_time);
        }
        let (done, attached) = {
            let conn = link.borrow();
            let closing = conn.listing.as_ref().is_none_or(|s| s.closing);
            let gone = conn.over() || conn.failed_write && conn.ended;
            // As in C a connection without streams goes as soon as there is
            // anything to do with it, part of a record included.
            let stirred = std::mem::take(&mut active) || !input.is_empty();
            let done = conn.attached == 0
                && (closing || gone || stirred || conn.is_done_for() && output.len() == written);
            (done, conn.attached)
        };
        if done {
            forget(&server, &link, &mut parked);
            break;
        }
        let writing = written < output.len();
        if attached == 0 && writing {
            stalled.get_or_insert_with(Instant::now);
        } else {
            stalled = None;
        }
        let reading = {
            let conn = link.borrow();
            !conn.ended && !conn.over() && input.len() < bufsize
        };
        input.reserve(bufsize.saturating_sub(input.len()));
        let mut limited = (&mut reader).take(bufsize.saturating_sub(input.len()) as u64);
        let deadline = stalled.zip(write_limit).map(|(since, limit)| since + limit);
        let event = tokio::select! {
            biased;
            claimed = claimed(&mut parked) => Event::Claimed(claimed),
            wrote = writer.write(&output[written..]), if writing => Event::Wrote(wrote.unwrap_or(0)),
            () = wake.notified() => Event::Woken,
            read = limited.read_buf(&mut input), if reading => Event::Read(read.unwrap_or(0)),
            () = async {
                match deadline {
                    Some(at) => sleep_until(at).await,
                    None => std::future::pending().await,
                }
            } => Event::TimedOut,
        };
        let asked = matches!(event, Event::Claimed(_));
        if put_back(&link, parked.take(), asked) {
            continue;
        }
        match event {
            Event::Read(0) => {
                let mut conn = link.borrow_mut();
                conn.ended = true;
                if let Some(listing) = &mut conn.listing {
                    listing.closed = true;
                }
                drop(conn);
                server.unlist();
                forget(&server, &link, &mut None);
            }
            Event::Read(_) => active = true,
            Event::Woken => {}
            Event::Wrote(0) => {
                // What the application sent before is still to be read.
                let mut conn = link.borrow_mut();
                conn.failed_write = true;
                conn.out.clear();
                conn.writing = 0;
                output.clear();
                written = 0;
                conn.writable.notify_waiters();
                drop(conn);
                server.unlist();
                forget(&server, &link, &mut None);
            }
            Event::Wrote(n) => {
                written += n;
                stalled = None;
                let mut conn = link.borrow_mut();
                active = !conn.left_over;
                conn.writing = output.len() - written;
                if written == output.len() {
                    output.clear();
                    written = 0;
                }
                conn.writable.notify_waiters();
            }
            // Purged or cleared.
            Event::Claimed(None) => break,
            Event::Claimed(Some(asked)) => {
                // One which has failed is no use to anyone.
                if !link.borrow().is_done_for() {
                    claim = Some(asked);
                }
                break;
            }
            Event::TimedOut => break,
        }
    }
    if claim.is_none() {
        server.unlist();
        forget(&server, &link, &mut None);
        {
            let mut conn = link.borrow_mut();
            conn.close();
            if let Some(listing) = &mut conn.listing {
                listing.closing = true;
            }
        }
        // The last records, without insisting.
        if written < output.len() {
            let rest = writer.write_all(&output[written..]);
            let _ = tokio::time::timeout(Duration::from_millis(100), rest).await;
        }
        // What has arrived is taken, so that the end is not a reset.
        let mut scratch = [0; 4096];
        let _ = tokio::time::timeout(Duration::ZERO, reader.read(&mut scratch)).await;
    }
    let mut transport = reader.unsplit(writer);
    let Some(claim) = claim else {
        if !link.borrow().ended {
            transport.set_linger_risk(true);
        }
        return;
    };
    mux::unparked(server.id);
    let here = link.borrow().listing.as_ref().map(|s| s.thread);
    let transport = if Some(claim.thread) == here {
        Moving::Here(transport)
    } else {
        Moving::Away(transport.detach())
    };
    give(&link, transport, input, output.split_off(written), claim);
}
