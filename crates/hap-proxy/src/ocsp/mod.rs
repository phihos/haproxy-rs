//! Fetching the responses of certificates from their responders.
//! C: ssl_ocsp.c: ssl_ocsp_update_responses() and what it calls
//!
//! One task, on the first thread, works off the order of the table
//! ([`hap_tls::ocsp::Table`]): one request at a time, through the internal
//! proxy `<OCSP-UPDATE>`.
//!
//! # What bounds memory
//!
//! The entries of the table are the certificates that are held. A request
//! holds one entry and at most a buffer of the answer, and `timeout server`
//! (`ocsp-update.timeout`) ends a responder which says nothing.

mod client;
mod request;

pub(crate) use client::{ClientCheck, Start, set_variables, start as check_client};

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hap_tls::ocsp::{Due, Job, Table};
use tokio::sync::Notify;
use tokio::task::spawn_local;

use crate::httpclient::{Client, Event};
use crate::runtime::{Shared, current_thread};

/// `OCSP_UPDT_ERR_*`
#[derive(Clone, Copy)]
enum Status {
    Success = 1,
    Http = 2,
    Header = 3,
    Check = 4,
    Insert = 5,
}

/// What each status of an update is called (`ocsp_update_errors`).
pub(crate) const UPDATE_STATUSES: [&str; 6] = [
    "Unknown",
    "Update successful",
    "HTTP error",
    "Missing \"ocsp-response\" header",
    "OCSP response check failure",
    "Error during insertion",
];

/// `LOG_NOTICE`
const NOTICE: u8 = 5;

pub(crate) fn unix_time() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// Starts the task, which sleeps until something asks for updates.
pub(crate) fn start(shared: &Arc<Shared>) {
    // The proxies of the clients follow each other (`hap_config`).
    let mut proxies = shared.internal_proxies.clone();
    let Some(at) = proxies.nth(1) else {
        return;
    };
    let table = shared.global.tls.store.ocsp.clone();
    let wake = Arc::new(Notify::new());
    let waker = wake.clone();
    table.set_waker(Arc::new(move || waker.notify_one()));
    spawn_local(run(shared.clone(), table, wake, at));
}

async fn run(shared: Arc<Shared>, table: Table, wake: Arc<Notify>, at: usize) {
    let client = Client::new(at, &shared.proxies[at]);
    loop {
        if !table.enabled() {
            wake.notified().await;
            continue;
        }
        match table.take_due(unix_time()) {
            Due::Nothing => wake.notified().await,
            Due::Wait(seconds) => {
                let pause = Duration::from_secs(seconds.unsigned_abs());
                let _ = crate::runtime::timer::timeout(pause, wake.notified()).await;
            }
            Due::Update(job) => {
                update(&shared, client, at, &table, job).await;
                // Failures at once, one after another, must let others run.
                tokio::task::yield_now().await;
            }
        }
    }
}

async fn update(shared: &Arc<Shared>, client: Client, at: usize, table: &Table, job: Job) {
    let started = request::of(shared, &job)
        .and_then(|request| client.start(shared, current_thread(), request).ok());
    let Some(mut exchange) = started else {
        table.abandoned(&job, unix_time());
        return;
    };
    let limit = shared.global.tls.store.options.buffer_size;
    let outcome = answer(&mut exchange, limit).await;
    let unwanted = outcome.is_err();
    let outcome = outcome.and_then(|body| load(table, &job, &body));
    let now = unix_time();
    let (status, error, counts) = match outcome {
        Ok(()) => (Status::Success, None, table.succeeded(&job, now)),
        Err((status, error)) => {
            let counts = table.failed(&job, status as u8, error.clone(), now);
            (status, error, counts)
        }
    };
    let said = UPDATE_STATUSES[status as usize];
    let mut line = [b"<OCSP-UPDATE> ", &job.source.path[..]].concat();
    let error = error.map(|e| format!(" ({e})")).unwrap_or_default();
    let (successes, failures) = counts;
    let rest = format!(" {} \"{said}{error}\" {failures} {successes}", status as u8);
    line.extend_from_slice(rest.as_bytes());
    crate::log::proxy_line(shared, at, NOTICE, &line);
    // What has arrived is taken, so that only an answer which goes on counts
    // as given up (the `CD` of its stream).
    if unwanted {
        take_rest(&mut exchange).await;
    }
}

async fn take_rest(exchange: &mut crate::httpclient::Exchange) {
    let rest = async { while exchange.next().await.is_some() {} };
    let _ = crate::runtime::timer::timeout(ARRIVED, rest).await;
}

/// How long what has arrived of an unwanted answer is taken for.
const ARRIVED: Duration = Duration::from_millis(20);

/// What two buffers do not hold of an answer's body.
const BEYOND: usize = 240;

type Failed = (Status, Option<String>);

/// Whether the headers say the body is a response.
fn is_response(headers: &[(Vec<u8>, Vec<u8>)]) -> bool {
    headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case(b"content-type")
            && value.eq_ignore_ascii_case(b"application/ocsp-response")
    })
}

/// The body of an answer as far as it is looked at: its first buffer.
struct Collected {
    data: Vec<u8>,
    total: usize,
    limit: usize,
}

impl Collected {
    fn new(limit: usize) -> Self {
        Self {
            data: Vec::new(),
            total: 0,
            limit,
        }
    }

    /// False once the answer is larger than what is taken of one.
    fn add(&mut self, piece: &[u8]) -> bool {
        self.total += piece.len();
        if self.total > 2 * self.limit - BEYOND {
            return false;
        }
        let room = self.limit - self.data.len();
        self.data.extend_from_slice(&piece[..piece.len().min(room)]);
        true
    }
}

/// The body of an answer which is what was asked for.
async fn answer(
    exchange: &mut crate::httpclient::Exchange,
    limit: usize,
) -> Result<Vec<u8>, Failed> {
    let mut body = Collected::new(limit);
    while let Some(event) = exchange.next().await {
        match event {
            Event::Head(head) => {
                if head.status != 200 {
                    return Err((Status::Http, None));
                }
                if !is_response(&head.headers) {
                    return Err((Status::Header, None));
                }
            }
            Event::Body { data, .. } => {
                if !body.add(&data) {
                    return Err((Status::Http, None));
                }
            }
        }
    }
    if body.data.is_empty() {
        return Err((Status::Check, Some("empty OCSP response".to_string())));
    }
    Ok(body.data)
}

/// Checks the answer and keeps it.
fn load(table: &Table, job: &Job, body: &[u8]) -> Result<(), Failed> {
    let source = &job.source;
    hap_tls::ocsp::verify_response(body, &source.chain, source.issuer.as_ref(), unix_time())
        .map_err(|why| (Status::Check, Some(why.message)))?;
    table
        .load(body, None, None, unix_time(), &mut None)
        .map_err(|why| (Status::Insert, Some(why.message)))
}
