//! `do-ocsp-request`: what the responder of the client's certificate says
//! about it.
//! C: ssl_ocsp.c: ocsp_action_do_ocsp_request(), ssl_ocsp_check_client_cert()
//!
//! One check of a connection is one task and one request through the internal
//! proxy `<CLT-OCSP-CHK>`. [`ClientCheck`] belongs to the rules of the
//! stream, and dropping it ends both.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use hap_sample::vars::VarDesc;
use hap_sample::{Context, Data};
use hap_tls::ocsp::{CertId, Status as CertStatus, check_client_response, code, responder};
use hap_tls::x509::Certificate;
use tokio::sync::Notify;
use tokio::task::{AbortHandle, spawn_local};

use super::unix_time;
use crate::httpclient::{Client, Event, Exchange};
use crate::runtime::{Shared, current_thread};

/// What the variables are set to: the status of the certificate and why it is
/// not known (`ocsp_check_error`).
pub(crate) type Verdict = (&'static str, u32);

/// A request on its way.
pub(crate) struct ClientCheck {
    found: Arc<Mutex<Option<Verdict>>>,
    wake: Arc<Notify>,
    task: AbortHandle,
}

impl std::fmt::Debug for ClientCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ClientCheck")
    }
}

impl Drop for ClientCheck {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl ClientCheck {
    pub(crate) fn poll(&self) -> Option<Verdict> {
        *self.found.lock().unwrap_or_else(|held| held.into_inner())
    }

    /// Told when [`ClientCheck::poll`] has an answer.
    pub(crate) fn wake(&self) -> Arc<Notify> {
        self.wake.clone()
    }
}

/// What the rule does next.
pub(crate) enum Start {
    Done(Verdict),
    Wait(Box<ClientCheck>),
}

/// Looks at the certificate of the client's connection and asks for it,
/// within `timeout http-request` of the backend at `backend`.
pub(crate) fn start(shared: &Arc<Shared>, context: &dyn Context, backend: usize) -> Start {
    let Some(tls) = context.tls() else {
        return Start::Done(("good", 0));
    };
    let Some(certificate) = tls.peer.clone() else {
        return Start::Done(("inapplicable", 0));
    };
    let bufsize = shared.global.tls.store.options.buffer_size;
    let Some(uri) = responder(&certificate).filter(|uri| uri.len() < bufsize) else {
        return Start::Done(("inapplicable", 0));
    };
    let store = &shared.global.tls.store;
    let Some(issuer) = store.issuer_of(&certificate) else {
        return Start::Done(("unknown", code::NO_ISSUER));
    };
    let id = CertId::of(&certificate, &issuer);
    let timeout = shared.proxies[backend].timeouts.http_request;
    let mut request = super::request::to(&uri, &id.encode());
    request.server_timeout = timeout;
    let client = shared
        .internal_proxies
        .clone()
        .nth(2)
        .map(|at| Client::new(at, &shared.proxies[at]));
    let Some(exchange) =
        client.and_then(|client| client.start(shared, current_thread(), request).ok())
    else {
        return Start::Done(("unknown", code::VERIFY_FAILED));
    };
    let found = Arc::new(Mutex::new(None));
    let wake = Arc::new(Notify::new());
    let (to, told) = (found.clone(), wake.clone());
    let task = spawn_local(async move {
        let asked = ask(exchange, issuer, id);
        let verdict = if timeout == 0 {
            asked.await
        } else {
            let time = Duration::from_millis(timeout.into());
            let late = ("unknown", code::TIMEOUT);
            crate::runtime::timer::timeout(time, asked)
                .await
                .unwrap_or(late)
        };
        *to.lock().unwrap_or_else(|held| held.into_inner()) = Some(verdict);
        told.notify_one();
    });
    Start::Wait(Box::new(ClientCheck {
        found,
        wake,
        task: task.abort_handle(),
    }))
}

/// `ssl_ocsp_check_ocsp_response()`
async fn ask(mut exchange: Exchange, issuer: Certificate, id: CertId) -> Verdict {
    let none = ("unknown", code::NO_RESPONSE);
    let mut typed = false;
    let mut body = Vec::new();
    while let Some(event) = exchange.next().await {
        match event {
            Event::Head(head) => {
                if head.status != 200 {
                    super::take_rest(&mut exchange).await;
                    return none;
                }
                typed = super::is_response(&head.headers);
            }
            Event::Body { data, last: true } if body.is_empty() => body = data,
            Event::Body { .. } => std::future::pending().await,
        }
    }
    if !typed {
        return none;
    }
    let mut status = None;
    let checked = check_client_response(&body, &issuer, &id, unix_time(), &mut status);
    let status = match status {
        Some(CertStatus::Good) => "good",
        Some(CertStatus::Revoked) => "revoked",
        _ => "unknown",
    };
    (status, checked.err().unwrap_or(0))
}

/// Puts what was found into the variables of the rule.
pub(crate) fn set_variables(
    context: &mut dyn Context,
    status_var: &[u8],
    reason_var: Option<&[u8]>,
    (status, reason): Verdict,
) {
    let mut set = |name: &[u8], data: &Data| {
        if let Ok(desc) = VarDesc::parse(name) {
            context.with_vars(&mut |scopes, limits| {
                scopes.set(&desc, Some(data), 0, limits);
            });
        }
    };
    set(status_var, &Data::Str(status.as_bytes().to_vec()));
    if let Some(name) = reason_var {
        set(name, &Data::Sint(reason.into()));
    }
}
