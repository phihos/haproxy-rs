//! The request analysers, in order, then the server connection.
//! C: http_ana.c: http_wait_for_request, http_process_req_common,
//! stream.c: process_switching_rules

use std::sync::atomic::Ordering;

use hap_config::proxy::http_rules::Reply;
use hap_config::proxy::{Caps, Mode, Proxy, Target};
use hap_http::message::{LineFlags, NameMatch};
use hap_http::method::Method;
use hap_sample::Direction;
use hap_sample::{Context, opt};

use super::client::Client;
use super::transfer::{self, Local};
use super::{Outcome, Stream};
use crate::http_rules::{self, Verdict};

/// How request processing ends before there is a server.
enum Intercept<'a> {
    /// The response of a `return` or `deny` rule.
    Reply(&'a Reply, [u8; 2]),
    /// A default error message.
    Error(u16, [u8; 2]),
}

pub(super) async fn run<C: Client>(stream: &mut Stream<'_>, client: &mut C) -> Outcome {
    let shared = stream.shared.clone();
    let frontend = &shared.proxies[stream.session.frontend];

    // filters start (FE): filters
    // tcp-request content (FE): tcp-rules
    if let Err(intercept) = wait_request(stream) {
        return answer(stream, client, intercept).await;
    }
    // wait for the body: `option http-buffer-request`
    if let Err(intercept) = http_process(stream, frontend) {
        return answer(stream, client, intercept).await;
    }
    switching(stream, frontend);
    let backend = &shared.proxies[stream.backend];
    shared.states[stream.backend]
        .streams
        .fetch_add(1, Ordering::Relaxed);
    // filters start (BE), tcp-request content (BE): filters, tcp-rules
    if stream.backend != stream.session.frontend
        && let Err(intercept) = http_process(stream, backend)
    {
        return answer(stream, client, intercept).await;
    }
    // tarpit, `use-server`, inner processing (cookies, forwardfor), RDP
    // cookie, stickiness, filter headers: their items
    transfer::run(stream, client).await
}

async fn answer<C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    intercept: Intercept<'_>,
) -> Outcome {
    match intercept {
        Intercept::Reply(reply, termination) => {
            stream.end(&termination);
            transfer::answer(stream, client, Local::Reply(reply)).await
        }
        Intercept::Error(status, termination) => {
            stream.end(&termination);
            transfer::answer(stream, client, Local::Error(status)).await
        }
    }
}

/// The checks on a complete request head (`http_wait_for_request`).
fn wait_request<'a>(stream: &mut Stream<'_>) -> Result<(), Intercept<'a>> {
    let bad = Intercept::Error(400, *b"PR");
    let Some(line) = stream.request.request_line() else {
        return Err(bad);
    };
    let (method, flags) = (line.method, line.flags);
    if method == Method::Trace && !flags.has(LineFlags::BODYLESS) {
        return Err(bad);
    }
    if method == Method::Other && line.name.eq_ignore_ascii_case(b"PRI") {
        return Err(bad);
    }
    // `Expect` does not exist in HTTP/1.0.
    if !flags.has(LineFlags::VER_11) {
        let mut after = None;
        while let Some(mut pos) =
            stream
                .request
                .find_header_matching(NameMatch::Exact(b"expect"), after.as_ref(), true)
        {
            stream.request.remove_header_value(&mut pos);
            after = Some(pos);
        }
    }
    Ok(())
}

/// The `http-request` rules of `proxy`, those of its defaults first
/// (`http_process_req_common`).
fn http_process<'a>(stream: &mut Stream<'_>, proxy: &'a Proxy) -> Result<(), Intercept<'a>> {
    if proxy.mode != Mode::Http {
        return Ok(());
    }
    let defaults = proxy.rules_from.as_deref();
    for rules in defaults
        .map(|d| &d.http_request)
        .into_iter()
        .chain([&proxy.http_request])
    {
        match http_rules::run(rules, Direction::Request, stream) {
            Verdict::Continue => {}
            Verdict::Stop => break,
            Verdict::Deny(reply) => return Err(Intercept::Reply(reply, *b"PR")),
            Verdict::Return(reply) => return Err(Intercept::Reply(reply, *b"LR")),
            Verdict::Failed => return Err(Intercept::Error(500, *b"PR")),
        }
    }
    // `option http-restrict-req-hdr-names`, `Early-Data`, statistics and
    // `redirect` come here.
    Ok(())
}

/// Picks the backend: the first `use_backend` rule that applies, else
/// `default_backend`, else the frontend itself.
fn switching(stream: &mut Stream<'_>, frontend: &Proxy) {
    if !frontend.caps.contains(Caps::FE) {
        return;
    }
    let shared = stream.shared.clone();
    let eligible = |at: usize| !shared.proxies[at].disabled;
    let mut chosen = None;
    for rule in &frontend.switching_rules {
        if let Some(condition) = &rule.condition
            && condition.holds(opt::DIR_REQ | opt::FINAL, stream as &mut dyn Context) != Some(true)
        {
            continue;
        }
        chosen = match &rule.target {
            Target::Proxy(at) => Some(*at),
            Target::Dynamic(format) => {
                let size = shared.global.tune.bufsize as usize;
                let name = format.render(stream, size);
                shared
                    .proxies
                    .iter()
                    .position(|p| p.name == name && p.caps.contains(Caps::BE))
            }
            Target::Name(_) => None,
        };
        // A disabled backend does not stop the search.
        if chosen.is_some_and(|at| !eligible(at)) {
            chosen = None;
            continue;
        }
        break;
    }
    let default = match frontend.default_backend {
        Some(Target::Proxy(at)) if eligible(at) => Some(at),
        _ => None,
    };
    if let Some(at) = chosen.or(default) {
        stream.backend = at;
    }
}
