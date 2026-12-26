//! The form which changes servers.
//! C: stats-html.c: stats_process_http_post()

use std::sync::Arc;

use hap_config::proxy::Caps;
use hap_config::proxy::stats::StatsPage;
use hap_core::encode::url_decode;

use super::view::Status;
use crate::checks;
use crate::runtime::{Shared, Status as ProxyStatus};
use crate::server::state::{Change, Operational};

/// The longest parameter, with its end (`LINESIZE`).
const LINE_SIZE: usize = 2048;

/// What a form asks of the servers it names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    Ready,
    Drain,
    Maint,
    Shutdown,
    DisableHealth,
    EnableHealth,
    ForceUp,
    ForceNolb,
    ForceDown,
    DisableAgent,
    EnableAgent,
    ForceAgentUp,
    ForceAgentDown,
    /// The older `disable`, `enable`, `stop` and `start`.
    Disable,
    Enable,
    Stop,
    Start,
}

impl Action {
    fn named(name: &[u8]) -> Option<Action> {
        Some(match name {
            b"ready" => Action::Ready,
            b"drain" => Action::Drain,
            b"maint" => Action::Maint,
            b"shutdown" => Action::Shutdown,
            b"dhlth" => Action::DisableHealth,
            b"ehlth" => Action::EnableHealth,
            b"hrunn" => Action::ForceUp,
            b"hnolb" => Action::ForceNolb,
            b"hdown" => Action::ForceDown,
            b"dagent" => Action::DisableAgent,
            b"eagent" => Action::EnableAgent,
            b"arunn" => Action::ForceAgentUp,
            b"adown" => Action::ForceAgentDown,
            b"disable" => Action::Disable,
            b"enable" => Action::Enable,
            b"stop" => Action::Stop,
            b"start" => Action::Start,
            _ => return None,
        })
    }
}

/// What a form has named so far.
#[derive(Default)]
struct Chosen {
    backend: Option<usize>,
    action: Option<Action>,
    total: usize,
    altered: usize,
}

/// Whether the page at `owner` may show and change the proxy at `at`
/// (`stats_proxy_in_scope`).
pub(super) fn in_scope(shared: &Shared, page: &StatsPage, owner: usize, at: usize) -> bool {
    let name = &shared.proxies[at].name;
    page.scope.is_empty()
        || page
            .scope
            .iter()
            .any(|s| s == name || (s == b"." && at == owner))
}

/// The parameters of the form's body from the last to the first, as C reads
/// them: split on every `&` but one which the body starts with.
fn parameters(body: &[u8]) -> Vec<&[u8]> {
    if body.is_empty() {
        return Vec::new();
    }
    let mut parameters = Vec::new();
    let mut end = body.len();
    for at in (1..body.len()).rev() {
        if body[at] == b'&' {
            parameters.push(&body[at + 1..end]);
            end = at;
        }
    }
    parameters.push(&body[..end]);
    parameters
}

/// Does what the form says and returns what the page is to say of it.
pub(super) fn apply(shared: &Arc<Shared>, page: &StatsPage, owner: usize, body: &[u8]) -> Status {
    let parameters = parameters(body);
    let mut chosen = Chosen::default();
    // The first server named before the backend and the action were known.
    let mut waiting = None;
    let mut at = 0;
    while at < parameters.len() {
        let parameter = parameters[at];
        if parameter.len() >= LINE_SIZE {
            return Status::Errp;
        }
        let parameter = parameter.split(|&c| c == 0).next().unwrap_or_default();
        let (key, value) = match parameter.iter().position(|&c| c == b'=') {
            Some(equals) => (&parameter[..equals], &parameter[equals + 1..]),
            None => (parameter, &b""[..]),
        };
        // What cannot be decoded ends the reading.
        let (Ok(key), Ok(value)) = (url_decode(key, true), url_decode(value, true)) else {
            break;
        };
        if chosen.backend.is_none() && key == b"b" {
            let found = crate::cli::proxies::find(shared, &value, Caps::BE);
            // With a scope, what is unknown and what is hidden look alike.
            if !page.scope.is_empty() && !found.is_some_and(|b| in_scope(shared, page, owner, b)) {
                return Status::Deny;
            }
            if found.is_none() {
                return Status::Errp;
            }
            chosen.backend = found;
        } else if chosen.action.is_none() && key == b"action" {
            chosen.action = Action::named(&value);
            if chosen.action.is_none() {
                return Status::Errp;
            }
        } else if key == b"s" {
            match (chosen.backend, chosen.action) {
                (Some(backend), Some(action)) => {
                    change(shared, backend, action, &value, &mut chosen);
                }
                _ => waiting = waiting.or(Some(at)),
            }
        }
        match waiting {
            // Both are known now: the servers passed by are taken up again.
            Some(first) if chosen.backend.is_some() && chosen.action.is_some() => {
                at = first;
                waiting = None;
            }
            _ => at += 1,
        }
    }
    match (chosen.total, chosen.altered) {
        (0, _) => Status::None,
        (_, 0) => Status::Errp,
        (total, altered) if total == altered => Status::Done,
        _ => Status::Part,
    }
}

/// Does `action` to the server `name` of `backend`, and counts whether that
/// could be done. What is so already counts for neither.
fn change(shared: &Arc<Shared>, backend: usize, action: Action, name: &[u8], chosen: &mut Chosen) {
    let proxy = &shared.proxies[backend];
    let Some((at, _)) = proxy.servers.live().find(|(_, s)| s.name == name) else {
        chosen.total += 1;
        return;
    };
    let server = (backend, at);
    let run = &shared.states[backend].servers[at];
    let settings = run.settings();
    let web = |changes: &[Change], reason: &str| {
        checks::web_command(shared, server, changes, reason.as_bytes());
    };
    let tracks = proxy.servers[at].tracked.is_some();
    let forced_health = |to| {
        web(&[Change::Health(to)], ", changed from Web interface");
    };
    let done = match action {
        Action::Disable if !settings.forced_maint => {
            web(&[Change::Maint(true)], " ('disable' on stats page)");
            true
        }
        Action::Enable if settings.forced_maint => {
            web(&[Change::Maint(false)], "");
            true
        }
        Action::Stop if !settings.forced_drain => {
            web(&[Change::Drain(true)], " ('stop' on stats page)");
            true
        }
        Action::Start if settings.forced_drain => {
            web(&[Change::Drain(false)], "");
            true
        }
        Action::DisableHealth | Action::EnableHealth => {
            let mut check = run.health.lock();
            if check.configured {
                check.enabled = action == Action::EnableHealth;
            }
            check.configured
        }
        Action::ForceUp if !tracks => {
            forced_health(Operational::Running);
            true
        }
        Action::ForceNolb if !tracks => {
            forced_health(Operational::Stopping);
            true
        }
        Action::ForceDown if !tracks => {
            forced_health(Operational::Stopped);
            true
        }
        Action::Ready => {
            web(&[Change::Drain(false), Change::Maint(false)], "");
            true
        }
        Action::Drain => {
            web(&[Change::Drain(true), Change::Maint(false)], "");
            true
        }
        Action::Maint => {
            web(&[Change::Maint(true), Change::Drain(false)], "");
            true
        }
        Action::Shutdown => {
            let running =
                !proxy.disabled && shared.states[backend].status() != ProxyStatus::Stopped;
            if running {
                crate::server::state::shut_down_streams(proxy, &shared.states[backend], at);
            }
            running
        }
        Action::DisableAgent | Action::EnableAgent => {
            let mut agent = run.agent.lock();
            if agent.configured {
                agent.enabled = action == Action::EnableAgent;
            }
            agent.configured
        }
        Action::ForceAgentUp | Action::ForceAgentDown => {
            let enabled = run.agent.lock().enabled;
            if enabled {
                let up = action == Action::ForceAgentUp;
                checks::force_agent(shared, server, up, b", changed from Web interface");
            }
            enabled
        }
        _ => return,
    };
    if done {
        chosen.total += 1;
        chosen.altered += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parameters_are_read_from_the_end() {
        assert_eq!(parameters(b""), Vec::<&[u8]>::new());
        assert_eq!(parameters(b"s=a&b=x"), [&b"b=x"[..], b"s=a"]);
        assert_eq!(parameters(b"&b=x&"), [&b""[..], b"&b=x"]);
        assert_eq!(parameters(b"&b"), [&b"&b"[..]]);
    }
}
