//! What the formats of a proxy wait for, which decides when a stream is
//! logged. C: log.c: lf_expr_postcheck (`px->to_log`), the `lw` column of
//! `logformat_alias_list`

use hap_config::proxy::http_rules::{Action, Body, HttpRule, RedirectText, VarValue};
use hap_config::proxy::misc::CaptureHeader;
use hap_config::proxy::{Proxy, ServerTarget, Target};
use hap_config::sections::log_profile::LogProfile;
use hap_sample::logformat::{Field, LogFormat, Node};
use hap_sample::place::use_;
use std::sync::Arc;

bitflags::bitflags! {
    /// `LW_*`, as far as it changes the moment of the log.
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
    pub(crate) struct Needs: u16 {
        const INIT = 1;
        const REQ = 1 << 1;
        const RESP = 1 << 2;
        const BYTES = 1 << 3;
        const REQHDR = 1 << 4;
        const RSPHDR = 1 << 5;
        /// Addresses, the transport and the server, which nothing clears.
        const OTHER = 1 << 6;
        /// The transport (`LW_XPRT`): the frontend's connections are marked
        /// for it (`CO_FL_XPRT_TRACKED`).
        const XPRT = 1 << 7;
    }
}

fn field(field: Field) -> Needs {
    use Field::*;
    match field {
        BytesDown | UniqueId | ActiveTime | ConnectTime | HandshakeTime | IdleTime
        | RequestEndTime | ResponseTime | RequestTime | DataTime | TotalTime | UserTime
        | QueueTime | BytesUp | ActiveConns | BackendConns | BackendQueue | FrontendConns
        | Retries | ServerConns | ServerQueue | TermState => Needs::BYTES,
        Status => Needs::RESP,
        ClientCookie | RequestCaptures | RequestCaptureList => Needs::REQHDR,
        ServerCookie | ResponseCaptures | ResponseCaptureList => Needs::RSPHDR,
        Method | Path | PathOnly | Query | Uri | Version | Request | RequestCount => Needs::REQ,
        ClientIp | ClientPort | FrontendIp | FrontendPort | SslCipher | SslVersion => {
            Needs::OTHER | Needs::XPRT
        }
        BackendIp | BackendPort | Server | ServerIp | ServerPort => Needs::OTHER,
        Options | Origin | Hostname | DateUtc | DateLocal | Timestamp | Backend | Frontend
        | FrontendTransport | LogCount | Milliseconds | Pid | Date | RequestDate
        | RequestDateUtc | RequestDateLocal | TermStateCookie => Needs::INIT,
    }
}

fn format(format: &LogFormat) -> Needs {
    let mut needs = Needs::INIT;
    for node in &format.nodes {
        match node {
            Node::Text(_) | Node::Separator => {}
            Node::Alias(alias, _) => needs |= field(alias.field),
            Node::Expr(expr, _) => {
                let used = expr.fetch.use_bits;
                needs |= Needs::OTHER | Needs::XPRT;
                if used & use_::HTTP_ANY != 0 {
                    needs |= Needs::REQ;
                }
                if used & (use_::HRSHP | use_::HRSHV | use_::HRSBO) != 0 {
                    needs |= Needs::RESP;
                }
                if used & (use_::HRSBO | use_::RQFIN | use_::RSFIN | use_::TXFIN | use_::SSFIN) != 0
                {
                    needs |= Needs::BYTES;
                }
            }
        }
    }
    needs
}

/// The log-formats of the rules of `section`.
fn rules(section: &Proxy) -> impl Iterator<Item = &HttpRule> {
    let tcp = &section.tcp;
    let lists = [
        &section.http_request,
        &section.http_response,
        &section.http_after_response,
        &section.redirects,
        &tcp.quic_initial,
        &tcp.connection,
        &tcp.session,
        &tcp.content,
        &tcp.response,
    ];
    lists.into_iter().flatten()
}

fn each_format(section: &Proxy, see: &mut dyn FnMut(&LogFormat)) {
    for rule in rules(section) {
        match &rule.action {
            Action::SetHeader { value, .. }
            | Action::AddHeader { value, .. }
            | Action::ReplaceHeader { value, .. }
            | Action::ReplaceLine { value, .. }
            | Action::SetLine { value, .. }
            | Action::EarlyHint { value, .. }
            | Action::SetMethod(value)
            | Action::SetVar {
                value: VarValue::Format(value),
                ..
            } => see(value),
            Action::UpdateMap { key, value, .. } => {
                see(key);
                value.iter().for_each(|value| see(value));
            }
            Action::Deny(reply) | Action::Return(reply) | Action::Tarpit(reply) => {
                reply.headers.iter().for_each(|(_, value)| see(value));
                if let Body::Format(body) = &reply.body {
                    see(body);
                }
            }
            Action::Redirect(redirect) => {
                for text in [&redirect.destination, &redirect.cookie] {
                    if let Some(RedirectText::Format(text)) = text {
                        see(text);
                    }
                }
            }
            _ => {}
        }
    }
    for rule in &section.switching_rules {
        if let Target::Dynamic(name) = &rule.target {
            see(name);
        }
    }
    for rule in &section.server_rules {
        if let ServerTarget::Dynamic(name) = &rule.target {
            see(name);
        }
    }
}

/// What the sample expressions of a proxy tell.
#[derive(Default)]
struct Evaluated {
    /// A format has one.
    any: bool,
    /// An expression or a condition reads HTTP.
    http: bool,
}

impl Evaluated {
    fn see(&mut self, format: &LogFormat) {
        for node in &format.nodes {
            if let Node::Expr(expr, _) = node {
                self.any = true;
                self.http |= expr.fetch.use_bits & use_::HTTP_ANY != 0;
            }
        }
    }

    fn conditions(&mut self, section: &Proxy) {
        let tcp = &section.tcp;
        let lists = [
            &section.http_request,
            &section.http_response,
            &section.http_after_response,
            &section.redirects,
            &tcp.content,
            &tcp.response,
        ];
        let conditions = lists
            .into_iter()
            .flatten()
            .filter_map(|rule| rule.condition.as_ref())
            .chain(
                section
                    .switching_rules
                    .iter()
                    .filter_map(|r| r.condition.as_ref()),
            )
            .chain(section.server_rules.iter().map(|r| &r.condition));
        self.http |= conditions
            .into_iter()
            .any(|c| c.use_bits & use_::HTTP_ANY != 0);
    }
}

/// What a frontend waits for before it logs, and [`Proxy::log_steps`] with the
/// formats taken into account.
pub(super) fn of(proxy: &Proxy, profiles: &[Arc<LogProfile>]) -> (Needs, Option<u64>, bool) {
    let logging = &proxy.logging;
    let lines = [
        &logging.format,
        &logging.structured,
        &logging.unique_id,
        &logging.error,
    ];
    let mut evaluated = Evaluated::default();
    let mut needs = lines
        .into_iter()
        .filter_map(|l| l.as_ref()?.compiled.as_deref())
        .fold(Needs::INIT, |all, l| {
            evaluated.see(l);
            all | format(l)
        });
    // The formats written elsewhere in the proxy count too, and those of its
    // `defaults` section (`lf_expr_postcheck`).
    for section in proxy.rules_from.as_deref().into_iter().chain([proxy]) {
        each_format(section, &mut |l| {
            evaluated.see(l);
            needs |= format(l);
        });
        evaluated.conditions(section);
    }
    // So do those of the profiles its `do-log` rules name. Those of the
    // profiles of its `log` lines are checked when the proxy is complete, and
    // add nothing.
    let of_rules = proxy.rules_from.as_deref().into_iter().chain([proxy]);
    let of_rules = of_rules.flat_map(rules).filter_map(|r| match &r.action {
        Action::DoLog { profile, .. } => profile.as_deref(),
        _ => None,
    });
    for name in of_rules {
        let Some(profile) = profiles.iter().find(|p| p.name == name) else {
            continue;
        };
        let formats = profile.steps.values();
        for l in formats.flat_map(|s| s.format.iter().chain(&s.structured)) {
            evaluated.see(l);
            needs |= format(l);
        }
    }
    // Once a proxy handles HTTP for anything, each sample expression of its
    // formats waits for the request (`px->http_needed`), and so
    // `capture.req.*` work.
    if evaluated.any && evaluated.http {
        needs |= Needs::REQ;
    }
    let written = needs;
    let inherited = proxy.rules_from.iter().flat_map(|d| &d.http_request);
    let captured_by_rule = inherited
        .chain(&proxy.http_request)
        .any(|r| matches!(r.action, Action::Capture { .. }));
    // Slots that `declare capture` adds wait for nothing.
    let header = |slots: &[CaptureHeader]| slots.iter().any(|s| !s.name.is_empty());
    if proxy.captures.cookie.is_some() || captured_by_rule || header(&proxy.captures.request) {
        needs |= Needs::REQHDR;
    }
    if header(&proxy.captures.response) {
        needs |= Needs::RSPHDR;
    }
    // A `log-steps` line, also one of `defaults`, waits for everything (C:
    // `to_log` has every bit). What one of `defaults` alone says lacks the
    // captures' bits.
    // What `defaults` lacks a format gives back too: `%hr` the request
    // headers' bit and `%hs` the response's; the cookie's only a capture.
    let restored = proxy.captures.cookie.is_some()
        && (written.contains(Needs::REQHDR) || !proxy.captures.request.is_empty())
        && (written.contains(Needs::RSPHDR) || !proxy.captures.response.is_empty())
        && !proxy
            .options
            .on
            .contains(hap_config::proxy::options::Flags::LOGASAP);
    let steps = proxy
        .log_steps()
        .or_else(|| logging.steps.filter(|_| restored).map(|s| s.named));
    if logging.steps.is_some() {
        needs |= Needs::REQ | Needs::RESP | Needs::BYTES | Needs::OTHER | Needs::XPRT;
    }
    if steps.is_some() {
        needs |= Needs::REQHDR | Needs::RSPHDR;
    }
    // `option logasap` does not wait for the end.
    if proxy
        .options
        .on
        .contains(hap_config::proxy::options::Flags::LOGASAP)
    {
        needs -= Needs::BYTES;
    }
    let transaction = proxy.mode == hap_config::proxy::Mode::Http || evaluated.http;
    (needs, steps, transaction)
}
