//! One renewal, step by step, with C's retries.
//! C: acme.c: acme_process()

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use hap_core::base64::encode_url;
use hap_sample::pattern::Parser;
use hap_tls::jose::SigningKey;
use hap_tls::store::Parts;

use super::dns::Pending;
use super::fits::fits;
use super::messages::{Response, problem, refused, starts, string, value};
use super::progress::{Progress, Readiness, Section};
use super::{NOTICE, Running, jws, log};
use crate::cli::acme_store;
use crate::httpclient::{Body, Client, Event, Request};
use crate::runtime::{Shared, current_thread};
use crate::trace::acme as trace;

/// `ACME_RETRY`: how often a step is tried.
const RETRIES: i32 = 5;

/// What the server is waited for after the challenges and the request for
/// the certificate, unless it says.
const PAUSE: i32 = 5;

/// What the two buffers of an answer keep for themselves besides its headers.
const HEAD_OVERHEAD: usize = 153;

#[derive(Clone, Copy, Debug)]
pub(super) enum State {
    Resources,
    NewNonce,
    CheckAccount,
    NewAccount,
    NewOrder,
    Authorization,
    InitialCheck,
    CliWait,
    InitialDelay,
    RetryDelay,
    Lookup,
    Challenge,
    CheckChallenge,
    Finalize,
    CheckOrder,
    Certificate,
}

/// How a step ends.
pub(super) enum Step {
    /// On to the next, or to the same for the next authorization.
    Next(State),
    /// Again, after a while.
    Retry(Vec<u8>),
    /// No further, and why.
    Abort(Vec<u8>),
    /// Done, or given up without a word.
    End,
}

#[derive(Debug, Default)]
pub(super) struct Authorization {
    url: Vec<u8>,
    pub challenge: Vec<u8>,
    /// For `dns-01`, what the record holds.
    pub token: Option<Vec<u8>>,
    validated: bool,
}

pub(super) struct Task {
    running: Running,
    pub(super) section: Arc<Section>,
    pub(super) account: SigningKey,
    /// The certificate as it is to be, with the new key.
    parts: Parts,
    request: Vec<u8>,
    domains: Vec<Vec<u8>>,
    ips: Vec<Vec<u8>>,

    new_nonce: Vec<u8>,
    new_account: Vec<u8>,
    new_order: Vec<u8>,
    nonce: Option<Vec<u8>>,
    pub(super) kid: Option<Vec<u8>>,
    order: Option<Vec<u8>>,
    /// The newest first, as C chains them.
    pub(super) authorizations: Vec<Authorization>,
    /// The one being worked on.
    pub(super) at: usize,
    /// Their readiness, which others see and change.
    pub(super) progress: Arc<Progress>,
    pub(super) pending: Arc<Pending>,
    /// When the lookups that `dns-timeout` bounds began, in seconds.
    pub(super) first_lookup: Option<u32>,
    finalize: Vec<u8>,
    certificate: Option<Vec<u8>>,
    retry_after: i32,
    /// The state being run, for the traces.
    state: State,
}

/// The stream of an answer which does not fit reads nothing more.
/// C: `httpclient_applet_io_handler()`
async fn unread(shared: &Shared) {
    shared.jobs.fetch_add(1, Ordering::AcqRel);
    std::future::pending::<()>().await;
}

/// Seconds as C makes a timer of them: what does not fit is now.
pub(super) fn pause(seconds: i32) -> Duration {
    let millis = (seconds as u32).wrapping_mul(1000) as i32;
    Duration::from_millis(u64::try_from(millis).unwrap_or(0))
}

impl Task {
    pub fn new(
        running: Running,
        progress: Arc<Progress>,
        account: SigningKey,
        parts: Parts,
        request: Vec<u8>,
        domains: Vec<Vec<u8>>,
        ips: Vec<Vec<u8>>,
    ) -> Task {
        Task {
            running,
            section: progress.section.clone(),
            progress,
            pending: Arc::default(),
            first_lookup: None,
            account,
            parts,
            request,
            domains,
            ips,
            new_nonce: Vec::new(),
            new_account: Vec::new(),
            new_order: Vec::new(),
            nonce: None,
            kid: None,
            order: None,
            authorizations: Vec::new(),
            at: 0,
            finalize: Vec::new(),
            certificate: None,
            retry_after: 0,
            state: State::Resources,
        }
    }

    pub async fn run(mut self, shared: Arc<Shared>) {
        let mut state = State::Resources;
        let mut retries = RETRIES;
        loop {
            trace::handled(&shared, self.traced(state, false));
            let step = self.step(&shared, state).await;
            // C goes through a second state once a name has been looked up.
            let ready = match state {
                State::InitialCheck => Some("ACME_INITIAL_RSLV_READY"),
                State::Lookup => Some("ACME_RSLV_READY"),
                _ => None,
            };
            if let Some(ready) = ready {
                let task = self.traced(state, false);
                trace::handled(
                    &shared,
                    trace::Task {
                        state: ready,
                        ..task
                    },
                );
            }
            match step {
                Step::Next(next) => {
                    state = next;
                    retries = RETRIES;
                    if self.retry_after != 0 {
                        crate::runtime::timer::sleep(pause(std::mem::take(&mut self.retry_after)))
                            .await;
                    }
                }
                Step::Retry(why) => {
                    retries -= 1;
                    let tried = RETRIES - retries;
                    if retries <= 0 {
                        let end = format!(" Aborting. ({tried}/{RETRIES})");
                        self.say(&shared, &why, end.as_bytes());
                        break;
                    }
                    let delay = match self.retry_after {
                        // Without a `Retry-After`, three times as long each.
                        ..=0 => 3_i32.pow(tried.unsigned_abs()),
                        given => {
                            self.retry_after = 0;
                            given
                        }
                    };
                    let end = format!(", retrying in {delay}s ({tried}/{RETRIES} retries)...");
                    self.say(&shared, &why, end.as_bytes());
                    crate::runtime::timer::sleep(pause(delay)).await;
                }
                Step::Abort(why) => {
                    self.say(&shared, &why, b" Aborting.");
                    break;
                }
                Step::End => break,
            }
        }
        self.forget_tokens(&shared);
    }

    /// What the traces say of the task in `state`.
    pub(super) fn traced(&self, state: State, answered: bool) -> trace::Task {
        let state = match state {
            State::Resources => "ACME_RESOURCES",
            State::NewNonce => "ACME_NEWNONCE",
            State::CheckAccount => "ACME_CHKACCOUNT",
            State::NewAccount => "ACME_NEWACCOUNT",
            State::NewOrder => "ACME_NEWORDER",
            State::Authorization => "ACME_AUTH",
            State::InitialCheck => "ACME_INITIAL_RSLV_TRIGGER",
            State::CliWait => "ACME_CLI_WAIT",
            State::InitialDelay => "ACME_INITIAL_DELAY",
            State::RetryDelay => "ACME_RSLV_RETRY_DELAY",
            State::Lookup => "ACME_RSLV_TRIGGER",
            State::Challenge => "ACME_CHALLENGE",
            State::CheckChallenge => "ACME_CHKCHALLENGE",
            State::Finalize => "ACME_FINALIZE",
            State::CheckOrder => "ACME_CHKORDER",
            State::Certificate => "ACME_CERTIFICATE",
        };
        trace::Task {
            // The task's own while it runs.
            id: Arc::as_ptr(&self.progress).addr(),
            answered,
            state,
        }
    }

    /// The certificate's.
    pub(super) fn name(&self) -> &[u8] {
        &self.running.name
    }

    fn say(&self, shared: &Shared, why: &[u8], end: &[u8]) {
        let name = &self.running.name;
        log(shared, NOTICE, &[b"acme: ", name, b": ", why, end]);
    }

    fn forget_tokens(&self, shared: &Shared) {
        let Some(map) = &self.section.config.map else {
            return;
        };
        let Some(file) = shared.pattern_file(map) else {
            return;
        };
        for token in self.authorizations.iter().filter_map(|a| a.token.as_ref()) {
            file.delete_key(token);
        }
    }

    pub(super) fn add_token(&self, shared: &Shared, token: &[u8]) -> Result<(), Vec<u8>> {
        let Some(map) = &self.section.config.map else {
            return Ok(());
        };
        let thumbprint = self.account.thumbprint();
        let added = match shared.pattern_file(map) {
            None => Err([b"Unknown map identifier '", &map[..], b"'.\n"].concat()),
            Some(file) => {
                let resolve = |_: &[u8]| -> Option<Ipv4Addr> { None };
                let parser = Parser {
                    bufsize: shared.global.tune.bufsize as usize,
                    resolve: &resolve,
                };
                file.add(token, Some(thumbprint.as_bytes()), parser)
                    .map(drop)
            }
        };
        added.map_err(|why| {
            [
                b"couldn't add the token to the '",
                &map[..],
                b"' map: ",
                &why,
            ]
            .concat()
        })
    }

    /// Sends a request and collects the answer. `None` if it cannot be made.
    async fn exchange(
        &self,
        shared: &Arc<Shared>,
        method: &[u8],
        url: &[u8],
        message: Option<Vec<u8>>,
    ) -> Option<Response> {
        let at = shared.internal_proxies.clone().nth(3)?;
        let client = Client::new(at, &shared.proxies[at]);
        let mut request = Request::new(method, url);
        if let Some(message) = message {
            if !fits(url, &message, shared.message_capacity()) {
                return None;
            }
            let header = (b"Content-Type".to_vec(), b"application/jose+json".to_vec());
            request.headers.push(header);
            // C sends it chunked.
            let (body, pieces) = tokio::sync::mpsc::channel(1);
            let _ = body.try_send(message);
            request.body = Body::Pieces(pieces);
        }
        let mut exchange = client.start(shared, current_thread(), request).ok()?;
        let limit = shared.global.tune.bufsize as usize;
        let mut response = Response::default();
        // What a stream of C has room for: the buffer the body is collected
        // in, which nothing empties, and the one behind it, less what the head
        // of the answer and their own bookkeeping take.
        let mut room = 2 * limit;
        let mut received = 0;
        while let Some(event) = exchange.next().await {
            match event {
                Event::Head(head) => {
                    response.status = head.status;
                    response.headers = head.headers;
                    let fields = response.headers.iter();
                    let head_size: usize = fields.map(|(n, v)| n.len() + v.len() + 8).sum();
                    room = room.saturating_sub(HEAD_OVERHEAD + head_size);
                    // As below, where nothing follows.
                    let length = response.header(b"content-length");
                    if method == b"HEAD" || length == Some(b"0") {
                        break;
                    }
                    let length = length.and_then(|l| std::str::from_utf8(l).ok()?.parse().ok());
                    if length.is_some_and(|l: usize| l > room) {
                        unread(shared).await;
                    }
                }
                Event::Body { data, last } => {
                    received += data.len();
                    if received > room {
                        unread(shared).await;
                    }
                    let kept = data.len().min(limit - response.body.len());
                    response.body.extend_from_slice(&data[..kept]);
                    // Waiting for more would let the request be logged before
                    // anything is done about its answer.
                    if last {
                        break;
                    }
                }
            }
        }
        trace::handled(shared, self.traced(self.state, true));
        Some(response)
    }

    /// The headers every answer but those of the first two steps is read for.
    fn note(&mut self, response: &Response) {
        if let Some(nonce) = response.header(b"replay-nonce") {
            self.nonce = Some(nonce.to_vec());
        }
        if let Some(seconds) = response.retry_after() {
            self.retry_after = seconds;
        }
    }

    fn signed(&self, url: &[u8], payload: &[u8], size: usize) -> Result<Vec<u8>, &'static str> {
        jws::signed(
            &self.account,
            self.kid.as_deref(),
            self.nonce.as_deref(),
            url,
            payload,
            size,
        )
    }

    /// Signs `payload` for `url` and posts it. `None` if that cannot be done.
    /// `signed` names the trace line which shows the request signed.
    async fn post(
        &self,
        shared: &Arc<Shared>,
        url: &[u8],
        payload: &[u8],
        signed: Option<(&'static str, &'static str)>,
    ) -> Option<Response> {
        let size = shared.global.tune.bufsize as usize;
        let message = self.signed(url, payload, size).ok()?;
        if let Some((at, said)) = signed {
            self.sends(shared, at, said, url, &message);
        }
        self.exchange(shared, b"POST", url, Some(message)).await
    }

    /// `TRACE_DATA()` of a request.
    fn sends(
        &self,
        shared: &Shared,
        at: &'static str,
        message: &'static str,
        url: &[u8],
        body: &[u8],
    ) {
        let data = trace::Data {
            at,
            message,
            url: Some(url),
            body,
        };
        trace::data(shared, self.traced(self.state, false), data);
    }

    /// `TRACE_DATA()` of an answer, which the function of C which reads it
    /// names.
    fn answers(&self, shared: &Shared, at: &'static str, function: &'static str, body: &[u8]) {
        let data = trace::Data {
            at,
            message: function,
            url: None,
            body,
        };
        trace::data(shared, self.traced(self.state, true), data);
    }

    /// Asks for what is at `url` (POST-as-GET).
    async fn fetch(&self, shared: &Arc<Shared>, url: &[u8]) -> Result<Response, Step> {
        let size = shared.global.tune.bufsize as usize;
        let message = self.signed(url, b"", size).map_err(|why| {
            let said = format!("couldn't generate the JWS token: {why}");
            Step::Retry(said.into_bytes())
        })?;
        trace::asked(shared, self.traced(self.state, false), url);
        self.sends(shared, "src/acme.c:1982", "POST-as-GET enc", url, &message);
        let response = self.exchange(shared, b"POST", url, Some(message)).await;
        response.ok_or_else(|| Step::Retry(b"couldn't generate the http request".to_vec()))
    }

    async fn step(&mut self, shared: &Arc<Shared>, state: State) -> Step {
        self.state = state;
        let done = match state {
            State::Resources => self.resources(shared).await,
            State::NewNonce => self.first_nonce(shared).await,
            State::CheckAccount => self.account(shared, false).await,
            State::NewAccount => self.account(shared, true).await,
            State::NewOrder => self.new_order(shared).await,
            State::Authorization => self.authorization(shared).await,
            State::InitialCheck => self.initial_check(shared).await,
            State::CliWait => self.cli_wait().await,
            State::InitialDelay => self.initial_delay(shared).await,
            State::RetryDelay => self.retry_delay(shared).await,
            State::Lookup => self.resolve(shared).await,
            State::Challenge => self.challenge(shared).await,
            State::CheckChallenge => self.check_challenge(shared).await,
            State::Finalize => self.finalize(shared).await,
            State::CheckOrder => self.check_order(shared).await,
            State::Certificate => self.certificate(shared).await,
        };
        done.unwrap_or_else(|step| step)
    }

    async fn resources(&mut self, shared: &Arc<Shared>) -> Result<Step, Step> {
        let directory = self.section.config.directory.clone().unwrap_or_default();
        let response = self.exchange(shared, b"GET", &directory, None).await;
        let response = response.ok_or_else(|| Step::Retry(Vec::new()))?;
        self.answers(shared, "src/acme.c:2647", "acme_directory", &response.body);
        let size = shared.global.tune.bufsize as usize;
        if response.status != 200 {
            let said = format!(
                "invalid HTTP status code {} when getting directory URL",
                response.status
            );
            return Err(Step::Retry(said.into_bytes()));
        }
        let url = |name: &str| {
            let found = string(&response.body, &format!("$.{name}"), size);
            found.filter(|u| !u.is_empty()).ok_or_else(|| {
                let said = format!("couldn't get {name} URL from the directory URL");
                Step::Retry(said.into_bytes())
            })
        };
        self.new_nonce = url("newNonce")?;
        self.new_account = url("newAccount")?;
        self.new_order = url("newOrder")?;
        Ok(Step::Next(State::NewNonce))
    }

    async fn first_nonce(&mut self, shared: &Arc<Shared>) -> Result<Step, Step> {
        let response = self
            .exchange(shared, b"HEAD", &self.new_nonce, None)
            .await
            .ok_or_else(|| Step::Retry(Vec::new()))?;
        self.answers(shared, "src/acme.c:2607", "acme_nonce", &response.body);
        if !response.ok() {
            let said = format!(
                "invalid HTTP status code {} when getting Nonce URL",
                response.status
            );
            return Err(Step::Retry(said.into_bytes()));
        }
        if let Some(nonce) = response.header(b"replay-nonce") {
            self.nonce = Some(nonce.to_vec());
        }
        Ok(Step::Next(State::CheckAccount))
    }

    async fn account(&mut self, shared: &Arc<Shared>, new: bool) -> Result<Step, Step> {
        let shared_section = self.section.clone();
        let section = &shared_section.config;
        let payload = if new {
            let mut payload = b"{".to_vec();
            if let (Some(mac), Some(kid)) = (&section.eab_mac_key, &section.eab_key_id)
                && !mac.is_empty()
            {
                let binding = jws::external_account(
                    &self.account,
                    &self.new_account,
                    section.eab_mac_algorithm,
                    mac,
                    kid,
                );
                payload.extend([b"\"externalAccountBinding\": ", &binding[..], b","].concat());
            }
            if let Some(contact) = &section.contact {
                payload.extend([b"\"contact\": [ \"mailto:", &contact[..], b"\" ],"].concat());
            }
            payload.extend_from_slice(b"\"termsOfServiceAgreed\": true}");
            payload
        } else {
            b"{ \"onlyReturnExisting\": true }".to_vec()
        };
        let at = "src/acme.c:2506";
        self.sends(
            shared,
            at,
            "newAccount Decoded",
            &self.new_account,
            &payload,
        );
        let response = self.post(shared, &self.new_account, &payload, None).await;
        let response = response
            .ok_or_else(|| Step::Retry(b"couldn't generate the newAccount request".to_vec()))?;
        self.note(&response);
        self.answers(
            shared,
            "src/acme.c:2559",
            "acme_res_account",
            &response.body,
        );
        if let Some(account) = response.header(b"location") {
            self.kid = Some(account.to_vec());
        }
        let size = shared.global.tune.bufsize as usize;
        if !response.ok() {
            let kind = string(&response.body, "$.type", size).unwrap_or_default();
            // Then there is one to be made.
            if new || kind != b"urn:ietf:params:acme:error:accountDoesNotExist" {
                return Err(Step::Retry(refused(&response, "Account URL", size)));
            }
        }
        Ok(Step::Next(match (new, &self.kid) {
            (false, None) => State::NewAccount,
            _ => State::NewOrder,
        }))
    }

    async fn new_order(&mut self, shared: &Arc<Shared>) -> Result<Step, Step> {
        let cannot = || Step::Retry(b"couldn't generate the newOrder request".to_vec());
        let mut payload = b"{ \"identifiers\": [ ".to_vec();
        let domains = self.domains.iter().map(|d| (&b"\"dns\",  "[..], d));
        let ips = self.ips.iter().map(|ip| (&b"\"ip\",   "[..], ip));
        for (number, (kind, name)) in domains.chain(ips).enumerate() {
            if number > 0 {
                payload.push(b',');
            }
            let entry = [b"{ \"type\": ", kind, b"\"value\": \"", name, b"\" }"];
            payload.extend(entry.concat());
        }
        payload.extend_from_slice(b" ]");
        if let Some(profile) = &self.section.config.profile {
            payload.extend([b", \"profile\": \"", &profile[..], b"\""].concat());
        }
        payload.extend_from_slice(b" }");
        let at = "src/acme.c:2324";
        self.sends(shared, at, "NewOrder Decode", &self.new_order, &payload);
        let signed = Some(("src/acme.c:2330", "NewOrder JWS    "));
        let response = self.post(shared, &self.new_order, &payload, signed).await;
        let response = response.ok_or_else(cannot)?;
        self.note(&response);
        self.answers(
            shared,
            "src/acme.c:2380",
            "acme_res_neworder",
            &response.body,
        );
        if let Some(order) = response.header(b"location") {
            self.order = Some(order.to_vec());
        }
        let size = shared.global.tune.bufsize as usize;
        if !response.ok() {
            return Err(Step::Retry(refused(&response, "newOrder URL", size)));
        }
        // An order which has a certificate needs no authorization.
        if let Some(url) = string(&response.body, "$.certificate", size) {
            self.certificate = Some(url);
            return Ok(Step::Next(State::Certificate));
        }
        let fail = |why: &str| Step::Retry(why.as_bytes().to_vec());
        if self.order.is_none() {
            return Err(fail("couldn't get an order Location during newOrder"));
        }
        for number in 0.. {
            if number >= 1000 {
                return Err(fail("couldn't loop on authorizations during newOrder"));
            }
            let path = format!("$.authorizations[{number}]");
            let Some(url) = string(&response.body, &path, size) else {
                break;
            };
            let authorization = Authorization {
                url,
                ..Authorization::default()
            };
            self.authorizations.insert(0, authorization);
            let readiness = Readiness::default();
            self.progress.state.lock().list.insert(0, readiness);
            self.at = 0;
        }
        if self.authorizations.is_empty() {
            return Err(fail("no authorizations found in newOrder response"));
        }
        self.finalize = string(&response.body, "$.finalize", size)
            .filter(|url| !url.is_empty())
            .ok_or_else(|| fail("couldn't find the finalize URL"))?;
        Ok(Step::Next(State::Authorization))
    }

    /// The state after the current authorization: `again` for the next one.
    fn advance(&mut self, again: State, after: State) -> State {
        self.at += 1;
        if self.at < self.authorizations.len() {
            return again;
        }
        self.at = 0;
        after
    }

    async fn authorization(&mut self, shared: &Arc<Shared>) -> Result<Step, Step> {
        let url = self.authorizations[self.at].url.clone();
        let response = self.fetch(shared, &url).await?;
        self.note(&response);
        self.answers(shared, "src/acme.c:2041", "acme_res_auth", &response.body);
        let size = shared.global.tune.bufsize as usize;
        if !response.ok() {
            return Err(Step::Retry(refused(&response, "Authorization URL", size)));
        }
        let body = &response.body;
        let missing = |what: &str| {
            let tail = [b"\" from Authorization URL \"", &url[..], b"\""].concat();
            Step::Retry([format!("couldn't get a {what}").as_bytes(), &tail].concat())
        };
        string(body, "$.identifier.type", size).ok_or_else(|| missing("type \"dns"))?;
        let dns = string(body, "$.identifier.value", size);
        let dns = dns.ok_or_else(|| missing("type \"dns"))?;
        let wildcard = value(body, "$.wildcard") == Some(b"true");
        {
            let mut state = self.progress.state.lock();
            state.list[self.at].dns = dns;
            state.list[self.at].wildcard = wildcard;
        }
        let status = string(body, "$.status", size).ok_or_else(|| missing("\"status"))?;
        if starts(b"valid", &status) {
            self.authorizations[self.at].validated = true;
            // There is nothing to wait for.
            let cond = self.section.cond();
            self.progress.state.lock().list[self.at].ready = cond;
        } else {
            self.choose_challenge(shared, body, &url, size)?;
        }
        let after = match self
            .section
            .config
            .challenge
            .eq_ignore_ascii_case(b"http-01")
        {
            false if self.section.cond() != 0 => State::InitialCheck,
            _ => State::Challenge,
        };
        let next = self.advance(State::Authorization, after);
        Ok(Step::Next(next))
    }

    async fn challenge(&mut self, shared: &Arc<Shared>) -> Result<Step, Step> {
        if self.authorizations[self.at].validated {
            let next = self.advance(State::Challenge, State::CheckChallenge);
            return Ok(Step::Next(next));
        }
        // Until the conditions hold exactly; nothing but the command line
        // wakes a task here.
        while self.progress.state.lock().list[self.at].ready != self.section.cond() {
            self.progress.wake.notified().await;
        }
        let url = self.authorizations[self.at].challenge.clone();
        self.sends(shared, "src/acme.c:1859", "REQ challenge dec", &url, b"{}");
        let signed = Some(("src/acme.c:1864", "REQ challenge enc"));
        let response = self.post(shared, &url, b"{}", signed).await;
        let response = response
            .ok_or_else(|| Step::Retry(b"couldn't generate the Challenge request".to_vec()))?;
        self.answered(shared, &response, false)?;
        let next = self.advance(State::Challenge, State::CheckChallenge);
        if matches!(next, State::CheckChallenge) && self.retry_after == 0 {
            self.retry_after = PAUSE;
        }
        Ok(Step::Next(next))
    }

    async fn check_challenge(&mut self, shared: &Arc<Shared>) -> Result<Step, Step> {
        if !self.authorizations[self.at].validated {
            let url = self.authorizations[self.at].challenge.clone();
            let response = self.fetch(shared, &url).await?;
            self.answered(shared, &response, true)?;
        }
        let next = self.advance(State::CheckChallenge, State::Finalize);
        Ok(Step::Next(next))
    }

    /// What an answer says of its challenge, when it is asked for or `check`ed.
    fn answered(&mut self, shared: &Shared, response: &Response, check: bool) -> Result<(), Step> {
        self.note(response);
        self.answers(
            shared,
            "src/acme.c:1901",
            "acme_res_challenge",
            &response.body,
        );
        let size = shared.global.tune.bufsize as usize;
        let body = &response.body;
        let Some(status) = string(body, "$.status", size) else {
            return Err(Step::Retry(b"waiting for the status".to_vec()));
        };
        if starts(b"pending", &status) || starts(b"processing", &status) {
            return match check {
                true => Err(Step::Retry([b"challenge status: ", &status[..]].concat())),
                false => Ok(()),
            };
        }
        if starts(b"valid", &status) {
            return Ok(());
        }
        let error = value(body, "$.error").is_some_and(|v| v.starts_with(b"{"));
        let why = if !response.ok() || error {
            let status = response.status;
            match problem(body, "error.", size) {
                Some(problem) => {
                    let tail = format!(" (HTTP status code {status})");
                    [b"challenge error: ", &problem[..], tail.as_bytes()].concat()
                }
                None => {
                    format!("challenge error: unknown (HTTP status code {status})").into_bytes()
                }
            }
        } else {
            Vec::new()
        };
        // C gives up without a word on one which fails at once.
        Err(if check { Step::Abort(why) } else { Step::End })
    }

    async fn finalize(&mut self, shared: &Arc<Shared>) -> Result<Step, Step> {
        let request = encode_url(&self.request);
        let payload = [b"{ \"csr\": \"", &request[..], b"\" }"].concat();
        let response = self.post(shared, &self.finalize, &payload, None).await;
        let response =
            response.ok_or_else(|| Step::Retry(b"couldn't request the finalize URL".to_vec()))?;
        self.note(&response);
        self.answers(
            shared,
            "src/acme.c:1813",
            "acme_res_finalize",
            &response.body,
        );
        if !response.ok() {
            let size = shared.global.tune.bufsize as usize;
            return Err(Step::Retry(refused(&response, "Finalize URL", size)));
        }
        if self.retry_after == 0 {
            self.retry_after = PAUSE;
        }
        Ok(Step::Next(State::CheckOrder))
    }

    async fn check_order(&mut self, shared: &Arc<Shared>) -> Result<Step, Step> {
        let order = self.order.clone().unwrap_or_default();
        let response = self.fetch(shared, &order).await?;
        self.note(&response);
        self.answers(
            shared,
            "src/acme.c:1683",
            "acme_res_chkorder",
            &response.body,
        );
        let size = shared.global.tune.bufsize as usize;
        if !response.ok() {
            return Err(Step::Retry(refused(&response, "Order URL", size)));
        }
        let fail = |why: &[u8]| Step::Retry(why.to_vec());
        let url = string(&response.body, "$.certificate", size);
        self.certificate = Some(url.ok_or_else(|| fail(b"couldn't get a the certificate URL"))?);
        let status = string(&response.body, "$.status", size);
        let status = status.ok_or_else(|| fail(b"couldn't get a the Order status"))?;
        if !starts(b"valid", &status) {
            return Err(fail(&[b"order status: ", &status[..]].concat()));
        }
        Ok(Step::Next(State::Certificate))
    }

    async fn certificate(&mut self, shared: &Arc<Shared>) -> Result<Step, Step> {
        let url = self.certificate.clone().unwrap_or_default();
        let response = self.fetch(shared, &url).await?;
        self.note(&response);
        self.answers(
            shared,
            "src/acme.c:1600",
            "acme_res_certificate",
            &response.body,
        );
        let size = shared.global.tune.bufsize as usize;
        if !response.ok() {
            // With C's spelling where the server says nothing of it.
            let mut why = refused(&response, "challenge URL", size);
            if why.ends_with(b"URL") {
                why.truncate(why.len() - "challenge URL".len());
                why.extend_from_slice(b"challengge URL");
            }
            return Err(Step::Retry(why));
        }
        // C ends the text with a zero byte in the answer's buffer, which has
        // none without a body.
        if response.body.is_empty() || response.body.len() >= size {
            let why = b"ACME certificate response has no room for NUL terminator";
            return Err(Step::Retry(why.to_vec()));
        }
        let text = response.body.split(|&c| c == 0).next().unwrap_or_default();
        acme_store::install(shared, &self.running.name, text, &mut self.parts)
            .map_err(Step::Retry)?;
        let name = &self.running.name;
        log(
            shared,
            NOTICE,
            &[b"acme: ", name, b": Successful update of the certificate."],
        );
        let event = [b"acme newcert ", &name[..], b"\n"].concat();
        shared.logs.event(b"dpapi", &event, shared.local_time);
        crate::lua::events::acme(shared, name, || None);
        Ok(Step::End)
    }
}
