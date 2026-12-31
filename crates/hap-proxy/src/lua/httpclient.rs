//! The requests of `core.httpclient`: each is an exchange of the proxy's client, whose response a task of the
//! calling thread puts where the script looks for it.
//! C: http_client.c: hlua_httpclient_send

use std::net::ToSocketAddrs;
use std::sync::Arc;

use hap_config::env::Environment;
use hap_core::addr::{AddrEnv, AddrOpts, AddrRequest, Address, IpFamily, SocketInfo};
use hap_lua::api::{HttpCall, HttpRefusal, HttpRequest, Signal};
use tokio::sync::{Notify, mpsc};
use tokio::task::spawn_local;

use crate::httpclient::{Body, Event, Exchange, Request, StartError};
use crate::runtime::{Shared, current_thread};

/// How many buffers of a response wait for the script at most.
const ROOM: usize = 16;

#[derive(Debug, Default)]
struct Room(Notify);

impl Signal for Room {
    fn raise(&self) {
        self.0.notify_one();
    }
}

/// What `str2sa_range` asks of the process for `dst`: its variables are those
/// which the configuration's `setenv` and its kind have left.
struct Dst<'a>(&'a Environment);

impl AddrEnv for Dst<'_> {
    fn var(&self, name: &[u8]) -> Option<Vec<u8>> {
        self.0.get(name).map(<[u8]>::to_vec)
    }

    fn resolve(&self, host: &[u8], family: Option<IpFamily>) -> Option<std::net::IpAddr> {
        let host = std::str::from_utf8(host).ok()?;
        let found = (host, 0).to_socket_addrs().ok()?;
        let mut found = found.map(|a| a.ip()).filter(|a| match family {
            Some(IpFamily::V4) => a.is_ipv4(),
            Some(IpFamily::V6) => a.is_ipv6(),
            None => true,
        });
        found.next()
    }

    fn socket(&self, _: i32) -> Result<SocketInfo, String> {
        Err("Bad file descriptor".to_string())
    }
}

/// `httpclient_set_dst`
fn destination(env: &Environment, text: &[u8]) -> Result<(Address, u16), String> {
    let request = AddrRequest {
        opts: AddrOpts::PORT_OK | AddrOpts::STREAM,
        want_protocol: false,
        want_fqdn: false,
        path_prefix: None,
        experimental: false,
    };
    let parsed = hap_core::addr::parse_address(text, &request, &Dst(env))
        .map_err(|why| String::from_utf8_lossy(&why).into_owned())?;
    let port = if parsed.port_low == 0 { 0 } else { parsed.port };
    Ok((parsed.address, port as u16))
}

/// Sends `asked` on the calling thread.
pub(super) fn start(
    shared: &Arc<Shared>,
    asked: HttpRequest,
) -> Result<Arc<HttpCall>, HttpRefusal> {
    let to = asked.destination.as_deref();
    let to = to.map(|text| destination(&shared.env, text)).transpose();
    let to = to.map_err(|why| {
        let message = format!("httpclient: Failed to parse destination address in {why}");
        crate::usermsgs::say("ALERT", b"", message.as_bytes(), false);
        HttpRefusal::Destination
    })?;
    let mut request = Request::new(asked.method.as_bytes(), &asked.url);
    request.headers = asked.headers;
    request.server_timeout = asked.timeout;
    request.destination = to;
    if let Some(body) = asked.body {
        // All of it is there, but its size is not announced.
        let (pieces, sent) = mpsc::channel(1);
        // There is room for one.
        let _ = pieces.try_send(body);
        request.body = Body::Pieces(sent);
    }
    let client = shared.http_client.ok_or(HttpRefusal::Start)?;
    let exchange = client
        .start(shared, current_thread(), request)
        .map_err(|why| match why {
            StartError::Head => HttpRefusal::Head,
            StartError::Start => HttpRefusal::Start,
        })?;
    let call = Arc::new(HttpCall::default());
    let room = ROOM * shared.global.tune.bufsize as usize;
    spawn_local(receive(exchange, call.clone(), room));
    Ok(call)
}

/// Puts the response into `call` until it has ended or the script has let go of it.
async fn receive(mut exchange: Exchange, call: Arc<HttpCall>, room: usize) {
    let closed = Arc::new(Room::default());
    call.attend(closed.clone());
    loop {
        let (full, gone) = {
            let state = call.lock();
            (state.body.len() >= room, state.closed)
        };
        if gone {
            return;
        }
        let event = tokio::select! {
            () = closed.0.notified() => continue,
            event = exchange.next(), if !full => event,
        };
        {
            let mut state = call.lock();
            match event {
                Some(Event::Head(head)) => {
                    state.status = head.status;
                    state.reason = head.reason;
                    state.headers = head.headers;
                }
                Some(Event::Body { data, .. }) => state.body.extend_from_slice(&data),
                None => state.ended = true,
            }
        }
        call.wake_script();
        if call.lock().ended {
            return;
        }
    }
}
