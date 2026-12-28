//! What the `sni` expression and the PROXY protocol TLVs of a name server's
//! line see: a connection which no client is behind and no HTTP message
//! passes. What the line may ask for is checked while it is read.

use std::net::SocketAddr;
use std::sync::Arc;

use hap_config::proxy::server::{ProxyProtocol, Server};
use hap_core::term_events::TermLog;
use hap_net::{ProxyV2, SslTlv, make_proxy_v1, make_proxy_v2};
use hap_sample::logformat::{Counts, Endpoint, LogAddress, LogContext, Timing};
use hap_sample::vars::{VarLimits, VarScopes};
use hap_sample::{Buffer, Context, Direction, LocalTime, Measure, Names, ProxyValue, SmpType, opt};
use hap_stick::Table;

use crate::runtime::{Shared, current_thread};

/// The id C's anonymous proxy of a section has.
const PROXY_ID: i64 = -1;

struct Alone<'a> {
    shared: &'a Shared,
    server: &'a Server,
    /// `timeout resolve`, which the proxy of the section connects within.
    timeout: u32,
    local: Option<SocketAddr>,
    peer: Option<SocketAddr>,
}

impl Context for Alone<'_> {
    fn debug_event(&mut self, sink: &[u8], line: &[u8]) {
        self.shared.logs.event(sink, line, self.shared.local_time);
    }

    fn table(&self, name: &[u8]) -> Option<Arc<Table>> {
        self.shared.tables.named(name).cloned()
    }

    fn ticks(&self) -> u32 {
        crate::stick::now(self.shared.clock)
    }

    fn jwt(&self) -> Option<&hap_tls::jose::Jwt> {
        Some(&self.shared.jwt)
    }

    fn bufsize(&self) -> usize {
        self.shared.global.tune.bufsize as usize
    }

    fn local_time(&self, seconds: i64) -> LocalTime {
        (self.shared.local_time)(seconds)
    }

    fn random(&mut self) -> u32 {
        crate::runtime::random()
    }

    fn env_var(&self, name: &[u8]) -> Option<&[u8]> {
        self.shared.env.get(name)
    }

    fn hostname(&self) -> &[u8] {
        &self.shared.hostname
    }

    fn thread(&self) -> (i64, i64) {
        let thread = current_thread();
        (thread.index as i64, thread.group as i64 + 1)
    }

    fn uptime(&self) -> i64 {
        self.shared.started.elapsed().as_secs() as i64
    }

    fn stopping(&self) -> bool {
        self.shared.stopping()
    }

    /// The proxy of the section has no name; the server is the name server.
    fn names(&self) -> Names<'_> {
        let proxy = Some((&b""[..], PROXY_ID));
        Names {
            frontend: proxy,
            backend: proxy,
            server: Some((&self.server.name, 0)),
            listener: None,
        }
    }

    fn with_vars(&mut self, f: &mut dyn FnMut(&mut VarScopes<'_>, &VarLimits)) {
        let mut scopes = VarScopes {
            proc: &mut self.shared.proc_vars.lock(),
            sess: None,
            txn: None,
            reqres: None,
            check: None,
        };
        f(&mut scopes, &self.shared.var_limits);
    }

    /// Of the task and of the connection nothing has passed yet.
    fn measure(&self, what: Measure) -> Option<i64> {
        match what {
            Measure::CpuCalls => Some(1),
            Measure::CpuTime
            | Measure::Latency
            | Measure::RequestBytesIn
            | Measure::RequestBytesOut
            | Measure::ResponseBytesIn
            | Measure::ResponseBytesOut => Some(0),
            _ => self.shared.measure(what),
        }
    }

    /// The section's proxy has a `timeout resolve`, one retry and no other
    /// timeout.
    fn proxy_value(&self, name: &[u8], what: ProxyValue) -> Option<i64> {
        let value = match what {
            _ if !name.is_empty() => return None,
            ProxyValue::ConnectTimeout => self.timeout.into(),
            ProxyValue::MaxRetries => 1,
            ProxyValue::QueueTimeout
            | ProxyValue::ServerTimeout
            | ProxyValue::BackendTarpitTimeout
            | ProxyValue::TunnelTimeout
            | ProxyValue::ClientTimeout
            | ProxyValue::FrontendTarpitTimeout => 0,
            _ => return None,
        };
        Some(value)
    }

    /// Those of the stream, which has set none.
    fn current_timeout(&self, _what: ProxyValue) -> Option<i64> {
        Some(0)
    }

    fn retries(&self) -> Option<(i64, i64)> {
        Some((1, 0))
    }

    fn priority(&self) -> Option<(i64, i64)> {
        Some((0, 0))
    }

    fn buffer(&self, _direction: Direction) -> Option<Buffer<'_>> {
        Some(Buffer::Raw {
            data: &[],
            size: self.bufsize(),
            limit: self.bufsize(),
            open: true,
        })
    }

    fn htx_stream(&self) -> Option<bool> {
        Some(false)
    }

    fn stream_abort(&self, _server: bool) -> Option<Option<u64>> {
        Some(None)
    }

    fn process_uuid(&self, master: bool) -> Option<&[u8]> {
        if master {
            return self.shared.master_id.as_deref();
        }
        Some(&self.shared.worker_id[..])
    }

    fn term_events(&self) -> Option<[Option<TermLog>; 7]> {
        let empty = Some(TermLog::default());
        Some([None, None, empty, empty, empty, empty, empty])
    }

    fn termination_state(&self) -> Option<[u8; 2]> {
        Some(*b"--")
    }

    fn as_log(&mut self) -> Option<&mut dyn LogContext> {
        Some(self)
    }
}

impl LogContext for Alone<'_> {
    fn log_address(&self, end: Endpoint) -> Option<LogAddress> {
        match end {
            Endpoint::BackendSource => self.local.map(LogAddress::Ip),
            Endpoint::Server => self.peer.map(LogAddress::Ip),
            Endpoint::Client | Endpoint::Frontend => None,
        }
    }

    /// Nothing waits in a queue.
    fn timing(&self) -> Timing {
        Timing {
            accept: self.now(),
            queue: 0,
            ..Timing::default()
        }
    }

    /// The session is the server's one connection.
    fn counts(&self) -> Counts {
        Counts {
            server: 1,
            ..Counts::default()
        }
    }

    fn http_backend(&self) -> bool {
        false
    }
}

/// The name sent as SNI, which the certificate is also checked against.
pub(super) fn server_name(
    shared: &Shared,
    server: &Server,
    timeout: u32,
    local: Option<SocketAddr>,
    peer: Option<SocketAddr>,
) -> Option<Vec<u8>> {
    let expr = server.sni.as_ref()?;
    let mut context = Alone {
        shared,
        server,
        timeout,
        local,
        peer,
    };
    let found = expr.fetch_as(opt::DIR_REQ | opt::FINAL, SmpType::Str, &mut context)?;
    Some(found.data.bytes().to_vec())
}

/// The PROXY protocol header the name server is sent: empty without one,
/// `None` if it does not fit in a buffer, which fails the connection.
pub(super) fn proxy_header(
    shared: &Shared,
    server: &Server,
    timeout: u32,
    local: Option<SocketAddr>,
    peer: Option<SocketAddr>,
) -> Option<Vec<u8>> {
    let options = server.settings.proxy_protocol;
    let limit = shared.global.tune.bufsize as usize;
    if !options.intersects(ProxyProtocol::V1 | ProxyProtocol::V2) {
        return Some(Vec::new());
    }
    if !options.contains(ProxyProtocol::V2) {
        return make_proxy_v1(None, limit);
    }
    let mut context = Alone {
        shared,
        server,
        timeout,
        local,
        peer,
    };
    let values: Vec<(u8, Option<Vec<u8>>)> = server
        .settings
        .tlvs
        .iter()
        .map(|tlv| {
            let format = tlv.compiled.as_deref();
            (tlv.id, format.map(|f| f.render(&mut context, limit)))
        })
        .collect();
    let custom: Vec<(u8, Option<&[u8]>)> = values
        .iter()
        .map(|(id, value)| (*id, value.as_deref()))
        .collect();
    let header = ProxyV2 {
        // A connection which is for nobody is a `LOCAL` one, also with
        // `pp2-never-send-local`.
        custom: &custom,
        crc32c: options.contains(ProxyProtocol::CRC32C),
        // The section has no `unique-id-format`.
        unique_id: options
            .contains(ProxyProtocol::UNIQUE_ID)
            .then_some(&[][..]),
        ssl: options.contains(ProxyProtocol::SSL).then(SslTlv::default),
        ..ProxyV2::default()
    };
    make_proxy_v2(&header, limit)
}
