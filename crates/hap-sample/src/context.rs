//! What the stream that evaluates expressions provides. Every method has a
//! default for "not there", so a context only implements what exists at its
//! point of processing.

use crate::sample::opt;
use crate::vars::{VarLimits, VarScopes};
use hap_core::time::Tm;
use hap_http::message::Message;
use std::net::SocketAddr;

/// The half of a transaction a fetch reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Request,
    Response,
}

impl Direction {
    pub fn of(opt_bits: u32) -> Direction {
        if opt_bits & opt::DIR == opt::DIR_RES {
            Direction::Response
        } else {
            Direction::Request
        }
    }
}

/// A local time with what `strftime` needs to name its zone.
#[derive(Debug, Clone, Default)]
pub struct LocalTime {
    pub tm: Tm,
    /// The instant itself, which `%s` prints.
    pub seconds: i64,
    /// Seconds east of UTC.
    pub offset: i32,
    /// The abbreviation of the zone.
    pub zone: String,
}

/// Source and destination of a connection.
#[derive(Debug, Clone, Copy, Default)]
pub struct Addresses {
    pub source: Option<SocketAddr>,
    pub destination: Option<SocketAddr>,
}

/// Names and numbers of the objects a stream is attached to.
#[derive(Debug, Clone, Copy, Default)]
pub struct Names<'a> {
    pub frontend: Option<(&'a [u8], i64)>,
    pub backend: Option<(&'a [u8], i64)>,
    pub server: Option<(&'a [u8], i64)>,
    /// The `name` of the `bind` line, and its id.
    pub listener: Option<(&'a [u8], i64)>,
}

pub trait Context {
    /// `tune.bufsize`, which bounds what converters may produce.
    fn bufsize(&self) -> usize {
        16384
    }

    /// The current date: seconds since the epoch and microseconds.
    fn now(&self) -> (i64, u32) {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or((0, 0), |d| (d.as_secs() as i64, d.subsec_micros()))
    }

    /// Converts to local time. Without a time zone database it is UTC.
    fn local_time(&self, seconds: i64) -> LocalTime {
        LocalTime {
            tm: hap_core::time::gmtime(seconds),
            seconds,
            offset: 0,
            zone: "UTC".to_string(),
        }
    }

    /// 32 random bits.
    fn random(&mut self) -> u32 {
        0
    }

    /// `getenv()` on the environment of the configuration, with what `setenv`
    /// and its friends did to it.
    fn env_var(&self, _name: &[u8]) -> Option<&[u8]> {
        None
    }

    fn hostname(&self) -> &[u8] {
        b""
    }

    /// The process id.
    fn pid(&self) -> i64 {
        i64::from(std::process::id())
    }

    /// The thread and thread group, from 0 and 1.
    fn thread(&self) -> (i64, i64) {
        (0, 1)
    }

    fn uptime(&self) -> i64 {
        0
    }

    fn stopping(&self) -> bool {
        false
    }

    /// The request or response as far as it has been parsed; `None` if this
    /// stream has no HTTP transaction.
    fn message(&self, _direction: Direction) -> Option<&Message> {
        None
    }

    /// Whether this is the first request of its connection.
    fn first_request(&self) -> bool {
        true
    }

    /// Whether the client uses the server as a proxy, which changes the header
    /// authentication is read from.
    fn proxy_connection(&self) -> bool {
        false
    }

    /// The addresses of the client connection.
    fn client(&self) -> Addresses {
        Addresses::default()
    }

    /// The unique id the client's PROXY protocol header carried.
    fn pp_unique_id(&self) -> Option<&[u8]> {
        None
    }

    fn names(&self) -> Names<'_> {
        Names::default()
    }

    /// Gives `f` the variables reachable from here. Does nothing if there are
    /// none.
    fn with_vars(&mut self, _f: &mut dyn FnMut(&mut VarScopes<'_>, &VarLimits)) {}
}
