//! The lines of the sources `quic`, `qcm` and `h3`. The protocol crates tell
//! what they do; here it gets C's words.
//! C: quic_trace.c, qcm_trace.c, h3.c: h3_trace()

pub(crate) mod h3;
pub(crate) mod qcm;
pub(crate) mod transport;

use std::sync::atomic::{AtomicUsize, Ordering};

/// What the lines of one connection are told apart by. The numbers stand where
/// C prints addresses, and are those of [`super::Context`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Ids {
    pub connection: usize,
    pub frontend: usize,
    pub listener: usize,
    pub backend: usize,
    pub server: usize,
}

/// Room for the numbers of one connection's objects.
const SPAN: usize = 1 << 20;

impl Ids {
    /// Those of a new connection; the others are to be filled in.
    pub fn new() -> Ids {
        static NEXT: AtomicUsize = AtomicUsize::new(1);
        Ids {
            connection: NEXT.fetch_add(1, Ordering::Relaxed) * SPAN,
            ..Ids::default()
        }
    }

    /// The number of the connection (`qcc`).
    pub fn qcc(&self) -> usize {
        self.connection
    }

    /// That of its transport (`quic_conn`).
    pub fn qc(&self) -> usize {
        self.connection + 1
    }

    /// That of its stream `id`.
    pub fn qcs(&self, id: u64) -> usize {
        self.connection + 2 + (id as usize % (SPAN - 2))
    }

    pub fn context(&self) -> super::Context {
        super::Context {
            connection: self.connection,
            session: self.connection,
            frontend: self.frontend,
            listener: self.listener,
            backend: self.backend,
            server: self.server,
            qconn: self.qc(),
            ..super::Context::default()
        }
    }
}

/// Whether any of `h3`, `quic` and `qcm` is on.
#[inline]
pub(crate) fn wanted(shared: &crate::runtime::Shared) -> bool {
    const MASK: u32 = 1 << h3::SOURCE | 1 << transport::SOURCE | 1 << qcm::SOURCE;
    shared.logs.trace.any(MASK)
}
