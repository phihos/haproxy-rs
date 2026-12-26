//! Reverse HTTP: an HTTP/2 connection which changes sides once the SETTINGS
//! of the two ends are exchanged.
//!
//! The *passive* side ([`attach`]) accepts it on a frontend. The rule
//! `tcp-request session attach-srv` marks the session; when the client's
//! SETTINGS are in and acknowledged, the frontend's task gives the connection
//! to a server, whose requests it carries from then on.
//! C: tcp_act.c: attach-srv; connection.c: conn_reverse; mux_h2.c:
//! h2_conn_reverse
//!
//! # Where the objects live
//!
//! A connection never leaves its thread by the reversal.
//!
//! * Accepted: the frontend's task (`h2::run`) on the thread which accepted it
//!   owns the transport, the `Conn` and its `Demux`. All three move into the
//!   task of an HTTP/2 connection to a server, spawned on the same thread; the
//!   session, its variables and counters, and the place under `maxconn` end
//!   with the frontend's task.
//! * As a server's connection it is an idle one like any other
//!   (`server::idle`): the pool only names it, a stream of another thread asks
//!   its task to hand it over.
//!
//! # Its end
//!
//! * The server is in maintenance, was removed with `del server`, keeps no
//!   idle connections (`pool-purge-delay 0`, `http-reuse never`,
//!   `pool-max-conn`, the descriptor limit): a connection which arrives gets a
//!   GOAWAY and is closed. Those already there are cleared with the server's
//!   other idle connections.
//! * The process stops or reloads: idle connections do not keep it, they are
//!   closed as it ends; the other side connects anew, to the new process.
//! * Either side closes, or `pool-purge-delay` finds it spare: its task ends
//!   and takes it off the pool.

mod attach;

pub(crate) use attach::{Attach, attach_srv, attached};
