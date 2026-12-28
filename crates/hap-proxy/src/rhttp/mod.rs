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
//! The *active* side (`bind rhttp@<backend>/<server>`, [`listen`]) makes the
//! connection: it connects to the server, speaks HTTP/2 to it as a client
//! until the server's SETTINGS are in ([`dial`]), and then serves it as one of
//! the frontend's.
//! C: proto_rhttp.c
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
//! * A `bind rhttp@` line has a coordinator task on the first thread of its
//!   `thread` set and a worker on each. The coordinator alone knows how many
//!   connections the line has, and asks a worker for one at a time, over a
//!   channel. The worker's task for it dials, waits for the limits, and goes on
//!   as the frontend's task (`h2::turned`) until the connection ends; it tells
//!   the coordinator what became of it. So nothing grows with the server's
//!   behaviour: at most one preconnect and `nbconn` connections per line.
//!
//! # The end of a server's connection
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
//!
//! # The end of a connection of `bind rhttp@`
//!
//! * The server it was made to is not asked again: maintenance and checks do
//!   not stop the preconnect. After `del server` none succeeds.
//! * The process stops: it gets the GOAWAY of any frontend connection. A
//!   preconnect under way keeps the process until its time is up. On reload
//!   the new process makes its own.
//! * `shutdown frontend` makes no more; `disable frontend` is refused, as no
//!   socket can be paused.
//! * When it ends, a new one is made: at once if the line was full, else
//!   when the preconnect under way or its second of waiting is over.

mod attach;
mod dial;
mod listen;
mod target;

pub(crate) use attach::{Attach, attach_srv, attached};
pub(crate) use listen::{Listener, Load, placements, start};
pub use target::target;
