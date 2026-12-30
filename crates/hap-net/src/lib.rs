//! Sockets, addresses and transports of TCP and UNIX streams, datagram
//! sockets, inherited descriptors and the PROXY protocol.

mod accept;
mod code;
mod connect;
mod debug;
mod environ;
mod inherited;
mod listen;
mod meter;
pub mod netns;
mod netscaler;
mod options;
mod proxy;
mod proxy_build;
mod shm;
mod sockaddr;
mod sockpair;
mod splice;
pub mod stack;
mod sys;
mod takeover;
mod tls;
mod transport;
mod udp;

pub use accept::{AcceptAction, AcceptError, AcceptOptions, Accepted, Listener, Pending};
pub use code::ErrorCode;
pub use connect::{
    ConnectError, ConnectErrorKind, ConnectOptions, Connecting, DetachedConnecting, KeepAlive,
    PortRange, Priority, Report, SourceBind, StreamError, Transparent, connect, connect_datagrams,
};
pub use debug::{Described, LOADED_OBJECTS, close_in_place, describe, raise};
pub use environ::ordered_environment;
pub use inherited::{
    Carried, Ends, InheritedFds, carried, open_descriptors, socket_ends, socket_info,
};
pub use listen::{
    BindOptions, Endpoint, ErrorFlags, Receiver, Status, Suspended, bind_receiver,
    listener_backlog, not_bound, not_duplicated, rebind, unix_name,
};
pub use meter::{Meter, count_sent, read_clock_with, sent_rate, total_sent};
pub use netscaler::{CipHeader, parse_netscaler_cip, recv_netscaler_cip};
pub use options::{Probe, SocketOptions, TcpInfo, is_local};
pub use proxy::{ProxyError, ProxyHeader, Tlv, parse_proxy, recv_proxy, tlv};
pub use proxy_build::{ProxyV2, SslSession, SslTlv, make_proxy_v1, make_proxy_v2};
pub use shm::{SharedFile, SharedMap, monotonic_ns};
pub use sockaddr::{Peer, to_sockaddr};
pub use sockpair::{recv_fd, send_fd};
pub use splice::{Filled, HangUp, Pipe, Pipes, SpliceHandle};
pub use sys::{
    error_text, first_line_left_enotty, lines_written, md5sig_works, read_ended, trim_heap,
    write_line,
};
pub use takeover::{OldSockets, send_sockets};
pub use tls::turn::turn as handshake_turn;
pub use tls::{
    Choice, Completion, EarlyData, Ended, HandshakeError, Outcome, Step, Transcript, Watch,
    Without, limit_key_updates,
};
pub use transport::{
    ClientOptions, Detached, Held, HoldDropped, ResetDropped, Transport, leave_tcp_info_unasked,
    leave_unannounced,
};
pub use udp::{Datagrams, Received, UnixDatagrams, segmented_bytes};
