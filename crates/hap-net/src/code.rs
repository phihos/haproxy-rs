//! Connection error codes, fetched as `fc_err` and `bc_err`.

macro_rules! codes {
    ($($name:ident: $text:literal,)*) => {
        /// `CO_ER_*`, numbered as in C.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum ErrorCode {
            $($name,)*
        }

        impl ErrorCode {
            /// `conn_err_code_str()`.
            pub fn text(self) -> &'static str {
                match self {
                    $(Self::$name => $text,)*
                }
            }
        }
    };
}

codes! {
    None: "Success",
    ConfFdLimit: "Reached configured maxconn value",
    ProcessFdLimit: "Too many sockets on the process",
    SystemFdLimit: "Too many sockets on the system",
    SystemMemory: "Out of system buffers",
    NoProtocol: "Protocol or address family not supported",
    Socket: "General socket error",
    PortRange: "Source port range exhausted",
    CantBind: "Can't bind to source address",
    FreePorts: "Out of local source ports on the system",
    AddressInUse: "Local source address already in use",
    ProxyEmpty: "Connection closed while waiting for PROXY protocol header",
    ProxyAbort: "Connection error while waiting for PROXY protocol header",
    ProxyTimeout: "Timeout while waiting for PROXY protocol header",
    ProxyTruncated: "Truncated PROXY protocol header received",
    ProxyNotHeader: "Received something which does not look like a PROXY protocol header",
    ProxyBadHeader: "Received an invalid PROXY protocol header",
    ProxyBadProtocol: "Received an unhandled protocol in the PROXY protocol header",
    CipEmpty: "Connection closed while waiting for NetScaler Client IP header",
    CipAbort: "Connection error while waiting for NetScaler Client IP header",
    CipTimeout: "Timeout while waiting for a NetScaler Client IP header",
    CipTruncated: "Truncated NetScaler Client IP header received",
    CipBadMagic: "Received an invalid NetScaler Client IP magic number",
    CipBadProtocol: "Received an unhandled protocol in the NetScaler Client IP header",
    SslEmpty: "Connection closed during SSL handshake",
    SslAbort: "Connection error during SSL handshake",
    SslTimeout: "Timeout during SSL handshake",
    SslTooMany: "Too many SSL connections",
    SslNoMemory: "Out of memory when initializing an SSL connection",
    SslRenegotiation: "Rejected a client-initiated SSL renegotiation attempt",
    SslCaFail: "SSL client CA chain cannot be verified",
    SslCertFail: "SSL client certificate not trusted",
    SslMismatch: "Server presented an SSL certificate different from the configured one",
    SslMismatchSni: "Server presented an SSL certificate different from the expected one",
    SslHandshake: "SSL handshake failure",
    SslHandshakeHeartbeat: "SSL handshake failure after heartbeat",
    SslKilledHeartbeat: "Stopped a TLSv1 heartbeat attack (CVE-2014-0160)",
    SslNoTarget: "Attempt to use SSL on an unknown target (internal error)",
    SslEarlyFailed: "Server refused early data",
    Socks4Send: "SOCKS4 Proxy write error during handshake",
    Socks4Recv: "SOCKS4 Proxy read error during handshake",
    Socks4Deny: "SOCKS4 Proxy deny the request",
    Socks4Abort: "SOCKS4 Proxy handshake aborted by server",
    SslFatal: "SSL fatal error",
    Qmux: "Error during QMux transport parameters initial exchange",
    Reverse: "Reverse connect failure",
    PollError: "Poller reported POLLERR",
    Refused: "ECONNREFUSED returned by OS",
    Reset: "ECONNRESET returned by OS",
    Unreachable: "ENETUNREACH returned by OS",
    NoMemory: "ENOMEM returned by OS",
    BadDescriptor: "EBADF returned by OS",
    Fault: "EFAULT returned by OS",
    Invalid: "EINVAL returned by OS",
    NotConnected: "ENCONN returned by OS",
    NotSocket: "ENSOCK returned by OS",
    NoBuffers: "ENOBUFS returned by OS",
    BrokenPipe: "EPIPE returned by OS",
    SslKeyUpdate: "Aborted connection after a TLS 1.3 KeyUpdate flood",
}

impl ErrorCode {
    pub fn number(self) -> u8 {
        self as u8
    }

    /// `conn_set_errno()`.
    pub fn from_errno(errno: i32) -> Self {
        match errno {
            libc::ECONNREFUSED => Self::Refused,
            libc::ECONNRESET => Self::Reset,
            libc::EHOSTUNREACH | libc::ENETUNREACH => Self::Unreachable,
            libc::ENOMEM => Self::NoMemory,
            libc::EBADF => Self::BadDescriptor,
            libc::EFAULT => Self::Fault,
            libc::EINVAL => Self::Invalid,
            libc::ENOTCONN => Self::NotConnected,
            libc::ENOTSOCK => Self::NotSocket,
            libc::ENOBUFS => Self::NoBuffers,
            libc::EPIPE => Self::BrokenPipe,
            _ => Self::Socket,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers() {
        assert_eq!(ErrorCode::ProxyEmpty.number(), 11);
        assert_eq!(ErrorCode::SslKeyUpdate.number(), 58);
    }
}
