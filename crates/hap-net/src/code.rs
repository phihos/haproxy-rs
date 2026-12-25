//! Connection error codes, fetched as `fc_err` and `bc_err`.

macro_rules! codes {
    ($($name:ident $short:literal: $text:literal,)*) => {
        /// `CO_ER_*`, numbered as in C.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum ErrorCode {
            $($name,)*
        }

        impl ErrorCode {
            /// `conn_err_code_name()`.
            pub fn name(self) -> &'static str {
                match self {
                    $(Self::$name => $short,)*
                }
            }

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
    None "": "Success",
    ConfFdLimit "CONF_FDLIM": "Reached configured maxconn value",
    ProcessFdLimit "PROC_FDLIM": "Too many sockets on the process",
    SystemFdLimit "SYS_FDLIM": "Too many sockets on the system",
    SystemMemory "SYS_MEMLIM": "Out of system buffers",
    NoProtocol "NOPROTO": "Protocol or address family not supported",
    Socket "SOCK_ERR": "General socket error",
    PortRange "PORT_RANGE": "Source port range exhausted",
    CantBind "CANT_BIND": "Can't bind to source address",
    FreePorts "FREE_PORTS": "Out of local source ports on the system",
    AddressInUse "ADDR_INUSE": "Local source address already in use",
    ProxyEmpty "PRX_EMPTY": "Connection closed while waiting for PROXY protocol header",
    ProxyAbort "PRX_ABORT": "Connection error while waiting for PROXY protocol header",
    ProxyTimeout "PRX_TIMEOUT": "Timeout while waiting for PROXY protocol header",
    ProxyTruncated "PRX_TRUNCATED": "Truncated PROXY protocol header received",
    ProxyNotHeader "PRX_NOT_HDR": "Received something which does not look like a PROXY protocol header",
    ProxyBadHeader "PRX_BAD_HDR": "Received an invalid PROXY protocol header",
    ProxyBadProtocol "PRX_BAD_PROTO": "Received an unhandled protocol in the PROXY protocol header",
    CipEmpty "CIP_EMPTY": "Connection closed while waiting for NetScaler Client IP header",
    CipAbort "CIP_ABORT": "Connection error while waiting for NetScaler Client IP header",
    CipTimeout "CIP_TIMEOUT": "Timeout while waiting for a NetScaler Client IP header",
    CipTruncated "CIP_TRUNCATED": "Truncated NetScaler Client IP header received",
    CipBadMagic "CIP_BAD_MAGIC": "Received an invalid NetScaler Client IP magic number",
    CipBadProtocol "CIP_BAD_PROTO": "Received an unhandled protocol in the NetScaler Client IP header",
    SslEmpty "SSL_EMPTY": "Connection closed during SSL handshake",
    SslAbort "SSL_ABORT": "Connection error during SSL handshake",
    SslTimeout "SSL_TIMEOUT": "Timeout during SSL handshake",
    SslTooMany "SSL_TOO_MANY": "Too many SSL connections",
    SslNoMemory "SSL_NO_MEM": "Out of memory when initializing an SSL connection",
    SslRenegotiation "SSL_RENEG": "Rejected a client-initiated SSL renegotiation attempt",
    SslCaFail "SSL_CA_FAIL": "SSL client CA chain cannot be verified",
    SslCertFail "SSL_CRT_FAIL": "SSL client certificate not trusted",
    SslMismatch "SSL_MISMATCH": "Server presented an SSL certificate different from the configured one",
    SslMismatchSni "SSL_MISMATCH_SNI": "Server presented an SSL certificate different from the expected one",
    SslHandshake "SSL_HANDSHAKE": "SSL handshake failure",
    SslHandshakeHeartbeat "SSL_HANDSHAKE_HB": "SSL handshake failure after heartbeat",
    SslKilledHeartbeat "SSL_KILLED_HB": "Stopped a TLSv1 heartbeat attack (CVE-2014-0160)",
    SslNoTarget "SSL_NO_TARGET": "Attempt to use SSL on an unknown target (internal error)",
    SslEarlyFailed "SSL_EARLY_FAILED": "Server refused early data",
    Socks4Send "SOCKS4_SEND": "SOCKS4 Proxy write error during handshake",
    Socks4Recv "SOCKS4_RECV": "SOCKS4 Proxy read error during handshake",
    Socks4Deny "SOCKS4_DENY": "SOCKS4 Proxy deny the request",
    Socks4Abort "SOCKS4_ABORT": "SOCKS4 Proxy handshake aborted by server",
    SslFatal "SSL_FATAL": "SSL fatal error",
    Qmux "": "Error during QMux transport parameters initial exchange",
    Reverse "REVERSE": "Reverse connect failure",
    PollError "POLLERR": "Poller reported POLLERR",
    Refused "EREFUSED": "ECONNREFUSED returned by OS",
    Reset "ERESET": "ECONNRESET returned by OS",
    Unreachable "EUNREACH": "ENETUNREACH returned by OS",
    NoMemory "ENOMEM": "ENOMEM returned by OS",
    BadDescriptor "EBADF": "EBADF returned by OS",
    Fault "EFAULT": "EFAULT returned by OS",
    Invalid "EINVAL": "EINVAL returned by OS",
    NotConnected "ENCONN": "ENCONN returned by OS",
    NotSocket "ENSOCK": "ENSOCK returned by OS",
    NoBuffers "ENOBUFS": "ENOBUFS returned by OS",
    BrokenPipe "EPIPE": "EPIPE returned by OS",
    SslKeyUpdate "SSL_KEYUPDATE": "Aborted connection after a TLS 1.3 KeyUpdate flood",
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
