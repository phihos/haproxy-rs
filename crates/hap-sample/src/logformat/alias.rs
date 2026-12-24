//! The `%name` aliases of the log-format language.

/// What an alias needs from the proxy that logs it (`LW_*`), as far as the
/// proxy has to know.
pub mod lw {
    /// The request.
    pub const REQ: u8 = 1 << 0;
    /// The response.
    pub const RESP: u8 = 1 << 1;
    /// The end of the transfer.
    pub const BYTES: u8 = 1 << 2;
    /// The source address of the server connection.
    pub const BCKIP: u8 = 1 << 3;
}

/// The value an alias stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    /// `%o`
    Options,
    /// `%OG`
    Origin,
    /// `%B`
    BytesDown,
    /// `%CC`
    ClientCookie,
    /// `%CS`
    ServerCookie,
    /// `%H`
    Hostname,
    /// `%ID`
    UniqueId,
    /// `%ST`
    Status,
    /// `%T`
    DateUtc,
    /// `%Ta`
    ActiveTime,
    /// `%Tc`
    ConnectTime,
    /// `%Th`
    HandshakeTime,
    /// `%Ti`
    IdleTime,
    /// `%Tl`
    DateLocal,
    /// `%Tq`
    RequestEndTime,
    /// `%Tr`
    ResponseTime,
    /// `%TR`
    RequestTime,
    /// `%Td`
    DataTime,
    /// `%Ts`
    Timestamp,
    /// `%Tt`
    TotalTime,
    /// `%Tu`
    UserTime,
    /// `%Tw`
    QueueTime,
    /// `%U`
    BytesUp,
    /// `%ac`
    ActiveConns,
    /// `%b`
    Backend,
    /// `%bc`
    BackendConns,
    /// `%bi`
    BackendIp,
    /// `%bp`
    BackendPort,
    /// `%bq`
    BackendQueue,
    /// `%ci`
    ClientIp,
    /// `%cp`
    ClientPort,
    /// `%f`
    Frontend,
    /// `%fc`
    FrontendConns,
    /// `%fi`
    FrontendIp,
    /// `%fp`
    FrontendPort,
    /// `%ft`
    FrontendTransport,
    /// `%hr`
    RequestCaptures,
    /// `%hrl`
    RequestCaptureList,
    /// `%hs`
    ResponseCaptures,
    /// `%hsl`
    ResponseCaptureList,
    /// `%HM`
    Method,
    /// `%HP`
    Path,
    /// `%HPO`
    PathOnly,
    /// `%HQ`
    Query,
    /// `%HU`
    Uri,
    /// `%HV`
    Version,
    /// `%lc`
    LogCount,
    /// `%ms`
    Milliseconds,
    /// `%pid`
    Pid,
    /// `%r`
    Request,
    /// `%rc`
    Retries,
    /// `%rt`
    RequestCount,
    /// `%s`
    Server,
    /// `%sc`
    ServerConns,
    /// `%si`
    ServerIp,
    /// `%sp`
    ServerPort,
    /// `%sq`
    ServerQueue,
    /// `%sslc`
    SslCipher,
    /// `%sslv`
    SslVersion,
    /// `%t`
    Date,
    /// `%tr`
    RequestDate,
    /// `%trg`
    RequestDateUtc,
    /// `%trl`
    RequestDateLocal,
    /// `%ts`
    TermState,
    /// `%tsc`
    TermStateCookie,
}

/// A `%name` of the log-format language.
#[derive(Debug)]
pub struct Alias {
    pub name: &'static str,
    pub field: Field,
    /// Only available in HTTP mode.
    pub http: bool,
    /// The `lw` bits.
    pub lw: u8,
}

const fn alias(name: &'static str, field: Field, http: bool, lw: u8) -> Alias {
    Alias {
        name,
        field,
        http,
        lw,
    }
}

#[rustfmt::skip]
pub const ALIASES: &[Alias] = &[
    alias("o", Field::Options, false, 0),
    alias("OG", Field::Origin, false, 0),
    alias("B", Field::BytesDown, false, lw::BYTES),
    alias("CC", Field::ClientCookie, true, 0),
    alias("CS", Field::ServerCookie, true, 0),
    alias("H", Field::Hostname, false, 0),
    alias("ID", Field::UniqueId, false, lw::BYTES),
    alias("ST", Field::Status, false, lw::RESP),
    alias("T", Field::DateUtc, false, 0),
    alias("Ta", Field::ActiveTime, true, lw::BYTES),
    alias("Tc", Field::ConnectTime, false, lw::BYTES),
    alias("Th", Field::HandshakeTime, false, lw::BYTES),
    alias("Ti", Field::IdleTime, true, lw::BYTES),
    alias("Tl", Field::DateLocal, false, 0),
    alias("Tq", Field::RequestEndTime, true, lw::BYTES),
    alias("Tr", Field::ResponseTime, true, lw::BYTES),
    alias("TR", Field::RequestTime, true, lw::BYTES),
    alias("Td", Field::DataTime, false, lw::BYTES),
    alias("Ts", Field::Timestamp, false, 0),
    alias("Tt", Field::TotalTime, false, lw::BYTES),
    alias("Tu", Field::UserTime, false, lw::BYTES),
    alias("Tw", Field::QueueTime, false, lw::BYTES),
    alias("U", Field::BytesUp, false, lw::BYTES),
    alias("ac", Field::ActiveConns, false, lw::BYTES),
    alias("b", Field::Backend, false, 0),
    alias("bc", Field::BackendConns, false, lw::BYTES),
    alias("bi", Field::BackendIp, false, lw::BCKIP),
    alias("bp", Field::BackendPort, false, lw::BCKIP),
    alias("bq", Field::BackendQueue, false, lw::BYTES),
    alias("ci", Field::ClientIp, false, 0),
    alias("cp", Field::ClientPort, false, 0),
    alias("f", Field::Frontend, false, 0),
    alias("fc", Field::FrontendConns, false, lw::BYTES),
    alias("fi", Field::FrontendIp, false, 0),
    alias("fp", Field::FrontendPort, false, 0),
    alias("ft", Field::FrontendTransport, false, 0),
    alias("hr", Field::RequestCaptures, false, 0),
    alias("hrl", Field::RequestCaptureList, false, 0),
    alias("hs", Field::ResponseCaptures, false, 0),
    alias("hsl", Field::ResponseCaptureList, false, 0),
    alias("HM", Field::Method, true, lw::REQ),
    alias("HP", Field::Path, true, lw::REQ),
    alias("HPO", Field::PathOnly, true, lw::REQ),
    alias("HQ", Field::Query, true, lw::REQ),
    alias("HU", Field::Uri, true, lw::REQ),
    alias("HV", Field::Version, true, lw::REQ),
    alias("lc", Field::LogCount, false, 0),
    alias("ms", Field::Milliseconds, false, 0),
    alias("pid", Field::Pid, false, 0),
    alias("r", Field::Request, true, lw::REQ),
    alias("rc", Field::Retries, false, lw::BYTES),
    alias("rt", Field::RequestCount, false, lw::REQ),
    alias("s", Field::Server, false, 0),
    alias("sc", Field::ServerConns, false, lw::BYTES),
    alias("si", Field::ServerIp, false, 0),
    alias("sp", Field::ServerPort, false, 0),
    alias("sq", Field::ServerQueue, false, lw::BYTES),
    alias("sslc", Field::SslCipher, false, 0),
    alias("sslv", Field::SslVersion, false, 0),
    alias("t", Field::Date, false, 0),
    alias("tr", Field::RequestDate, true, 0),
    alias("trg", Field::RequestDateUtc, true, 0),
    alias("trl", Field::RequestDateLocal, true, 0),
    alias("ts", Field::TermState, false, lw::BYTES),
    alias("tsc", Field::TermStateCookie, false, 0),
];
