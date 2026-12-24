//! The columns of `show stat` and the fields of `show info`.
//! C: stats.c: stat_cols_info, stats-proxy.c: stat_cols_px, and the columns
//! the multiplexers register.

/// What can have a column.
pub(super) const LI: u8 = 1;
pub(super) const FE: u8 = 2;
pub(super) const BE: u8 = 4;
pub(super) const SV: u8 = 8;

/// A column: its name and what it says.
pub(super) struct Column {
    pub name: &'static str,
    pub description: &'static str,
    /// Marked `P` in typed output: other processes could share it.
    pub shared: bool,
    /// Which lines fill it straight from a counter.
    pub counted: u8,
}

const fn column(name: &'static str, description: &'static str) -> Column {
    Column {
        name,
        description,
        shared: false,
        counted: 0,
    }
}

const fn counter(
    name: &'static str,
    description: &'static str,
    shared: bool,
    counted: u8,
) -> Column {
    Column {
        name,
        description,
        shared,
        counted,
    }
}

/// The columns of proxies, listeners and servers, in the order of the CSV.
pub(super) const PROXY: &[Column] = &[
    column("pxname", "Proxy name"),
    column("svname", "Server name"),
    column("qcur", "Number of current queued connections"),
    column(
        "qmax",
        "Highest value of queued connections encountered since process started",
    ),
    column(
        "scur",
        "Number of current sessions on the frontend, backend or server",
    ),
    column(
        "smax",
        "Highest value of current sessions encountered since process started",
    ),
    column(
        "slim",
        "Frontend/listener/server's maxconn, backend's fullconn",
    ),
    counter(
        "stot",
        "Total number of sessions since process started",
        true,
        LI | FE | BE | SV,
    ),
    counter(
        "bin",
        "Total number of request bytes since process started",
        true,
        LI | FE | BE | SV,
    ),
    counter(
        "bout",
        "Total number of response bytes since process started",
        true,
        LI | FE | BE | SV,
    ),
    counter(
        "dreq",
        "Total number of denied requests since process started",
        true,
        LI | FE | BE,
    ),
    counter(
        "dresp",
        "Total number of denied responses since process started",
        true,
        LI | FE | BE | SV,
    ),
    counter(
        "ereq",
        "Total number of invalid requests since process started",
        true,
        LI | FE,
    ),
    counter(
        "econ",
        "Total number of failed connections to server since the worker process started",
        true,
        BE | SV,
    ),
    counter(
        "eresp",
        "Total number of invalid responses since the worker process started",
        true,
        BE | SV,
    ),
    counter(
        "wretr",
        "Total number of server connection retries since the worker process started",
        true,
        BE | SV,
    ),
    counter(
        "wredis",
        "Total number of server redispatches due to connection failures since the worker process started",
        true,
        BE | SV,
    ),
    column(
        "status",
        "Frontend/listen status: OPEN/WAITING/FULL/STOP; backend: UP/DOWN; server: last check status",
    ),
    column(
        "weight",
        "Server's effective weight, or sum of active servers' effective weights for a backend",
    ),
    column(
        "act",
        "Total number of active UP servers with a non-zero weight",
    ),
    column(
        "bck",
        "Total number of backup UP servers with a non-zero weight",
    ),
    counter(
        "chkfail",
        "Total number of failed individual health checks per server/backend, since the worker process started",
        true,
        SV,
    ),
    counter(
        "chkdown",
        "Total number of failed checks causing UP to DOWN server transitions, per server/backend, since the worker process started",
        true,
        BE | SV,
    ),
    counter(
        "lastchg",
        "How long ago the last server state changed, in seconds",
        true,
        BE | SV,
    ),
    column(
        "downtime",
        "Total time spent in DOWN state, for server or backend",
    ),
    column(
        "qlimit",
        "Limit on the number of connections in queue, for servers only (maxqueue argument)",
    ),
    column("pid", "Relative worker process number (1)"),
    column(
        "iid",
        "Frontend or Backend numeric identifier ('id' setting)",
    ),
    column("sid", "Server numeric identifier ('id' setting)"),
    column(
        "throttle",
        "Throttling ratio applied to a server's maxconn and weight during the slowstart period (0 to 100%)",
    ),
    counter(
        "lbtot",
        "Total number of requests routed by load balancing since the worker process started (ignores queue pop and stickiness)",
        true,
        BE | SV,
    ),
    column(
        "tracked",
        "Name of the other server this server tracks for its state",
    ),
    column(
        "type",
        "Type of the object (Listener, Frontend, Backend, Server)",
    ),
    counter(
        "rate",
        "Total number of sessions processed by this object over the last second (sessions for listeners/frontends, requests for backends/servers)",
        true,
        FE | BE | SV,
    ),
    column(
        "rate_lim",
        "Limit on the number of sessions accepted in a second (frontend only, 'rate-limit sessions' setting)",
    ),
    column(
        "rate_max",
        "Highest value of sessions per second observed since the worker process started",
    ),
    column(
        "check_status",
        "Status report of the server's latest health check, prefixed with '*' if a check is currently in progress",
    ),
    column(
        "check_code",
        "HTTP/SMTP/LDAP status code reported by the latest server health check",
    ),
    column(
        "check_duration",
        "Total duration of the latest server health check, in milliseconds",
    ),
    counter(
        "hrsp_1xx",
        "Total number of HTTP responses with status 100-199 returned by this object since the worker process started",
        true,
        FE | BE | SV,
    ),
    counter(
        "hrsp_2xx",
        "Total number of HTTP responses with status 200-299 returned by this object since the worker process started",
        true,
        FE | BE | SV,
    ),
    counter(
        "hrsp_3xx",
        "Total number of HTTP responses with status 300-399 returned by this object since the worker process started",
        true,
        FE | BE | SV,
    ),
    counter(
        "hrsp_4xx",
        "Total number of HTTP responses with status 400-499 returned by this object since the worker process started",
        true,
        FE | BE | SV,
    ),
    counter(
        "hrsp_5xx",
        "Total number of HTTP responses with status 500-599 returned by this object since the worker process started",
        true,
        FE | BE | SV,
    ),
    counter(
        "hrsp_other",
        "Total number of HTTP responses with status <100, >599 returned by this object since the worker process started (error -1 included)",
        true,
        FE | BE | SV,
    ),
    counter(
        "hanafail",
        "Total number of failed checks caused by an 'on-error' directive after an 'observe' condition matched",
        true,
        SV,
    ),
    counter(
        "req_rate",
        "Number of HTTP requests processed over the last second on this object",
        true,
        FE,
    ),
    column(
        "req_rate_max",
        "Highest value of http requests observed since the worker process started",
    ),
    counter(
        "req_tot",
        "Total number of HTTP requests processed by this object since the worker process started",
        true,
        FE | BE | SV,
    ),
    counter(
        "cli_abrt",
        "Total number of requests or connections aborted by the client since the worker process started",
        true,
        BE | SV,
    ),
    counter(
        "srv_abrt",
        "Total number of requests or connections aborted by the server since the worker process started",
        true,
        BE | SV,
    ),
    counter(
        "comp_in",
        "Total number of bytes submitted to the HTTP compressor for this object since the worker process started",
        true,
        FE | BE,
    ),
    counter(
        "comp_out",
        "Total number of bytes emitted by the HTTP compressor for this object since the worker process started",
        true,
        FE | BE,
    ),
    counter(
        "comp_byp",
        "Total number of bytes that bypassed HTTP compression for this object since the worker process started (CPU/memory/bandwidth limitation)",
        true,
        FE | BE,
    ),
    counter(
        "comp_rsp",
        "Total number of HTTP responses that were compressed for this object since the worker process started",
        true,
        FE | BE,
    ),
    counter(
        "lastsess",
        "How long ago some traffic was seen on this object on this worker process, in seconds",
        true,
        BE | SV,
    ),
    column(
        "last_chk",
        "Short description of the latest health check report for this server (see also check_desc)",
    ),
    column(
        "last_agt",
        "Short description of the latest agent check report for this server (see also agent_desc)",
    ),
    column(
        "qtime",
        "Time spent in the queue, in milliseconds, averaged over the 1024 last requests (backend/server)",
    ),
    column(
        "ctime",
        "Time spent waiting for a connection to complete, in milliseconds, averaged over the 1024 last requests (backend/server)",
    ),
    column(
        "rtime",
        "Time spent waiting for a server response, in milliseconds, averaged over the 1024 last requests (backend/server)",
    ),
    column(
        "ttime",
        "Total request+response time (request+queue+connect+response+processing), in milliseconds, averaged over the 1024 last requests (backend/server)",
    ),
    column(
        "agent_status",
        "Status report of the server's latest agent check, prefixed with '*' if a check is currently in progress",
    ),
    column(
        "agent_code",
        "Status code reported by the latest server agent check",
    ),
    column(
        "agent_duration",
        "Total duration of the latest server agent check, in milliseconds",
    ),
    column(
        "check_desc",
        "Textual description of the latest health check report for this server",
    ),
    column(
        "agent_desc",
        "Textual description of the latest agent check report for this server",
    ),
    column(
        "check_rise",
        "Number of successful health checks before declaring a server UP (server 'rise' setting)",
    ),
    column(
        "check_fall",
        "Number of failed health checks before declaring a server DOWN (server 'fall' setting)",
    ),
    column(
        "check_health",
        "Current server health check level (0..fall-1=DOWN, fall..rise-1=UP)",
    ),
    column(
        "agent_rise",
        "Number of successful agent checks before declaring a server UP (server 'rise' setting)",
    ),
    column(
        "agent_fall",
        "Number of failed agent checks before declaring a server DOWN (server 'fall' setting)",
    ),
    column(
        "agent_health",
        "Current server agent check level (0..fall-1=DOWN, fall..rise-1=UP)",
    ),
    column(
        "addr",
        "Server's address:port, shown only if show-legends is set, or at levels oper/admin for the CLI",
    ),
    column(
        "cookie",
        "Backend's cookie name or Server's cookie value, shown only if show-legends is set, or at levels oper/admin for the CLI",
    ),
    column("mode", "'mode' setting (tcp/http/health/cli/spop)"),
    column(
        "algo",
        "Backend's load balancing algorithm, shown only if show-legends is set, or at levels oper/admin for the CLI",
    ),
    counter(
        "conn_rate",
        "Number of new connections accepted over the last second on the frontend for this worker process",
        true,
        FE,
    ),
    column(
        "conn_rate_max",
        "Highest value of connections per second observed since the worker process started",
    ),
    counter(
        "conn_tot",
        "Total number of new connections accepted on this frontend since the worker process started",
        true,
        LI | FE,
    ),
    counter(
        "intercepted",
        "Total number of HTTP requests intercepted on the frontend (redirects/stats/services) since the worker process started",
        true,
        FE,
    ),
    counter(
        "dcon",
        "Total number of incoming connections blocked on a listener/frontend by a tcp-request connection rule since the worker process started",
        true,
        LI | FE,
    ),
    counter(
        "dses",
        "Total number of incoming sessions blocked on a listener/frontend by a tcp-request connection rule since the worker process started",
        true,
        LI | FE,
    ),
    counter(
        "wrew",
        "Total number of failed HTTP header rewrites since the worker process started",
        true,
        LI | FE | BE | SV,
    ),
    counter(
        "connect",
        "Total number of outgoing connection attempts on this backend/server since the worker process started",
        true,
        BE | SV,
    ),
    counter(
        "reuse",
        "Total number of reused connection on this backend/server since the worker process started",
        true,
        BE | SV,
    ),
    counter(
        "cache_lookups",
        "Total number of HTTP requests looked up in the cache on this frontend/backend since the worker process started",
        true,
        FE | BE,
    ),
    counter(
        "cache_hits",
        "Total number of HTTP requests not found in the cache on this frontend/backend since the worker process started",
        true,
        FE | BE,
    ),
    column(
        "srv_icur",
        "Current number of idle connections available for reuse on this server",
    ),
    column(
        "src_ilim",
        "Limit on the number of available idle connections on this server (server 'pool_max_conn' directive)",
    ),
    column(
        "qtime_max",
        "Maximum observed time spent in the queue, in milliseconds (backend/server)",
    ),
    column(
        "ctime_max",
        "Maximum observed time spent waiting for a connection to complete, in milliseconds (backend/server)",
    ),
    column(
        "rtime_max",
        "Maximum observed time spent waiting for a server response, in milliseconds (backend/server)",
    ),
    column(
        "ttime_max",
        "Maximum observed total request+response time (request+queue+connect+response+processing), in milliseconds (backend/server)",
    ),
    counter(
        "eint",
        "Total number of internal errors since process started",
        true,
        LI | FE | BE | SV,
    ),
    column("idle_conn_cur", "Current number of unsafe idle connections"),
    column("safe_conn_cur", "Current number of safe idle connections"),
    column("used_conn_cur", "Current number of connections in use"),
    column("need_conn_est", "Estimated needed number of connections"),
    column(
        "uweight",
        "Server's user weight, or sum of active servers' user weights for a backend",
    ),
    column(
        "agg_server_status",
        "Backend's aggregated gauge of servers' status",
    ),
    column(
        "agg_server_check_status",
        "[DEPRECATED] Backend's aggregated gauge of servers' status",
    ),
    column(
        "agg_check_status",
        "Backend's aggregated gauge of servers' state check status",
    ),
    column(
        "srid",
        "Server id revision, to prevent server id reuse mixups",
    ),
    column(
        "sess_other",
        "Total number of sessions other than HTTP since process started",
    ),
    counter(
        "h1sess",
        "Total number of HTTP/1 sessions since process started",
        true,
        FE,
    ),
    counter(
        "h2sess",
        "Total number of HTTP/2 sessions since process started",
        true,
        FE,
    ),
    counter(
        "h3sess",
        "Total number of HTTP/3 sessions since process started",
        true,
        FE,
    ),
    counter(
        "req_other",
        "Total number of sessions other than HTTP processed by this object since the worker process started",
        true,
        FE,
    ),
    counter(
        "h1req",
        "Total number of HTTP/1 sessions processed by this object since the worker process started",
        true,
        FE,
    ),
    counter(
        "h2req",
        "Total number of hTTP/2 sessions processed by this object since the worker process started",
        true,
        FE,
    ),
    counter(
        "h3req",
        "Total number of HTTP/3 sessions processed by this object since the worker process started",
        true,
        FE,
    ),
    column("proto", "Protocol"),
    column(
        "priv_idle_cur",
        "Current number of private idle connections",
    ),
    counter(
        "reqbin",
        "Total number of request bytes received since process started",
        true,
        LI | FE | BE | SV,
    ),
    counter(
        "reqbout",
        "Total number of request bytes sent since process started",
        true,
        LI | FE | BE | SV,
    ),
    counter(
        "resbin",
        "Total number of response bytes received since process started",
        true,
        LI | FE | BE | SV,
    ),
    counter(
        "resbout",
        "Total number of response bytes sent since process started",
        true,
        LI | FE | BE | SV,
    ),
    counter(
        "cache_hint_hits",
        "Total number of HTTP requests for which a 103 Early Hints response was emitted from the cache on this frontend/backend since the worker process started",
        true,
        FE | BE,
    ),
];

/// The place of each column in [`PROXY`].
#[allow(dead_code)] // every column has its place, filled or not
pub(super) mod px {
    pub const PXNAME: usize = 0;
    pub const SVNAME: usize = 1;
    pub const QCUR: usize = 2;
    pub const QMAX: usize = 3;
    pub const SCUR: usize = 4;
    pub const SMAX: usize = 5;
    pub const SLIM: usize = 6;
    pub const STOT: usize = 7;
    pub const BIN: usize = 8;
    pub const BOUT: usize = 9;
    pub const DREQ: usize = 10;
    pub const DRESP: usize = 11;
    pub const EREQ: usize = 12;
    pub const ECON: usize = 13;
    pub const ERESP: usize = 14;
    pub const WRETR: usize = 15;
    pub const WREDIS: usize = 16;
    pub const STATUS: usize = 17;
    pub const WEIGHT: usize = 18;
    pub const ACT: usize = 19;
    pub const BCK: usize = 20;
    pub const CHKFAIL: usize = 21;
    pub const CHKDOWN: usize = 22;
    pub const LASTCHG: usize = 23;
    pub const DOWNTIME: usize = 24;
    pub const QLIMIT: usize = 25;
    pub const PID: usize = 26;
    pub const IID: usize = 27;
    pub const SID: usize = 28;
    pub const THROTTLE: usize = 29;
    pub const LBTOT: usize = 30;
    pub const TRACKED: usize = 31;
    pub const TYPE: usize = 32;
    pub const RATE: usize = 33;
    pub const RATE_LIM: usize = 34;
    pub const RATE_MAX: usize = 35;
    pub const CHECK_STATUS: usize = 36;
    pub const CHECK_CODE: usize = 37;
    pub const CHECK_DURATION: usize = 38;
    pub const HRSP_1XX: usize = 39;
    pub const HRSP_2XX: usize = 40;
    pub const HRSP_3XX: usize = 41;
    pub const HRSP_4XX: usize = 42;
    pub const HRSP_5XX: usize = 43;
    pub const HRSP_OTHER: usize = 44;
    pub const HANAFAIL: usize = 45;
    pub const REQ_RATE: usize = 46;
    pub const REQ_RATE_MAX: usize = 47;
    pub const REQ_TOT: usize = 48;
    pub const CLI_ABRT: usize = 49;
    pub const SRV_ABRT: usize = 50;
    pub const COMP_IN: usize = 51;
    pub const COMP_OUT: usize = 52;
    pub const COMP_BYP: usize = 53;
    pub const COMP_RSP: usize = 54;
    pub const LASTSESS: usize = 55;
    pub const LAST_CHK: usize = 56;
    pub const LAST_AGT: usize = 57;
    pub const QTIME: usize = 58;
    pub const CTIME: usize = 59;
    pub const RTIME: usize = 60;
    pub const TTIME: usize = 61;
    pub const AGENT_STATUS: usize = 62;
    pub const AGENT_CODE: usize = 63;
    pub const AGENT_DURATION: usize = 64;
    pub const CHECK_DESC: usize = 65;
    pub const AGENT_DESC: usize = 66;
    pub const CHECK_RISE: usize = 67;
    pub const CHECK_FALL: usize = 68;
    pub const CHECK_HEALTH: usize = 69;
    pub const AGENT_RISE: usize = 70;
    pub const AGENT_FALL: usize = 71;
    pub const AGENT_HEALTH: usize = 72;
    pub const ADDR: usize = 73;
    pub const COOKIE: usize = 74;
    pub const MODE: usize = 75;
    pub const ALGO: usize = 76;
    pub const CONN_RATE: usize = 77;
    pub const CONN_RATE_MAX: usize = 78;
    pub const CONN_TOT: usize = 79;
    pub const INTERCEPTED: usize = 80;
    pub const DCON: usize = 81;
    pub const DSES: usize = 82;
    pub const WREW: usize = 83;
    pub const CONNECT: usize = 84;
    pub const REUSE: usize = 85;
    pub const CACHE_LOOKUPS: usize = 86;
    pub const CACHE_HITS: usize = 87;
    pub const SRV_ICUR: usize = 88;
    pub const SRV_ILIM: usize = 89;
    pub const QT_MAX: usize = 90;
    pub const CT_MAX: usize = 91;
    pub const RT_MAX: usize = 92;
    pub const TT_MAX: usize = 93;
    pub const EINT: usize = 94;
    pub const IDLE_CONN_CUR: usize = 95;
    pub const SAFE_CONN_CUR: usize = 96;
    pub const USED_CONN_CUR: usize = 97;
    pub const NEED_CONN_EST: usize = 98;
    pub const UWEIGHT: usize = 99;
    pub const AGG_SRV_STATUS: usize = 100;
    pub const AGG_SRV_CHECK_STATUS: usize = 101;
    pub const AGG_CHECK_STATUS: usize = 102;
    pub const SRID: usize = 103;
    pub const SESS_OTHER: usize = 104;
    pub const H1SESS: usize = 105;
    pub const H2SESS: usize = 106;
    pub const H3SESS: usize = 107;
    pub const REQ_OTHER: usize = 108;
    pub const H1REQ: usize = 109;
    pub const H2REQ: usize = 110;
    pub const H3REQ: usize = 111;
    pub const PROTO: usize = 112;
    pub const PRIV_IDLE_CUR: usize = 113;
    pub const REQ_IN: usize = 114;
    pub const REQ_OUT: usize = 115;
    pub const RES_IN: usize = 116;
    pub const RES_OUT: usize = 117;
    pub const CACHE_HINT_HITS: usize = 118;
}

/// The fields of `show info`.
pub(super) const INFO: &[(&str, &str)] = &[
    ("Name", "Product name"),
    ("Version", "Product version"),
    ("Release_date", "Date of latest source code update"),
    ("Nbthread", "Number of started threads (global.nbthread)"),
    (
        "Nbproc",
        "Number of started worker processes (historical, always 1)",
    ),
    ("Process_num", "Relative worker process number (1)"),
    ("Pid", "This worker process identifier for the system"),
    (
        "Uptime",
        "How long ago this worker process was started (days+hours+minutes+seconds)",
    ),
    (
        "Uptime_sec",
        "How long ago this worker process was started (seconds)",
    ),
    (
        "Memmax_MB",
        "Worker process's hard limit on memory usage in MB (-m on command line)",
    ),
    (
        "PoolAlloc_MB",
        "Amount of memory allocated in pools (in MB)",
    ),
    (
        "PoolUsed_MB",
        "Amount of pool memory currently used (in MB)",
    ),
    (
        "PoolFailed",
        "Number of failed pool allocations since this worker was started",
    ),
    (
        "Ulimit-n",
        "Hard limit on the number of per-process file descriptors",
    ),
    ("Maxsock", "Hard limit on the number of per-process sockets"),
    (
        "Maxconn",
        "Hard limit on the number of per-process connections (configured or imposed by Ulimit-n)",
    ),
    (
        "Hard_maxconn",
        "Hard limit on the number of per-process connections (imposed by Memmax_MB or Ulimit-n)",
    ),
    (
        "CurrConns",
        "Current number of connections on this worker process",
    ),
    (
        "CumConns",
        "Total number of connections on this worker process since started",
    ),
    (
        "CumReq",
        "Total number of requests on this worker process since started",
    ),
    (
        "MaxSslConns",
        "Hard limit on the number of per-process SSL endpoints (front+back), 0=unlimited",
    ),
    (
        "CurrSslConns",
        "Current number of SSL endpoints on this worker process (front+back)",
    ),
    (
        "CumSslConns",
        "Total number of SSL endpoints on this worker process since started (front+back)",
    ),
    (
        "Maxpipes",
        "Hard limit on the number of pipes for splicing, 0=unlimited",
    ),
    (
        "PipesUsed",
        "Current number of pipes in use in this worker process",
    ),
    (
        "PipesFree",
        "Current number of allocated and available pipes in this worker process",
    ),
    (
        "ConnRate",
        "Number of front connections created on this worker process over the last second",
    ),
    (
        "ConnRateLimit",
        "Hard limit for ConnRate (global.maxconnrate)",
    ),
    (
        "MaxConnRate",
        "Highest ConnRate reached on this worker process since started (in connections per second)",
    ),
    (
        "SessRate",
        "Number of sessions created on this worker process over the last second",
    ),
    (
        "SessRateLimit",
        "Hard limit for SessRate (global.maxsessrate)",
    ),
    (
        "MaxSessRate",
        "Highest SessRate reached on this worker process since started (in sessions per second)",
    ),
    (
        "SslRate",
        "Number of SSL connections created on this worker process over the last second",
    ),
    ("SslRateLimit", "Hard limit for SslRate (global.maxsslrate)"),
    (
        "MaxSslRate",
        "Highest SslRate reached on this worker process since started (in connections per second)",
    ),
    (
        "SslFrontendKeyRate",
        "Number of SSL keys created on frontends in this worker process over the last second",
    ),
    (
        "SslFrontendMaxKeyRate",
        "Highest SslFrontendKeyRate reached on this worker process since started (in SSL keys per second)",
    ),
    (
        "SslFrontendSessionReuse_pct",
        "Percent of frontend SSL connections which did not require a new key",
    ),
    (
        "SslBackendKeyRate",
        "Number of SSL keys created on backends in this worker process over the last second",
    ),
    (
        "SslBackendMaxKeyRate",
        "Highest SslBackendKeyRate reached on this worker process since started (in SSL keys per second)",
    ),
    (
        "SslCacheLookups",
        "Total number of SSL session ID lookups in the SSL session cache on this worker since started",
    ),
    (
        "SslCacheMisses",
        "Total number of SSL session ID lookups that didn't find a session in the SSL session cache on this worker since started",
    ),
    (
        "CompressBpsIn",
        "Number of bytes submitted to the HTTP compressor in this worker process over the last second",
    ),
    (
        "CompressBpsOut",
        "Number of bytes emitted by the HTTP compressor in this worker process over the last second",
    ),
    (
        "CompressBpsRateLim",
        "Limit of CompressBpsOut beyond which HTTP compression is automatically disabled",
    ),
    (
        "ZlibMemUsage",
        "Amount of memory currently used by HTTP compression on the current worker process (in bytes)",
    ),
    (
        "MaxZlibMemUsage",
        "Limit on the amount of memory used by HTTP compression above which it is automatically disabled (in bytes, see global.maxzlibmem)",
    ),
    (
        "Tasks",
        "Total number of tasks in the current worker process (active + sleeping)",
    ),
    (
        "Run_queue",
        "Total number of active tasks+tasklets in the current worker process",
    ),
    (
        "Idle_pct",
        "Percentage of last second spent waiting in the current worker thread",
    ),
    ("node", "Node name (global.node)"),
    ("description", "Node description (global.description)"),
    (
        "Stopping",
        "1 if the worker process is currently stopping, otherwise zero",
    ),
    (
        "Jobs",
        "Current number of active jobs on the current worker process (frontend connections, master connections, listeners)",
    ),
    (
        "Unstoppable Jobs",
        "Current number of unstoppable jobs on the current worker process (master connections)",
    ),
    (
        "Listeners",
        "Current number of active listeners on the current worker process",
    ),
    (
        "ActivePeers",
        "Current number of verified active peers connections on the current worker process",
    ),
    (
        "ConnectedPeers",
        "Current number of peers having passed the connection step on the current worker process",
    ),
    (
        "DroppedLogs",
        "Total number of dropped logs for current worker process since started",
    ),
    (
        "BusyPolling",
        "1 if busy-polling is currently in use on the worker process, otherwise zero (config.busy-polling)",
    ),
    (
        "FailedResolutions",
        "Total number of failed DNS resolutions in current worker process since started",
    ),
    (
        "TotalBytesOut",
        "Total number of bytes emitted by current worker process since started",
    ),
    (
        "TotalSplicedBytesOut",
        "Total number of bytes emitted by current worker process through a kernel pipe since started",
    ),
    (
        "BytesOutRate",
        "Number of bytes emitted by current worker process over the last second",
    ),
    (
        "DebugCommandsIssued",
        "Number of debug commands issued on this process (anything > 0 is unsafe)",
    ),
    (
        "CumRecvLogs",
        "Total number of log messages received by log-forwarding listeners on this worker process since started",
    ),
    ("Build info", "Build info"),
    (
        "Memmax_bytes",
        "Worker process's hard limit on memory usage in bytes (-m on command line)",
    ),
    (
        "PoolAlloc_bytes",
        "Amount of memory allocated in pools (in bytes)",
    ),
    (
        "PoolUsed_bytes",
        "Amount of pool memory currently used (in bytes)",
    ),
    ("Start_time_sec", "Start time in seconds"),
    ("Tainted", "Experimental features used"),
    ("TotalWarnings", "Total warnings issued"),
    (
        "MaxconnReached",
        "Number of times an accepted connection resulted in Maxconn being reached",
    ),
    (
        "BootTime_ms",
        "How long ago it took to parse and process the config before being ready (milliseconds)",
    ),
    (
        "Niced_tasks",
        "Total number of active tasks+tasklets in the current worker process (Run_queue) that are niced",
    ),
    (
        "CurrStreams",
        "Current number of streams on this worker process",
    ),
    (
        "CumStreams",
        "Total number of streams created on this worker process since started",
    ),
    (
        "BlockedTrafficWarnings",
        "Total number of warnings issued about traffic being blocked by too slow a task",
    ),
    (
        "PatternsAdded",
        "Total number of patterns added (acl/map entries)",
    ),
    (
        "PatternsFreed",
        "Total number of patterns freed (acl/map entries)",
    ),
    (
        "NbThreadGroups",
        "Number of started thread groups (global.thread-groups)",
    ),
    (
        "Master_id",
        "Unique identifier of the master process, preserved across reloads (master-worker mode only)",
    ),
    (
        "Worker_id",
        "Unique identifier of this worker process, renewed on each reload unless set with global 'worker-id'",
    ),
    (
        "FipsMode",
        "1 if the loaded SSL library is currently running in FIPS mode, otherwise zero",
    ),
];

/// The place of each field in [`INFO`].
#[allow(dead_code)]
pub(super) mod inf {
    pub const NAME: usize = 0;
    pub const VERSION: usize = 1;
    pub const RELEASE_DATE: usize = 2;
    pub const NBTHREAD: usize = 3;
    pub const NBPROC: usize = 4;
    pub const PROCESS_NUM: usize = 5;
    pub const PID: usize = 6;
    pub const UPTIME: usize = 7;
    pub const UPTIME_SEC: usize = 8;
    pub const MEMMAX_MB: usize = 9;
    pub const POOL_ALLOC_MB: usize = 10;
    pub const POOL_USED_MB: usize = 11;
    pub const POOL_FAILED: usize = 12;
    pub const ULIMIT_N: usize = 13;
    pub const MAXSOCK: usize = 14;
    pub const MAXCONN: usize = 15;
    pub const HARD_MAXCONN: usize = 16;
    pub const CURR_CONN: usize = 17;
    pub const CUM_CONN: usize = 18;
    pub const CUM_REQ: usize = 19;
    pub const MAX_SSL_CONNS: usize = 20;
    pub const CURR_SSL_CONNS: usize = 21;
    pub const CUM_SSL_CONNS: usize = 22;
    pub const MAXPIPES: usize = 23;
    pub const PIPES_USED: usize = 24;
    pub const PIPES_FREE: usize = 25;
    pub const CONN_RATE: usize = 26;
    pub const CONN_RATE_LIMIT: usize = 27;
    pub const MAX_CONN_RATE: usize = 28;
    pub const SESS_RATE: usize = 29;
    pub const SESS_RATE_LIMIT: usize = 30;
    pub const MAX_SESS_RATE: usize = 31;
    pub const SSL_RATE: usize = 32;
    pub const SSL_RATE_LIMIT: usize = 33;
    pub const MAX_SSL_RATE: usize = 34;
    pub const SSL_FRONTEND_KEY_RATE: usize = 35;
    pub const SSL_FRONTEND_MAX_KEY_RATE: usize = 36;
    pub const SSL_FRONTEND_SESSION_REUSE_PCT: usize = 37;
    pub const SSL_BACKEND_KEY_RATE: usize = 38;
    pub const SSL_BACKEND_MAX_KEY_RATE: usize = 39;
    pub const SSL_CACHE_LOOKUPS: usize = 40;
    pub const SSL_CACHE_MISSES: usize = 41;
    pub const COMPRESS_BPS_IN: usize = 42;
    pub const COMPRESS_BPS_OUT: usize = 43;
    pub const COMPRESS_BPS_RATE_LIM: usize = 44;
    pub const ZLIB_MEM_USAGE: usize = 45;
    pub const MAX_ZLIB_MEM_USAGE: usize = 46;
    pub const TASKS: usize = 47;
    pub const RUN_QUEUE: usize = 48;
    pub const IDLE_PCT: usize = 49;
    pub const NODE: usize = 50;
    pub const DESCRIPTION: usize = 51;
    pub const STOPPING: usize = 52;
    pub const JOBS: usize = 53;
    pub const UNSTOPPABLE_JOBS: usize = 54;
    pub const LISTENERS: usize = 55;
    pub const ACTIVE_PEERS: usize = 56;
    pub const CONNECTED_PEERS: usize = 57;
    pub const DROPPED_LOGS: usize = 58;
    pub const BUSY_POLLING: usize = 59;
    pub const FAILED_RESOLUTIONS: usize = 60;
    pub const TOTAL_BYTES_OUT: usize = 61;
    pub const TOTAL_SPLICED_BYTES_OUT: usize = 62;
    pub const BYTES_OUT_RATE: usize = 63;
    pub const DEBUG_COMMANDS_ISSUED: usize = 64;
    pub const CUM_LOG_MSGS: usize = 65;
    pub const BUILD_INFO: usize = 66;
    pub const MEMMAX_BYTES: usize = 67;
    pub const POOL_ALLOC_BYTES: usize = 68;
    pub const POOL_USED_BYTES: usize = 69;
    pub const START_TIME_SEC: usize = 70;
    pub const TAINTED: usize = 71;
    pub const WARNINGS: usize = 72;
    pub const MAXCONN_REACHED: usize = 73;
    pub const BOOTTIME_MS: usize = 74;
    pub const NICED_TASKS: usize = 75;
    pub const CURR_STRM: usize = 76;
    pub const CUM_STRM: usize = 77;
    pub const WARN_BLOCKED: usize = 78;
    pub const PATTERNS_ADDED: usize = 79;
    pub const PATTERNS_FREED: usize = 80;
    pub const NBTGROUPS: usize = 81;
    pub const MASTER_ID: usize = 82;
    pub const WORKER_ID: usize = 83;
    pub const FIPS_MODE: usize = 84;
}

/// A column of a protocol: whether it is a gauge, not a counter.
pub(super) type Extra = (&'static str, &'static str, bool);

pub(super) const H2: &[Extra] = &[
    (
        "h2_headers_rcvd",
        "Total number of received HEADERS frames",
        false,
    ),
    (
        "h2_data_rcvd",
        "Total number of received DATA frames",
        false,
    ),
    (
        "h2_settings_rcvd",
        "Total number of received SETTINGS frames",
        false,
    ),
    (
        "h2_rst_stream_rcvd",
        "Total number of received RST_STREAM frames",
        false,
    ),
    (
        "h2_goaway_rcvd",
        "Total number of received GOAWAY frames",
        false,
    ),
    (
        "h2_detected_conn_protocol_errors",
        "Total number of connection protocol errors",
        false,
    ),
    (
        "h2_detected_strm_protocol_errors",
        "Total number of stream protocol errors",
        false,
    ),
    (
        "h2_rst_stream_resp",
        "Total number of RST_STREAM sent on detected error",
        false,
    ),
    (
        "h2_goaway_resp",
        "Total number of GOAWAY sent on detected error",
        false,
    ),
    (
        "h2_open_connections",
        "Count of currently open connections",
        true,
    ),
    (
        "h2_backend_open_streams",
        "Count of currently open streams",
        true,
    ),
    ("h2_total_connections", "Total number of connections", false),
    ("h2_backend_total_streams", "Total number of streams", false),
];

pub(super) const SSL: &[Extra] = &[
    (
        "ssl_sess",
        "Total number of ssl sessions established",
        false,
    ),
    (
        "ssl_reused_sess",
        "Total number of ssl sessions reused",
        false,
    ),
    (
        "ssl_failed_handshake",
        "Total number of failed handshake",
        false,
    ),
    (
        "ssl_ocsp_staple",
        "Total number of stapled OCSP responses",
        false,
    ),
    (
        "ssl_failed_ocsp_staple",
        "Total number of failed OCSP stapling (expired or error)",
        false,
    ),
];

pub(super) const H3: &[Extra] = &[
    ("h3_data", "Total number of DATA frames received", false),
    (
        "h3_headers",
        "Total number of HEADERS frames received",
        false,
    ),
    (
        "h3_cancel_push",
        "Total number of CANCEL_PUSH frames received",
        false,
    ),
    (
        "h3_push_promise",
        "Total number of PUSH_PROMISE frames received",
        false,
    ),
    (
        "h3_max_push_id",
        "Total number of MAX_PUSH_ID frames received",
        false,
    ),
    ("h3_goaway", "Total number of GOAWAY frames received", false),
    (
        "h3_settings",
        "Total number of SETTINGS frames received",
        false,
    ),
    (
        "h3_no_error",
        "Total number of H3_NO_ERROR errors received",
        false,
    ),
    (
        "h3_general_protocol_error",
        "Total number of H3_GENERAL_PROTOCOL_ERROR errors received",
        false,
    ),
    (
        "h3_internal_error",
        "Total number of H3_INTERNAL_ERROR errors received",
        false,
    ),
    (
        "h3_stream_creation_error",
        "Total number of H3_STREAM_CREATION_ERROR errors received",
        false,
    ),
    (
        "h3_closed_critical_stream",
        "Total number of H3_CLOSED_CRITICAL_STREAM errors received",
        false,
    ),
    (
        "h3_frame_unexpected",
        "Total number of H3_FRAME_UNEXPECTED errors received",
        false,
    ),
    (
        "h3_frame_error",
        "Total number of H3_FRAME_ERROR errors received",
        false,
    ),
    (
        "h3_excessive_load",
        "Total number of H3_EXCESSIVE_LOAD errors received",
        false,
    ),
    (
        "h3_id_error",
        "Total number of H3_ID_ERROR errors received",
        false,
    ),
    (
        "h3_settings_error",
        "Total number of H3_SETTINGS_ERROR errors received",
        false,
    ),
    (
        "h3_missing_settings",
        "Total number of H3_MISSING_SETTINGS errors received",
        false,
    ),
    (
        "h3_request_rejected",
        "Total number of H3_REQUEST_REJECTED errors received",
        false,
    ),
    (
        "h3_request_cancelled",
        "Total number of H3_REQUEST_CANCELLED errors received",
        false,
    ),
    (
        "h3_request_incomplete",
        "Total number of H3_REQUEST_INCOMPLETE errors received",
        false,
    ),
    (
        "h3_message_error",
        "Total number of H3_MESSAGE_ERROR errors received",
        false,
    ),
    (
        "h3_connect_error",
        "Total number of H3_CONNECT_ERROR errors received",
        false,
    ),
    (
        "h3_version_fallback",
        "Total number of H3_VERSION_FALLBACK errors received",
        false,
    ),
    (
        "pack_decompression_failed",
        "Total number of QPACK_DECOMPRESSION_FAILED errors received",
        false,
    ),
    (
        "qpack_encoder_stream_error",
        "Total number of QPACK_ENCODER_STREAM_ERROR errors received",
        false,
    ),
    (
        "qpack_decoder_stream_error",
        "Total number of QPACK_DECODER_STREAM_ERROR errors received",
        false,
    ),
];

pub(super) const QUIC: &[Extra] = &[
    (
        "quic_rxbuf_full",
        "Total number of cancelled reception due to full receiver buffer",
        false,
    ),
    ("quic_dropped_pkt", "Total number of dropped packets", false),
    (
        "quic_dropped_pkt_bufoverrun",
        "Total number of dropped packets because of buffer overrun",
        false,
    ),
    (
        "quic_dropped_parsing_pkt",
        "Total number of dropped packets upon parsing error",
        false,
    ),
    (
        "quic_socket_full",
        "Total number of EAGAIN error on sendto() calls",
        false,
    ),
    (
        "quic_sendto_err",
        "Total number of error on sendto() calls, EAGAIN excepted",
        false,
    ),
    (
        "quic_sendto_err_unknwn",
        "Total number of error on sendto() calls not explicitly listed",
        false,
    ),
    ("quic_sent_pkt", "Total number of sent packets", false),
    ("quic_lost_pkt", "Total number of lost sent packets", false),
    (
        "quic_too_short_dgram",
        "Total number of too short dgrams with Initial packets",
        false,
    ),
    ("quic_retry_sent", "Total number of Retry sent", false),
    (
        "quic_retry_validated",
        "Total number of validated Retry tokens",
        false,
    ),
    (
        "quic_retry_error",
        "Total number of Retry tokens errors",
        false,
    ),
    (
        "quic_half_open_conn",
        "Total number of half open connections",
        true,
    ),
    (
        "quic_hdshk_fail",
        "Total number of handshake failures",
        false,
    ),
    (
        "quic_stless_rst_sent",
        "Total number of stateless reset packet sent",
        false,
    ),
    (
        "quic_conn_migration_done",
        "Total number of connection migration proceeded",
        false,
    ),
    (
        "quic_transp_err_no_error",
        "Total number of NO_ERROR errors received",
        false,
    ),
    (
        "quic_transp_err_internal_error",
        "Total number of INTERNAL_ERROR errors received",
        false,
    ),
    (
        "quic_transp_err_connection_refused",
        "Total number of CONNECTION_REFUSED errors received",
        false,
    ),
    (
        "quic_transp_err_flow_control_error",
        "Total number of FLOW_CONTROL_ERROR errors received",
        false,
    ),
    (
        "quic_transp_err_stream_limit_error",
        "Total number of STREAM_LIMIT_ERROR errors received",
        false,
    ),
    (
        "quic_transp_err_stream_state_error",
        "Total number of STREAM_STATE_ERROR errors received",
        false,
    ),
    (
        "quic_transp_err_final_size_error",
        "Total number of FINAL_SIZE_ERROR errors received",
        false,
    ),
    (
        "quic_transp_err_frame_encoding_error",
        "Total number of FRAME_ENCODING_ERROR errors received",
        false,
    ),
    (
        "quic_transp_err_transport_parameter_error",
        "Total number of TRANSPORT_PARAMETER_ERROR errors received",
        false,
    ),
    (
        "quic_transp_err_connection_id_limit",
        "Total number of CONNECTION_ID_LIMIT_ERROR errors received",
        false,
    ),
    (
        "quic_transp_err_protocol_violation_error",
        "Total number of PROTOCOL_VIOLATION errors received",
        false,
    ),
    (
        "quic_transp_err_invalid_token",
        "Total number of INVALID_TOKEN errors received",
        false,
    ),
    (
        "quic_transp_err_application_error",
        "Total number of APPLICATION_ERROR errors received",
        false,
    ),
    (
        "quic_transp_err_crypto_buffer_exceeded",
        "Total number of CRYPTO_BUFFER_EXCEEDED errors received",
        false,
    ),
    (
        "quic_transp_err_key_update_error",
        "Total number of KEY_UPDATE_ERROR errors received",
        false,
    ),
    (
        "quic_transp_err_aead_limit_reached",
        "Total number of AEAD_LIMIT_REACHED errors received",
        false,
    ),
    (
        "quic_transp_err_no_viable_path",
        "Total number of NO_VIABLE_PATH errors received",
        false,
    ),
    (
        "quic_transp_err_crypto_error",
        "Total number of CRYPTO_ERROR errors received",
        false,
    ),
    (
        "quic_transp_err_unknown_error",
        "Total number of UNKNOWN_ERROR errors received",
        false,
    ),
    (
        "quic_data_blocked",
        "Total number of received DATA_BLOCKED frames",
        false,
    ),
    (
        "quic_stream_data_blocked",
        "Total number of received STREAM_DATA_BLOCKED frames",
        false,
    ),
    (
        "quic_streams_blocked_bidi",
        "Total number of received STREAMS_BLOCKED_BIDI frames",
        false,
    ),
    (
        "quic_streams_blocked_uni",
        "Total number of received STREAMS_BLOCKED_UNI frames",
        false,
    ),
    (
        "quic_ncbuf_gap_limit",
        "Total number of failures to add to ncbuf because of gap size limit",
        false,
    ),
];

pub(super) const H1: &[Extra] = &[
    (
        "h1_open_connections",
        "Count of currently open connections",
        true,
    ),
    ("h1_open_streams", "Count of currently open streams", true),
    ("h1_total_connections", "Total number of connections", false),
    ("h1_total_streams", "Total number of streams", false),
    ("h1_bytes_in", "Total number of bytes received", false),
    ("h1_bytes_out", "Total number of bytes send", false),
    (
        "h1_spliced_bytes_in",
        "Total number of bytes received using kernel splicing",
        false,
    ),
    (
        "h1_spliced_bytes_out",
        "Total number of bytes sendusing kernel splicing",
        false,
    ),
];
