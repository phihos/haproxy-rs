//! The names of what `show info` and a script's `core.get_info()` say of the process, in C's order.

/// The fields of `show info`.
pub const INFO: &[(&str, &str)] = &[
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
pub mod inf {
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
