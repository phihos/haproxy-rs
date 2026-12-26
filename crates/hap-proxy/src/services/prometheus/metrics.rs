//! Which columns of the statistics and which fields of `show info` are exported, under which
//! names (`stat_cols_px` and `stat_cols_info`: the `alt_name`s and `cap`s).

use crate::cli::stats::columns::{BE, FE, LI, SV, inf, px};

/// Column, name and who has it, in the order of the columns.
pub(super) const PROXY: &[(usize, &str, u8)] = &[
    (px::QCUR, "current_queue", BE | SV),
    (px::QMAX, "max_queue", BE | SV),
    (px::SCUR, "current_sessions", LI | FE | BE | SV),
    (px::SMAX, "max_sessions", LI | FE | BE | SV),
    (px::SLIM, "limit_sessions", LI | FE | BE | SV),
    (px::STOT, "sessions_total", LI | FE | BE | SV),
    (px::BIN, "bytes_in_total", LI | FE | BE | SV),
    (px::BOUT, "bytes_out_total", LI | FE | BE | SV),
    (px::DREQ, "requests_denied_total", LI | FE | BE),
    (px::DRESP, "responses_denied_total", LI | FE | BE | SV),
    (px::EREQ, "request_errors_total", LI | FE),
    (px::ECON, "connection_errors_total", BE | SV),
    (px::ERESP, "response_errors_total", BE | SV),
    (px::WRETR, "retry_warnings_total", BE | SV),
    (px::WREDIS, "redispatch_warnings_total", BE | SV),
    (px::STATUS, "status", LI | FE | BE | SV),
    (px::WEIGHT, "weight", BE | SV),
    (px::ACT, "active_servers", BE | SV),
    (px::BCK, "backup_servers", BE | SV),
    (px::CHKFAIL, "check_failures_total", SV),
    (px::CHKDOWN, "check_up_down_total", BE | SV),
    (px::LASTCHG, "check_last_change_seconds", BE | SV),
    (px::DOWNTIME, "downtime_seconds_total", BE | SV),
    (px::QLIMIT, "queue_limit", SV),
    (px::THROTTLE, "current_throttle", SV),
    (px::LBTOT, "loadbalanced_total", BE | SV),
    (px::RATE, "current_session_rate", FE | BE | SV),
    (px::RATE_LIM, "limit_session_rate", FE),
    (px::RATE_MAX, "max_session_rate", FE | BE | SV),
    (px::CHECK_STATUS, "check_status", SV),
    (px::CHECK_CODE, "check_code", SV),
    (px::CHECK_DURATION, "check_duration_seconds", SV),
    (px::HRSP_1XX, "http_responses_total", FE | BE | SV),
    (px::HRSP_2XX, "http_responses_total", FE | BE | SV),
    (px::HRSP_3XX, "http_responses_total", FE | BE | SV),
    (px::HRSP_4XX, "http_responses_total", FE | BE | SV),
    (px::HRSP_5XX, "http_responses_total", FE | BE | SV),
    (px::HRSP_OTHER, "http_responses_total", FE | BE | SV),
    (px::REQ_RATE_MAX, "http_requests_rate_max", FE),
    (px::REQ_TOT, "http_requests_total", FE | BE | SV),
    (px::CLI_ABRT, "client_aborts_total", BE | SV),
    (px::SRV_ABRT, "server_aborts_total", BE | SV),
    (px::COMP_IN, "http_comp_bytes_in_total", FE | BE),
    (px::COMP_OUT, "http_comp_bytes_out_total", FE | BE),
    (px::COMP_BYP, "http_comp_bytes_bypassed_total", FE | BE),
    (px::COMP_RSP, "http_comp_responses_total", FE | BE),
    (px::LASTSESS, "last_session_seconds", BE | SV),
    (px::QTIME, "queue_time_average_seconds", BE | SV),
    (px::CTIME, "connect_time_average_seconds", BE | SV),
    (px::RTIME, "response_time_average_seconds", BE | SV),
    (px::TTIME, "total_time_average_seconds", BE | SV),
    (px::AGENT_STATUS, "agent_status", SV),
    (px::AGENT_CODE, "agent_code", SV),
    (px::AGENT_DURATION, "agent_duration_seconds", SV),
    (px::CONN_RATE_MAX, "connections_rate_max", FE),
    (px::CONN_TOT, "connections_total", LI | FE),
    (px::INTERCEPTED, "intercepted_requests_total", FE),
    (px::DCON, "denied_connections_total", LI | FE),
    (px::DSES, "denied_sessions_total", LI | FE),
    (px::WREW, "failed_header_rewriting_total", LI | FE | BE | SV),
    (px::CONNECT, "connection_attempts_total", BE | SV),
    (px::REUSE, "connection_reuses_total", BE | SV),
    (px::CACHE_LOOKUPS, "http_cache_lookups_total", FE | BE),
    (px::CACHE_HITS, "http_cache_hits_total", FE | BE),
    (px::SRV_ICUR, "idle_connections_current", SV),
    (px::SRV_ILIM, "idle_connections_limit", SV),
    (px::QT_MAX, "max_queue_time_seconds", BE | SV),
    (px::CT_MAX, "max_connect_time_seconds", BE | SV),
    (px::RT_MAX, "max_response_time_seconds", BE | SV),
    (px::TT_MAX, "max_total_time_seconds", BE | SV),
    (px::EINT, "internal_errors_total", LI | FE | BE | SV),
    (px::IDLE_CONN_CUR, "unsafe_idle_connections_current", SV),
    (px::SAFE_CONN_CUR, "safe_idle_connections_current", SV),
    (px::USED_CONN_CUR, "used_connections_current", SV),
    (px::NEED_CONN_EST, "need_connections_current", SV),
    (px::UWEIGHT, "uweight", BE | SV),
    (px::AGG_SRV_STATUS, "agg_server_status", BE),
    (px::AGG_SRV_CHECK_STATUS, "agg_server_check_status", BE),
    (px::AGG_CHECK_STATUS, "agg_check_status", BE),
    (px::PRIV_IDLE_CUR, "private_idle_connections_current", SV),
    (px::REQ_IN, "req_bytes_in_total", LI | FE | BE | SV),
    (px::REQ_OUT, "req_bytes_out_total", LI | FE | BE | SV),
    (px::RES_IN, "res_bytes_in_total", LI | FE | BE | SV),
    (px::RES_OUT, "res_bytes_out_total", LI | FE | BE | SV),
    (px::CACHE_HINT_HITS, "http_cache_hint_hits_total", FE | BE),
];

/// What the help of a column says where the statistics' description is not used
/// (`promex_st_metric_desc`).
pub(super) fn help(column: usize) -> Option<&'static str> {
    Some(match column {
        px::STATUS => "Current status of the service, per state label value.",
        px::CHECK_STATUS => "Status of last health check, per state label value.",
        px::CHECK_CODE => "layer5-7 code, if available of the last health check.",
        px::CHECK_DURATION => "Total duration of the latest server health check, in seconds.",
        px::QTIME => "Avg. queue time for last 1024 successful connections.",
        px::CTIME => "Avg. connect time for last 1024 successful connections.",
        px::RTIME => "Avg. response time for last 1024 successful connections.",
        px::TTIME => "Avg. total time for last 1024 successful connections.",
        px::AGENT_STATUS => "Status of last agent check, per state label value.",
        px::AGENT_DURATION => "Total duration of the latest server agent check, in seconds.",
        px::QT_MAX => "Maximum observed time spent in the queue",
        px::CT_MAX => "Maximum observed time spent waiting for a connection to complete",
        px::RT_MAX => "Maximum observed time spent waiting for a server response",
        px::TT_MAX => {
            "Maximum observed total request+response time \
             (request+queue+connect+response+processing)"
        }
        _ => return None,
    })
}

/// Field of `show info` and name, in the order of the fields.
pub(super) const INFO: &[(usize, &str)] = &[
    (inf::NBTHREAD, "nbthread"),
    (inf::NBPROC, "nbproc"),
    (inf::PROCESS_NUM, "relative_process_id"),
    (inf::UPTIME_SEC, "uptime_seconds"),
    (inf::POOL_FAILED, "pool_failures_total"),
    (inf::ULIMIT_N, "max_fds"),
    (inf::MAXSOCK, "max_sockets"),
    (inf::MAXCONN, "max_connections"),
    (inf::HARD_MAXCONN, "hard_max_connections"),
    (inf::CURR_CONN, "current_connections"),
    (inf::CUM_CONN, "connections_total"),
    (inf::CUM_REQ, "requests_total"),
    (inf::MAX_SSL_CONNS, "max_ssl_connections"),
    (inf::CURR_SSL_CONNS, "current_ssl_connections"),
    (inf::CUM_SSL_CONNS, "ssl_connections_total"),
    (inf::MAXPIPES, "max_pipes"),
    (inf::PIPES_USED, "pipes_used_total"),
    (inf::PIPES_FREE, "pipes_free_total"),
    (inf::CONN_RATE, "current_connection_rate"),
    (inf::CONN_RATE_LIMIT, "limit_connection_rate"),
    (inf::MAX_CONN_RATE, "max_connection_rate"),
    (inf::SESS_RATE, "current_session_rate"),
    (inf::SESS_RATE_LIMIT, "limit_session_rate"),
    (inf::MAX_SESS_RATE, "max_session_rate"),
    (inf::SSL_RATE, "current_ssl_rate"),
    (inf::SSL_RATE_LIMIT, "limit_ssl_rate"),
    (inf::MAX_SSL_RATE, "max_ssl_rate"),
    (inf::SSL_FRONTEND_KEY_RATE, "current_frontend_ssl_key_rate"),
    (inf::SSL_FRONTEND_MAX_KEY_RATE, "max_frontend_ssl_key_rate"),
    (inf::SSL_FRONTEND_SESSION_REUSE_PCT, "frontend_ssl_reuse"),
    (inf::SSL_BACKEND_KEY_RATE, "current_backend_ssl_key_rate"),
    (inf::SSL_BACKEND_MAX_KEY_RATE, "max_backend_ssl_key_rate"),
    (inf::SSL_CACHE_LOOKUPS, "ssl_cache_lookups_total"),
    (inf::SSL_CACHE_MISSES, "ssl_cache_misses_total"),
    (inf::COMPRESS_BPS_IN, "http_comp_bytes_in_total"),
    (inf::COMPRESS_BPS_OUT, "http_comp_bytes_out_total"),
    (inf::COMPRESS_BPS_RATE_LIM, "limit_http_comp"),
    (inf::ZLIB_MEM_USAGE, "current_zlib_memory"),
    (inf::MAX_ZLIB_MEM_USAGE, "max_zlib_memory"),
    (inf::TASKS, "current_tasks"),
    (inf::RUN_QUEUE, "current_run_queue"),
    (inf::IDLE_PCT, "idle_time_percent"),
    (inf::NODE, "node"),
    (inf::DESCRIPTION, "description"),
    (inf::STOPPING, "stopping"),
    (inf::JOBS, "jobs"),
    (inf::UNSTOPPABLE_JOBS, "unstoppable_jobs"),
    (inf::LISTENERS, "listeners"),
    (inf::ACTIVE_PEERS, "active_peers"),
    (inf::CONNECTED_PEERS, "connected_peers"),
    (inf::DROPPED_LOGS, "dropped_logs_total"),
    (inf::BUSY_POLLING, "busy_polling_enabled"),
    (inf::FAILED_RESOLUTIONS, "failed_resolutions"),
    (inf::TOTAL_BYTES_OUT, "bytes_out_total"),
    (inf::TOTAL_SPLICED_BYTES_OUT, "spliced_bytes_out_total"),
    (inf::BYTES_OUT_RATE, "bytes_out_rate"),
    (inf::CUM_LOG_MSGS, "recv_logs_total"),
    (inf::BUILD_INFO, "build_info"),
    (inf::MEMMAX_BYTES, "max_memory_bytes"),
    (inf::POOL_ALLOC_BYTES, "pool_allocated_bytes"),
    (inf::POOL_USED_BYTES, "pool_used_bytes"),
    (inf::START_TIME_SEC, "start_time_seconds"),
    (inf::WARNINGS, "total_warnings"),
    (inf::PATTERNS_ADDED, "patterns_added_total"),
    (inf::PATTERNS_FREED, "patterns_freed_total"),
    (inf::NBTGROUPS, "nb_thread_groups"),
    (inf::MASTER_ID, "master_id"),
    (inf::WORKER_ID, "worker_id"),
    (inf::FIPS_MODE, "fips_mode"),
];

/// Whether the help of the process' field says it counts, whatever its value is tagged
/// (`promex_global_gettype`).
pub(super) fn counted(field: usize) -> bool {
    matches!(
        field,
        inf::POOL_FAILED
            | inf::CUM_CONN
            | inf::CUM_REQ
            | inf::CUM_SSL_CONNS
            | inf::PIPES_USED
            | inf::PIPES_FREE
            | inf::SSL_CACHE_LOOKUPS
            | inf::SSL_CACHE_MISSES
            | inf::COMPRESS_BPS_IN
            | inf::COMPRESS_BPS_OUT
            | inf::DROPPED_LOGS
            | inf::FAILED_RESOLUTIONS
            | inf::TOTAL_BYTES_OUT
            | inf::TOTAL_SPLICED_BYTES_OUT
            | inf::CUM_LOG_MSGS
    )
}

/// The metrics of the stick tables: name and help.
pub(super) const STICK_TABLE: &[(&str, &str)] = &[
    ("size", "Stick table size."),
    ("used", "Number of entries used in this stick table."),
    (
        "local_updates",
        "Cumulative number of updates on the stick table initiated by the local process. Please \
         note that this value will eventually wrap after 4294967295 since it is stored using \
         unsigned int (uint32). As this metric is often used to compute the update rate of a \
         given table between two queries, wrapping must be taken into account and the time \
         between 2 queries must not exceed the theoretical time needed for this value to wrap.",
    ),
];

/// The metrics of the name servers, in the order of their counters.
pub(super) const RESOLVER: &[(&str, &str)] = &[
    ("sent", "Sent"),
    ("send_error", "Send error"),
    ("valid", "Valid"),
    ("update", "Update"),
    ("cname", "CNAME"),
    ("cname_error", "CNAME error"),
    ("any_err", "Any errors"),
    ("nx", "NX"),
    ("timeout", "Timeout"),
    ("refused", "Refused"),
    ("other", "Other"),
    ("invalid", "Invalid"),
    ("too_big", "Too big"),
    ("truncated", "Truncated"),
    ("tcp_fallback", "TCP fallback"),
    ("outdated", "Outdated"),
];
