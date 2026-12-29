//! `show info`
//! C: stats.c: stats_fill_info, stats_dump_info_fields

use std::sync::atomic::Ordering;
use std::time::{SystemTime, UNIX_EPOCH};

use hap_core::version;

use super::columns::{INFO, inf};
use super::{AVERAGE, COUNTER, Chunk, DURATION, Field, Form, Format, GAUGE, RATE, Value};
use crate::runtime::counters::{FreqCounter, Rate};
use crate::runtime::{Shared, control};

const PRODUCT: super::Tags = *b"POS";
/// A setting of the process (`CGS`).
const CONFIG: super::Tags = *b"CGS";
const LIMIT: super::Tags = *b"CLP";

/// A number or, with `float`, a fraction.
fn rate(tags: super::Tags, counter: &FreqCounter, now: u64, floats: bool) -> Field {
    let value = counter.read(now);
    if floats {
        Field {
            tags,
            value: Value::Float(value as f64),
        }
    } else {
        Field::u32(tags, value)
    }
}

/// The fields, in the order of [`INFO`]; `None` for one not shown.
pub(crate) fn fields(shared: &Shared, floats: bool) -> Vec<Option<Field>> {
    let mut line: Vec<Option<Field>> = vec![None; INFO.len()];
    let mut set = |at: usize, field: Field| line[at] = Some(field);
    let global = &shared.global;
    let now = shared.clock.now();
    let totals = *shared.totals.lock();
    let load = |n: &std::sync::atomic::AtomicU32| u64::from(n.load(Ordering::Relaxed));
    let seconds = |tags, value: f64| {
        if floats {
            Field {
                tags,
                value: Value::Float(value),
            }
        } else {
            Field::u32(tags, value as u64)
        }
    };

    set(inf::NAME, Field::str(PRODUCT, "HAProxy"));
    set(inf::VERSION, Field::str(PRODUCT, version::version()));
    set(inf::BUILD_INFO, Field::str(PRODUCT, version::version()));
    set(inf::RELEASE_DATE, Field::str(PRODUCT, version::date()));
    set(inf::NBTHREAD, Field::u32(CONFIG, shared.threads.into()));
    set(inf::NBPROC, Field::u32(CONFIG, 1));
    set(inf::PROCESS_NUM, Field::u32(*b"KGP", 1));
    set(inf::PID, Field::u32(*b"SGP", std::process::id().into()));
    let up = shared.started.elapsed();
    let s = up.as_secs();
    set(
        inf::UPTIME,
        Field::str(
            DURATION,
            format!(
                "{}d {}h{:02}m{:02}s",
                s / 86400,
                s % 86400 / 3600,
                s % 3600 / 60,
                s % 60
            ),
        ),
    );
    set(inf::UPTIME_SEC, seconds(DURATION, up.as_secs_f64()));
    let start = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.saturating_sub(up).as_secs_f64());
    set(inf::START_TIME_SEC, seconds(DURATION, start));
    let process = &shared.process;
    set(inf::MEMMAX_MB, Field::u32(LIMIT, process.memory_mb));
    set(
        inf::MEMMAX_BYTES,
        Field::u32(LIMIT, process.memory_mb * 1_048_576),
    );
    // There are no memory pools.
    set(inf::POOL_ALLOC_MB, Field::u32(GAUGE, 0));
    set(inf::POOL_ALLOC_BYTES, Field::u64(GAUGE, 0));
    set(inf::POOL_USED_MB, Field::u32(GAUGE, 0));
    set(inf::POOL_USED_BYTES, Field::u64(GAUGE, 0));
    set(inf::POOL_FAILED, Field::u32(COUNTER, 0));
    set(inf::ULIMIT_N, Field::u32(LIMIT, process.ulimit_n));
    set(inf::MAXSOCK, Field::u32(LIMIT, process.max_sockets));
    set(
        inf::MAXCONN,
        Field::u32(LIMIT, crate::cli::max_connections(shared).into()),
    );
    set(
        inf::HARD_MAXCONN,
        Field::u32(LIMIT, shared.hard_max_connections.into()),
    );
    set(inf::CURR_CONN, Field::u32(GAUGE, load(&shared.connections)));
    set(inf::CUM_CONN, Field::u32(COUNTER, totals.connections));
    set(
        inf::CUM_REQ,
        Field::u32(COUNTER, load(&shared.logs.requests)),
    );
    let pipes = &shared.splicing.pipes;
    set(inf::PIPES_USED, Field::u32(GAUGE, pipes.used().into()));
    set(inf::PIPES_FREE, Field::u32(GAUGE, pipes.free().into()));
    let tls = &shared.tls.connections;
    set(
        inf::MAX_SSL_CONNS,
        Field::u32(*b"MMP", tls.limit.load(Ordering::Relaxed).into()),
    );
    set(inf::CURR_SSL_CONNS, Field::u32(GAUGE, load(&tls.current)));
    set(
        inf::CUM_SSL_CONNS,
        Field::u32(COUNTER, tls.total.load(Ordering::Relaxed)),
    );
    let sessions = &shared.tls.sessions;
    set(
        inf::SSL_CACHE_LOOKUPS,
        Field::u32(COUNTER, sessions.lookups.load(Ordering::Relaxed)),
    );
    set(
        inf::SSL_CACHE_MISSES,
        Field::u32(COUNTER, sessions.misses.load(Ordering::Relaxed)),
    );
    set(inf::MAXPIPES, Field::u32(LIMIT, pipes.max().into()));
    // `stats calculate-max-counters off` leaves these at 0.
    let counted = shared.global.stats.calculate_max_counters;
    let peak = |max: u64| if counted { max } else { 0 };
    let Rate {
        now: conns,
        max: max_conns,
    } = totals.conn_rate;
    set(inf::CONN_RATE, rate(RATE, &conns, now, floats));
    set(
        inf::CONN_RATE_LIMIT,
        Field::u32(LIMIT, load(&shared.conn_rate_limit)),
    );
    set(inf::MAX_CONN_RATE, Field::u32(*b"MMP", peak(max_conns)));
    let Rate {
        now: sessions,
        max: max_sessions,
    } = totals.session_rate;
    set(inf::SESS_RATE, rate(RATE, &sessions, now, floats));
    set(
        inf::SESS_RATE_LIMIT,
        Field::u32(LIMIT, load(&shared.session_rate_limit)),
    );
    set(inf::MAX_SESS_RATE, Field::u32(RATE, peak(max_sessions)));
    let Rate {
        now: handshakes,
        max: max_handshakes,
    } = totals.ssl_rate;
    let Rate {
        now: keys,
        max: max_keys,
    } = totals.ssl_key_rate;
    set(inf::SSL_RATE, rate(RATE, &handshakes, now, floats));
    set(
        inf::SSL_RATE_LIMIT,
        Field::u32(LIMIT, load(&shared.ssl_rate_limit)),
    );
    set(inf::MAX_SSL_RATE, Field::u32(*b"MMP", peak(max_handshakes)));
    set(
        inf::SSL_FRONTEND_KEY_RATE,
        rate(if floats { RATE } else { GAUGE }, &keys, now, floats),
    );
    set(
        inf::SSL_FRONTEND_MAX_KEY_RATE,
        Field::u32(*b"MMP", max_keys),
    );
    // The share of the connections which needed no new key.
    let (made, needed) = (handshakes.read(now), keys.read(now));
    let reused = if needed < made {
        // In floating point and cut off, as C: 1 key of 21 gives 95.
        (100.0 * (1.0 - needed as f64 / made as f64)) as u64
    } else {
        0
    };
    let tags = if floats { RATE } else { GAUGE };
    let field = if floats {
        Field {
            tags,
            value: Value::Float(reused as f64),
        }
    } else {
        Field::u32(tags, reused)
    };
    set(inf::SSL_FRONTEND_SESSION_REUSE_PCT, field);
    let Rate {
        now: keys,
        max: max_keys,
    } = totals.ssl_be_key_rate;
    set(inf::SSL_BACKEND_KEY_RATE, rate(RATE, &keys, now, floats));
    set(inf::SSL_BACKEND_MAX_KEY_RATE, Field::u32(*b"MMP", max_keys));
    let compressed_in = *shared.compression.input.lock();
    let compressed_out = *shared.compression.output.lock();
    set(
        inf::COMPRESS_BPS_IN,
        rate(RATE, &compressed_in, now, floats),
    );
    set(
        inf::COMPRESS_BPS_OUT,
        rate(RATE, &compressed_out, now, floats),
    );
    set(
        inf::COMPRESS_BPS_RATE_LIM,
        Field::u32(LIMIT, load(&shared.compression_rate_limit)),
    );
    set(inf::TASKS, Field::u32(GAUGE, super::tasks::count(shared)));
    set(inf::RUN_QUEUE, Field::u32(GAUGE, 0));
    let idle: u32 = shared
        .idle
        .iter()
        .map(|(_, idle)| u32::from(idle.load(Ordering::Relaxed)))
        .sum();
    let idle = u64::from(idle) / shared.idle.len().max(1) as u64;
    set(inf::IDLE_PCT, Field::u32(AVERAGE, idle));
    let node = global
        .node
        .clone()
        .unwrap_or_else(|| shared.hostname.clone());
    set(inf::NODE, Field::str(*b"COS", node));
    if let Some(description) = &global.description {
        set(inf::DESCRIPTION, Field::str(*b"COS", description.clone()));
    }
    set(inf::STOPPING, Field::u32(GAUGE, shared.stopping().into()));
    let bound = (0..shared.listeners.len()).filter(|&at| !control::is_gone(shared, at));
    let listeners = bound.count() as u64 + u64::from(shared.process.listeners);
    // C counts one job of its own besides (a subscription to events).
    let jobs = load(&shared.jobs) + listeners + 1 + load(&shared.peers.counts.outgoing);
    let jobs = jobs.saturating_sub(load(&shared.peers.counts.connecting));
    set(inf::JOBS, Field::u32(GAUGE, jobs));
    let unstoppable = shared.global.stats.sockets.iter();
    let unstoppable = unstoppable.filter(|line| line.unstoppable).count() as u64;
    set(inf::UNSTOPPABLE_JOBS, Field::u32(GAUGE, unstoppable));
    set(inf::LISTENERS, Field::u32(GAUGE, listeners));
    let peers = &shared.peers.counts;
    set(inf::ACTIVE_PEERS, Field::u32(GAUGE, load(&peers.active)));
    set(
        inf::CONNECTED_PEERS,
        Field::u32(GAUGE, load(&peers.connected)),
    );
    set(
        inf::DROPPED_LOGS,
        Field::u32(GAUGE, shared.logs.dropped.load(Ordering::Relaxed)),
    );
    set(
        inf::BUSY_POLLING,
        Field::u32(GAUGE, global.no_effect.busy_polling.into()),
    );
    set(
        inf::FAILED_RESOLUTIONS,
        Field::u32(GAUGE, shared.resolvers.failed_resolutions()),
    );
    set(
        inf::TOTAL_BYTES_OUT,
        Field::u64(GAUGE, hap_net::total_sent()),
    );
    let spliced = shared.splicing.total_bytes();
    set(inf::TOTAL_SPLICED_BYTES_OUT, Field::u64(GAUGE, spliced));
    set(inf::BYTES_OUT_RATE, Field::u64(RATE, hap_net::sent_rate()));
    set(
        inf::DEBUG_COMMANDS_ISSUED,
        Field::u32(GAUGE, load(&shared.debug_commands)),
    );
    set(
        inf::CUM_LOG_MSGS,
        Field::u32(COUNTER, shared.logs.received.load(Ordering::Relaxed)),
    );
    let tainted = match shared.tainted.load(Ordering::Relaxed) {
        0 => "0".to_string(),
        bits => format!("{bits:#x}"),
    };
    set(inf::TAINTED, Field::str(*b"SGP", tainted));
    set(inf::WARNINGS, Field::u32(COUNTER, load(&shared.warnings)));
    set(
        inf::MAXCONN_REACHED,
        Field::u32(COUNTER, totals.maxconn_reached.into()),
    );
    set(inf::BOOTTIME_MS, Field::u32(DURATION, process.boot_ms));
    set(inf::NICED_TASKS, Field::u32(GAUGE, 0));
    set(
        inf::CURR_STRM,
        Field::u64(GAUGE, totals.current_streams.into()),
    );
    set(inf::CUM_STRM, Field::u64(GAUGE, totals.streams));
    set(
        inf::WARN_BLOCKED,
        Field::u32(GAUGE, u64::from(crate::watchdog::blocked_warnings())),
    );
    let (added, freed) = shared
        .patterns
        .iter()
        .map(|f| f.changes())
        .fold((0, 0), |(a, f), (added, freed)| (a + added, f + freed));
    set(inf::PATTERNS_ADDED, Field::u64(GAUGE, added));
    set(inf::PATTERNS_FREED, Field::u64(GAUGE, freed));
    set(
        inf::NBTGROUPS,
        Field::u32(CONFIG, shared.global.thread_groups.len().max(1) as u64),
    );
    if let Some(id) = &shared.master_id {
        set(inf::MASTER_ID, Field::str(*b"COS", id.clone()));
    }
    if let Some(id) = shared.env.get(b"HAPROXY_WORKER_ID") {
        set(inf::WORKER_ID, Field::str(*b"COS", id));
    }
    set(inf::FIPS_MODE, Field::u32(*b"SGP", 0));
    line
}

/// `show info`, which C makes in one buffer of `tune.bufsize`: plain and typed
/// lines end where it is full, JSON goes on in another one between fields
/// (`stats_dump_info_fields`, `stats_dump_json_info_fields`).
pub(super) fn dump(shared: &Shared, form: Form, floats: bool) -> Vec<u8> {
    let line = fields(shared, floats);
    let shown = line
        .iter()
        .enumerate()
        .filter_map(|(at, field)| Some((at, field.as_ref()?)));
    let size = shared.global.tune.bufsize as usize;
    let mut chunk = Chunk::new(size);
    if form.format == Format::Json {
        return json(shown, chunk);
    }
    let mut piece = Vec::new();
    for (at, field) in shown {
        let (name, description) = INFO[at];
        if form.format == Format::Plain {
            chunk.append(format!("{name}: ").as_bytes());
            chunk.value(field, &mut piece);
        } else {
            chunk.append(format!("{at}.{name}.1:").as_bytes());
            piece.clear();
            field.typed_tags(&mut piece, false);
            chunk.append(&piece);
            piece.clear();
            field.typed(&mut piece);
            chunk.append(&piece);
        }
        if form.descriptions {
            chunk.append(format!(":\"{description}\"").as_bytes());
        }
        if !chunk.append(b"\n") {
            break;
        }
    }
    chunk.data
}

fn json<'a>(shown: impl Iterator<Item = (usize, &'a Field)>, mut chunk: Chunk) -> Vec<u8> {
    let mut out = Vec::new();
    let mut piece = Vec::new();
    // Whether this chunk goes on where one before ended.
    let mut started = false;
    chunk.append(b"[");
    for (at, field) in shown {
        let name = INFO[at].0;
        let head = format!("{{\"field\":{{\"pos\":{at},\"name\":\"{name}\"}},\"processNum\":1,");
        // Once, and again in an empty chunk if this one is full.
        loop {
            let ready = chunk.data.len();
            let mut add = |chunk: &mut Chunk, write: &dyn Fn(&mut Vec<u8>)| {
                piece.clear();
                write(&mut piece);
                chunk.append(&piece)
            };
            if (!started || chunk.append(b","))
                && chunk.append(head.as_bytes())
                && add(&mut chunk, &|out| field.json_tags(out))
                && add(&mut chunk, &|out| field.json_value(out))
                && chunk.append(b"}")
            {
                started = true;
                break;
            }
            chunk.data.truncate(ready);
            if ready <= 1 {
                out.extend_from_slice(b"{\"errorStr\":\"output buffer too short\"}\n");
                return out;
            }
            out.append(&mut chunk.data);
        }
    }
    if !chunk.append(b"]\n") {
        out.append(&mut chunk.data);
        chunk.append(b"]\n");
    }
    out.append(&mut chunk.data);
    out
}
