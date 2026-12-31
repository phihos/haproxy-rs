# Settings which are taken and have no effect

From `smart-accept`, 31 December, with `unused_settings.py` of the skill compare-with-reference and by hand. Every one is checked as in C; this says why nothing more happens.

## In C neither, or not in the reference's build

| setting | reason |
|---|---|
| `ca-sign-pass` | stored and freed, read nowhere |
| `tune.rcvbuf.backend` | parsed in dgram.c, read nowhere |
| `tune.ssl.certificate-compression` | the reference sends an uncompressed Certificate by default |
| `tune.ssl.ktls-unsafe` | only asked where OpenSSL lacks a fix which the reference's has |
| `tune.ssl.force-private-cache` | about a cache shared between processes |
| `limited-quic` | for `QUIC_OPENSSL_COMPAT`, which is not built |
| `stress-level` | only with `-dS` |
| `tune.fail-alloc` | needs `DEBUG_FAIL_ALLOC` |

## What they act on does not exist here

Time, memory and core dumps only.

| setting | reason |
|---|---|
| `tune.buffers.limit`, `tune.buffers.reserve` | there is no pool of buffers; a low limit makes streams of C wait |
| `tune.memory.hot-size`, `no-memory-trimming` | no pools |
| `tune.sched.low-latency`, `tune.sched.remote-work-budget`, `tune.events.max-events-at-once` | tokio's scheduler |
| `tune.max-rules-at-once` | a yield between rules: time, and when an abort is noticed |
| `tune.fd.edge-triggered`, `tune.epoll.mask-events` | tokio's poller |
| `set-dumpable libs`, `quick-exit` | what a core dump holds, how memory is given back |
| `tune.disable-elf-symbols`, `tune.debug-file-directory` | where the symbols of a trace are looked for |
