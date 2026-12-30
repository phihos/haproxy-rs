---
name: compare-spoe
description: Run `filter spoe` of the reference haproxy and ours against a scripted SPOP agent (late, never, wrong, split, closing answers) and diff what agent, client and server see, the logs and the counters; watch memory while the agent misbehaves. Use for any work on crates/hap-proxy/src/filters/spoe.rs, crates/hap-proxy/src/spop or send-spoe-group.
---

# Comparing SPOE

```
S=.claude/skills/compare-spoe
R=<reference dir>            # port.py where
python3 $S/compare.py $R/haproxy target/debug/haproxy              # all cases
python3 $S/compare.py $R/haproxy target/debug/haproxy ack-disco0   # one, with its diff
python3 $S/ends.py $R/haproxy target/debug/haproxy            # fin or reset on each way out, with `option nolinger`
python3 $S/mem.py $R/haproxy                                       # memory per misbehaviour
python3 $S/speed.py $R/haproxy 4 64 8 [close]                       # requests a second, agent which answers at once
SPOE_RANDOM=seed:100 python3 $S/compare.py $R/haproxy target/debug/haproxy rnd   # random cases only
```

- `agent.py` is the agent; its answers are data (`hello` and `acks` of a case). `cases.py` holds the cases, `drive.py`
  prints a transcript per case. Add a case rather than a script.
- The proxy of a case has one thread unless it says otherwise (`nbthread`). Both take over idle connections of other
  threads, so sequential requests give one connection with any number of threads.
- Run as root without a `chroot`, the reference makes a `chroot` of its own, in which a `unix@` server's path is not:
  give the case `"global": ["chroot /"]`.

Where the CPU of 1,000 waiting exchanges goes is not told by instructions: `valgrind --tool=callgrind --cache-sim=yes`
(`--instr-atstart=no`, turned on for a fixed `h2load -n`), then `callgrind_annotate --show=Ir,D1mw,I1mr --sort=D1mw`; C has
symbols and reads the same way. `cost.py` prints page faults a request.

`cost.py <binary>...` (release builds) measures CPU a request without the filter and with one and five messages, and
1000 requests waiting for a late or mute agent. The agent's side is `fastagent.rs`; its second argument delays the
`ACK`s. A script which sets `RLIMIT_AS` hands it to the programs it starts: their threads need small stacks.

`SPOE_STRAY=seed:100 python3 $S/compare.py $R/haproxy target/debug/haproxy str` draws stray, cut and ill-formed
frames between the answers. After an error the reference keeps the frame header it stopped at: what comes next is dropped as its
payload, so a difference may show only one read later (case `kept-header`). Whether the stream then sees the end as 257
or with the connection's code (260) goes by whether the agent's close is read or a reset: run the reference against
itself. The reference differs from itself on about 5 of 100, ours from it on 1.

## Where the CPU goes, on a busy machine

Instructions counted by callgrind do not move with the load, and the reference has symbols. Give both `global` `chroot /`
(a process run as root makes one of its own and callgrind cannot write its file) and `maxconn 100`, start with
`valgrind --tool=callgrind --instr-atstart=no --callgrind-out-file=FILE`, turn it on with `callgrind_control -i on PID`
once it listens (else the loading of CA files is most of it), load with a fixed `h2load -n`, end with `SIGTERM` (bash
ignores `SIGINT` in a background job). `callgrind_annotate FILE` for both.

A wait of a small request measured by the clock on a busy machine is mostly waiting for a core. The CPU time all threads
of the proxy used between the request and its answer (`/proc/PID/task/*/schedstat`) says what the thread did first.

## Which time limit runs for an exchange

The `time-*` cases. Before the connection is ready (the agent's `HELLO`) it is `timeout connect` of the agents'
backend, per attempt, followed by a retry at once. From ready it is `timeout server`, anew from the `NOTIFY`;
pieces of a frame and unknown frames are no activity. An attempt on a connection kept from before, ready or not,
runs under `timeout server` at once, and its end is final.

## Differences which are not faults

Run a differing case again, alone, before looking for a cause. These move from run to run, in the reference too:

- which connection gets an exchange when two are free or one is about to close (`connect`/`reuse`, `smax`, `c0`/`c1`),
  above all after a client reset and with many clients at once;
- delays near 100 ms;
- `cD` or `sD` where `timeout client` and `timeout server` are the same;
- what a `tcp-request` event of `mode tcp` carries when the client has only just connected.

A rate which moves with the machine's load, such as how often `largeframe.vtc` fails, is compared by short runs of both
in turn, with several at once: two long runs one after the other differ by more than the two proxies do.

In the random cases, 75 to 90 of 100 get a `NOTIFY` to the agent. `back-filter` differs in the `smax` of the agent's
server in most runs (which of two exchange streams' ends comes first), and `parent-`/`to-` cases cover the rules of
the agents' backend and what is between proxy and agent. C disagrees with itself on a few of 100, mostly by which connection is
still there; run C twice before reading a difference as ours. A case which ends a stream while the filter waits needs
`abort` on a step (cases `abort-*`), one which gives up before `HELLO` cases `noready*`.

Which connection stays idle under `pool-max-conn 1`, and whether `noread` opens a second one, move from run to run:
count over eight runs of each (`drive.py BINARY noread`, the `connect=` of `agents/a`) instead of reading one diff.

## Behaviour of the reference worth knowing

- An exchange's stream runs the agents' backend's `tcp-request content`, `use-server`, stick and `tcp-response content`
  rules; `psess.`, `ptxn.`, `preq.` and `pres.` read the asking stream's variables, and storing in them does nothing.
- What `spop_snd_buf` writes at once clears no idle time: no `spop_process` follows it.
- The idle connections of all servers of a thread are purged by one task (`idle_conn_task`), which a server with a
  shorter `pool-purge-delay` does not bring forward: `pool-purge-delay 100ms` on the agent's server waits for the 5 s of
  the HTTP server which was used first. A step `("cli", "show servers conn agents")` shows when it happens.
- A connection whose `max-reuse` is spent is closed when its last stream leaves, without a `DISCONNECT`.

- An exchange is a stream of its own on the SPOP backend: it has its counters, queue, retries and `timeout server`,
  and its connection may outlive it in the server's pool (`timeout server` is its idle time).
- A connection closed by a bad frame stays open until that time.
- A stream has the variables of its request or of its response only: `set-var req.x` in an answer to a response
  event does nothing.
- An exchange given up (client gone, `send-spoe-group` which may not wait) still connects, and still sends on a
  connection which is ready.
- A connection's idle time is armed when its last stream leaves and none is armed; only what is read or written
  while there is a stream clears it. A stream which joins a connection that is not ready leaves it standing, so
  `DISCONNECT` comes `timeout server` after the first one left, unless the time passed while a stream waited for
  its own end. To see such times, add the time to what `agent.py` notes (in a copy) and subtract the `HELLO`'s;
  `show sess` on the stats socket, polled, shows when the exchange's own stream ends.
- A `DISCONNECT` which only some runs of the reference show is one which falls due as the case ends.
- A connection holds 31 buffers of `tune.bufsize` to be written. A `NOTIFY` which finds no room stays with its
  exchange, which counts as sent to for `timeout server`; idle with something left to write, the connection ends
  without a `DISCONNECT`. To see it, the agent reads nothing and `tune.sndbuf.backend` is small (cases `noread*`).
- A script which starts haproxy under `timeout` must stop haproxy itself: killing `timeout` leaves it running.
