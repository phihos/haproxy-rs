---
name: compare-logs
description: Compare what rings, `log-forward` sections, ring servers and `show events` of the reference haproxy and ours do with the same messages and the same slow, silent or closing peers. Use for any work on crates/hap-proxy/src/log, crates/hap-proxy/src/ring, log targets or syslog parsing.
---
# Compare logs, rings and log-forward

```sh
cargo build
R=<reference directory>/haproxy      # python3 .claude/skills/catch-up/scripts/port.py where
python3 -B .claude/skills/compare-logs/scripts/log_forward.py $R target/debug/haproxy 1 60   # random messages
python3 -B .claude/skills/compare-logs/scripts/ring_load.py $R target/debug/haproxy          # writers against slow readers
```

## What the reference does, and how to see it

- Give a ring server a small `SO_RCVBUF` (set on the listener) and read slowly to make the ring fill. How many lines are
  lost depends on the kernel's buffers and on timing: compare the pattern and the invariants (whole lines, in order), never
  the counts.
- "N events dropped" is not an exact count under concurrent writers: lines plus announced drops can exceed what was sent,
  in the reference too (`sink_announce_dropped()` starts over from the count it said last).
- With `nbthread 1` the order of lines is that of the requests, which makes `show events` comparable byte for byte.
- A soft stop ends the reference's side of each ring server's connection and then waits for the server to close its own,
  whatever `timeout server` says. A scripted server has to close, or `hard-stop-after` set, for the process to end.
- `log-forward` over TCP: end each connection with `shutdown(SHUT_WR)` and wait for the end, then collect what arrived.
- A backing file is compared as bytes: read the file while the proxy runs (it is the ring) and after. `-c` already
  renames what the path names and makes a new file, as root too: only fresh paths in a directory of the run, never a
  device or a directory, and no `port/configs/` case which gets as far as opening one.

## Traps of the scripts

- A client which closes a TCP connection before sending anything gets 1 s SYN retransmits against either binary: a
  connection rate measured that way says nothing. Wait for the server's close.
- More than a handful of unix connections to the stats socket block in `connect()`: give the socket `stats maxconn` and
  the client a timeout. A ring takes 254 watchers.
- Unix datagrams and UDP datagrams are two queues: sleep around a change from one to the other, or compare sorted batches.
