---
name: compare-filters
description: See which filter callbacks haproxy runs, in which order, with which bytes and offsets, and what reaches client, server and log when a filter changes, holds back or fails; diff the reference and ours. Use for any work on crates/hap-proxy/src/filters, filter.rs of hap-lua, the filter analysers of a stream, bandwidth limits or the trace filter.
---
# Compare filters with the reference

A script's filter is the cheapest window into `filters.c`: it can print what it sees at every call.

```sh
cargo build
S=.claude/skills/compare-filters; R=$(python3 .claude/skills/catch-up/scripts/port.py where | sed -n 's/C reference.*: //p')
for b in $R/haproxy target/debug/haproxy; do python3 -I $S/drive.py $b probe > /tmp/$(basename $(dirname $b)).probe; done
diff /tmp/ref.probe /tmp/debug.probe
python3 -I $S/drive.py $R/haproxy bodies "upper" post chunked        # bodies.lua: the op is the filter's argument
```

`probe.lua` prints `new`, every callback, `input()`, `output()`, `eom()` and the like. `bodies.lua` takes an operation
(`upper append prepend insert set remove send forward "limit 7" upper_hold wait mark hdr endwait`, see the file) and an
optional direction. For errors, returns and `txn:done` in each callback, add an `error()`/`return` keyed on the
filter's argument to a copy of `probe.lua`.

## Facts that are easy to get wrong

- The copy of the class which instances are made of has no metatable: inherited callbacks are registered (the
  class decides which are called) but not found in the instance.
- A response's `start_analyze` runs for all filters and then once more for those of the backend.
- The first payload call of a direction counts the head in `output()`; a bodyless request still gets one call.
- A negative return of a payload callback passes everything (compared as unsigned); elsewhere it is an error.
- `txn:done` returns -1 from a callback; in head callbacks without a reply that answers 400/502. In a payload or
  `http_end` callback a reply cannot be compared: ours differs there.
- Text put behind the data is a block, and so a chunk, of its own.
- Counts which depend on how reads split (`mark` around every piece of a large body) differ between the two.
