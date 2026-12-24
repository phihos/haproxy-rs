# Plan work items

One file per item, `port/items/<id>.toml`:

```toml
title = "HTTP/1 request parser"
status = "ready"
priority = 10                       # lower first
depends_on = ["core-foundation"]
touches = ["crates/hap-http/src/h1/"]
subsystems = ["http1"]              # only those this item completes
upstream = ["src/h1.c: h1_headers_to_hdr_list()"]   # defining C code, or shas from triage
vtc = ["reg-tests/http-messaging/http_request_buffer.vtc"]
details = """
What to build, and the contracts that are easy to get wrong: messages, defaults, limits, ordering.
"""
```

Work from evidence: `port status`, `port/parity/failing.json` (first diagnostic of each failure),
`port/parity/missing-keywords.json`, reports of merged items, `docs/analysis/`. Look at the code that exists. Follow the phases in
`docs/ARCHITECTURE.md`, and prefer what unlocks most tests.

- Keep the critical path short: what others wait for goes first and is handed in as soon as it is sound, the rest becomes an item. An
  item of a late phase only fills a slot that nothing on the way to the next phase can use.
- One coherent piece, roughly 500-3000 lines of Rust. Split anything larger.
- `touches` of items meant to run in parallel must not overlap.
- `subsystems` counts towards the goal once the item is done, so list a subsystem only on the item that finishes it, after
  checking its `observable_surface` in `subsystems.json`.
- In `upstream`, name the functions. For a whole C file, `grep` for what it registers and what others call from it, and put what
  the item leaves out into another item at once. Keywords of one section are registered by many C files.
- `vtc`: open each test and check that this item and its dependencies cover everything it uses. Groundwork may have none;
  then `details` says which unit tests or comparisons with the reference prove it.
- Behaviour that no upstream test covers (messages, limits, CLI output) gets a case in `port/configs/*.cfg`, or a precise check
  in `details`. Tests alone do not make it equal to HAProxy.

`port ready` validates the files.
