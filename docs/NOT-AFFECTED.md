# HAProxy bugs that do not occur here

Fixes from upstream that needed no change, because the bug cannot happen in this implementation. Other fixes are
ported, or come with the part they belong to; `port/upstream.json` has the decision on every commit. Written by `port.py decide`, do not edit.

| Date | Upstream fix | Why it does not occur | Evidence |
|---|---|---|---|
| 2026-12-28 | `0668e9c19` BUG/MEDIUM: connection: make fc_pp_tlv() return a const sample | In C an ACL that goes through several TLVs of one type took the second one for a writable string, so a trailing zero was written behind it and converters such as lower changed the stored value. Here every value a fetch returns is a copy or a shared read-only slice with its length, so a converter cannot reach the TLV stored with the connection. | reg-tests/sample_fetches/tlvs.vtc as changed by this commit (echo7) passes with ours and fails with the reference before the fix; crates/hap-sample/src/fetch/stream.rs, fetch fc_pp_tlv |
