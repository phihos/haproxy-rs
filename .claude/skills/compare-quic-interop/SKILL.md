---
name: compare-quic-interop
description: Run hap-quic's connections against the reference haproxy over real UDP, both ways (our client against its QUIC bind line, its QUIC server line against our server), with loss, Retry and tokens. Use for any work on crates/hap-quic or on the runtime's QUIC sockets.
---

# QUIC against the reference

The reference is built with QUIC (static OpenSSL 3.5), so it is a peer for everything a connection does. Unit tests with
two ends of ours only prove that both make the same mistake; this showed handshake, Retry, NEW_TOKEN and loss recovery in
minutes. `curl` here has no HTTP/3.

## Driver

`interop.rs` next to this file has two ignored tests which use the helpers of `connection/tests/pair.rs`:

```bash
cp .claude/skills/compare-quic-interop/interop.rs crates/hap-quic/src/connection/tests/
# add `mod interop;` to connection/tests/mod.rs; remove both again before committing
cargo test -p hap-quic --no-run          # prints the binary's path
$BIN --ignored --nocapture interop_client   # PORT=18443 LOSS=20 SEED=3 MS=4000 AGAIN=1 (second connection with the token)
$BIN --ignored --nocapture interop_server   # PORT=18444 RETRY=1
```

Each prints the final state, events, counters and the peer's transport parameters.

## The reference's side

Write the configurations into a fresh directory, never into the worktree (`cd` there first, then heredoc). The
certificate is `crates/hap-tls/src/client/testdata/server.crt` and `server.key` concatenated (name `a.example`).

```
global
    limited-quic
    expose-experimental-directives    # for a quic4@ server line
defaults
    mode http
    timeout client 5s
    timeout connect 3s
    timeout server 3s
frontend f                              # our client's peer
    bind quic4@127.0.0.1:18443 ssl crt /tmp/x/s.pem alpn h3     # add quic-force-retry for Retry
    http-request return status 200 string "hello" content-type text/plain
frontend g                              # curl this to make the reference connect to our server
    bind 127.0.0.1:18080
    default_backend b
backend b
    server s quic4@127.0.0.1:18444 ssl verify none alpn h3
```

`timeout 60 haproxy -f x.cfg -d` in the background. Our server answers no HTTP/3, so curl gets 504 after the server
timeout: success is `Confirmed` with stream bytes on our side. A reference backend keeps its old connection, so a
restarted server of ours first sees datagrams of it and answers with stateless resets.
