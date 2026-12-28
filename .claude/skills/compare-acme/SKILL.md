---
name: compare-acme
description: Run the reference haproxy and ours against a scripted ACME server on 127.0.0.1 (nonces, orders, http-01, certificate) which can also answer wrongly, and diff every request with its decoded JWS, the log, `acme status` and what the bind line serves. Use for any work on crates/hap-proxy/src/acme, `acme` sections or the certificates they renew.
---

# Comparing the ACME client

Nothing goes to a real CA: `server.py` is the CA, on a port of 127.0.0.1.

    python3 -B run.py /home/user/upstream/ref/haproxy target/debug/haproxy          # every case
    python3 -B run.py --show REF OURS late                                          # both transcripts
    python3 -B run.py --keep REF OURS late                                          # keeps the directories

Ten cases run side by side, the whole takes about five minutes. `ACME_TRACE=clean` or `=simple` in front compares
the lines of `trace acme` with the log. `ACME_TRACE=complete ACME_LEVEL=data` adds the dumps of requests and
answers; signatures, nonces and certificates differ there by their nature.

- `server.py` checks each JWS with openssl (the key of an account from its `jwk`), the binding of an external account,
  and the request for the certificate; it fetches the challenge from the proxy and signs with a CA of its own.
- DNS challenges: a case with a `dns` key gets a `resolvers default` section pointing at a name server of the run
  (`run.py`: `names()`, on compare-resolvers' `dns.py`), which answers the `TXT` records the server computed, or what the
  dictionary says for a domain (`wrong`, `nx`, `silent`, `servfail`, `empty`, `two`, `("late", n, what)`). `dns01()` and
  `persist()` in `cases.py` wait for the task's message before they say `acme challenge_ready`.
- `cases.py`: a case is a `name`, fault `rules` of the server and what differs of the configuration (`section`, `store`,
  `load`, `global`, `contact`, `url`, `days`) or of what is done (`script`).
- A rule: `{"on": "new-order", "nth": 1, "times": 1, "do": "status", "status": 503}`. `on` is the first part of the
  path; `do` is close, cut, garbage, raw, delay, status, body, patch, headers, drop-header or cert; `add` adds
  headers. `Retry-After: 1` (`SOON`) keeps a case with five retries short: without it they wait 3, 9, 27 and 81 seconds.

## Waiting tasks, HTTPS

    python3 -B waits.py REF OURS [WAIT|WAIT:END...]     # five minutes; `stays` is after 20s

Every wait of a task (each silent request, retries, the command line, delays, silent names) against
`SIGUSR1`, `SIGTERM`, `hard-stop-after`, `-W`, a reload, and a stopping process which a connection holds while a Lua
script says `ACME.challenge_ready`. In C the streams of the client are jobs, the tasks are not.

`tls:` of a case serves HTTPS (`server.py`: `make_tls`). C's client compares the host of the URL with the dNSName
entries only, so a certificate for an address alone fails.

## Which messages a case reaches

Run `run.py` with `../upstream/ref-cov/haproxy` behind a wrapper as REF. The process chroots into an empty directory
before it serves, so libgcov cannot write its counts unless a second file sets `chroot /`; a prefix for each process
keeps them from being lost to one another, and `run.py` stops with `SIGUSR1` where `GCOV_PREFIX` is set, for the counts
are written only at an exit:

    #!/bin/sh
    mkdir -p $DIR/cov/$$
    export GCOV_PREFIX=$DIR/cov/$$
    exec /home/user/upstream/ref-cov/haproxy "$@" -f $DIR/chroot.cfg     # global / chroot /

Then run `gcov --json-format --stdout` on a copy of each `acme*.gcda` beside its `.gcno`, and add the counts up.
`messages.reached()` copies into the tree of `ref-cov`, which others share.

    python3 -B load.py REF OURS [CERTIFICATES [ROUNDS [fail]]]   # renewals under handshakes, and VmRSS

## What differs without being a fault

- Where `$ acme status` stands among the requests depends on how long the start of a task takes.
- ECDSA certificates and signatures vary by a few bytes.
- The answer of the last `acme challenge_ready` lands before or after the request it starts.
- How often a failing lookup is tried within `dns-timeout` depends on where in a second the task began.
- `dir-cut`, `https-cut`: a server which cuts its answer gives status 0 or 200, by when the end is seen.
- `https-other-name`, `https-ip-only`: the alert the server is sent for a wrong name.

## Keys

The cases `account-*` give the account key in a file made by openssl, which covers kinds that no `keytype` can ask ours
for. Which file a start writes for each `keytype`, `bits` and `curves` shows with `-c` on a section whose
`account-key` does not exist, and `openssl pkey -text` on it. Give the reference a limit: above 16384 bits it does not
end.

## In C

- `acme renew` without a name leaves the certificates locked for good: every later `* ssl cert` command says so, and
  `acme status` answers nothing. Put it last in a script.
- There is no `acme ps`.
- The log line of a request comes after what is done about its answer.
