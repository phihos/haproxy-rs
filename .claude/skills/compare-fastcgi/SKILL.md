---
name: compare-fastcgi
description: Put a scripted FastCGI application behind the reference haproxy and ours and diff what client, application and log see; run hostile applications and clients against both and compare descriptors and memory. Use for any work on crates/hap-proxy/src/fcgi, crates/hap-http/src/fcgi, `proto fcgi` servers or fcgi-app sections.
---

# Comparing FastCGI

All scripts are in `scripts/`. They take `REF` (the reference's directory, from
`port.py where`), `OURS` (the binary) and `WORK` (a directory of your own) from
the environment.

```sh
export REF=... OURS=$PWD/target/debug/haproxy WORK=<scratchpad>/<item>
cat > $WORK/base.cfg <<'E'
defaults
    mode http
    timeout connect 2s
    timeout client 3s
    timeout server 3s
    log global
    option httplog
global
    log stderr format raw local0
frontend fe
    bind 127.0.0.1:FEPORT
    default_backend be
backend be
    use-fcgi-app app
    server s1 127.0.0.1:APPPORT proto fcgi
fcgi-app app
    log-stderr global
    docroot /srv/www
E
cat > $WORK/cases.py <<'E'
def get(q): return b'GET /a.php?%s HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n' % q
CASES = [('a', get(b'b=ok')), ('e', get(b'b=stderr')), ('par', (get(b'b=slow&t=1'), get(b'b=ok')))]
E
python3 -B .claude/skills/compare-fastcgi/scripts/diff.py $WORK/base.cfg $WORK/cases.py
python3 -B .claude/skills/compare-fastcgi/scripts/hostile.py ref 15 ok,big,split
```

`diff.py` writes `ref.out` and `ours.out`; `summ.py` shows which requests each
application connection got. `bodies.py ref|ours one|mpx` checks bodies of random
sizes in both directions under load. Which of several equally free idle connections is
chosen differs, so compare statuses and log fields with sorted lines then.

## What C does that surprises

- A connection which has no stream and is looked at again (data, part of a record,
  an end) is released.
- Part of a response head, or of a chunk, which is left when the application closes
  or ends the request keeps the end from the stream: it waits for `timeout server`.
  Run such cases with a short one.
- The request is sent once the connection is there (and GET_VALUES answered): what
  fails before is retried and ends in 503 `SC--`.
- Health checks have no client: no REMOTE_ADDR, SERVER_PORT is the server's.
- A stopping proxy sends ABORT_REQUEST at the next event of a connection.

A `shut` or `raw2` case needs `h=<hex>`; without it the application's thread dies
and only that case is affected.
