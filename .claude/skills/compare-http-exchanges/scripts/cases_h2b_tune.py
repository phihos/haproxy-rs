"""What `tune.h2.be.*`, filters and ALPN do in front of an HTTP/2 server: `h2backend.py cases_h2b_tune.py`."""
import os

from h2backend import *

BIG = b"x" * 40000
POST = b"POST /p HTTP/1.1\r\nHost: a\r\nContent-Length: 40000\r\n\r\n" + BIG
GZ = b"GET / HTTP/1.1\r\nHost: a\r\nAccept-Encoding: gzip\r\n\r\n"
TEXT = (("content-type", "text/plain"),)


def tuned(*lines):
    return CONFIG.replace("global\n", "global\n" + "".join("    %s\n" % x for x in lines))


def body(n):
    return [REQ, r(200), 0.1] + [d(b"y" * 4000, es=False) for _ in range(n)] + [d(b"", es=True)]


DOWN = [[REQ, r(200), 0.1, d(b"y" * 16000, es=False), d(b"y" * 16000, es=False), d(b"y" * 16000, es=False), d(b"y" * 16000, es=False), 0.3, d(b"", es=True)]]
THREE = [[GET], [GET], [GET]]
SLOW = [REQ, 0.6, both(r(), d())]
CASES = []


def c(name, **kw):
    CASES.append(dict(name=name, **kw))


for v in (16384, 65536, 1000000):
    c("iws-%d" % v, listen=tuned("tune.h2.be.initial-window-size %d" % v), serve=DOWN, unordered=True)
    c("iws-both-%d" % v, listen=tuned("tune.h2.initial-window-size %d" % v), serve=DOWN, unordered=True)
for v in (1, 2, 1000):
    c("streams-%d" % v, listen=tuned("tune.h2.be.max-concurrent-streams %d" % v), config="    http-reuse always\n",
      serve=[SLOW + SLOW + SLOW], serve2=[SLOW], clients=THREE, unordered=True)
for v in (16384, 1048576):
    c("frame-%d" % v, listen=tuned("tune.h2.max-frame-size %d" % v), settings=((5, 65536),), serve=[[REQ, ("read", DATA), 0.3, both(r(), d())]], clients=[[POST]], unordered=True)
for v in (1, 16, 64):
    c("table-%d" % v, listen=tuned("tune.h2.header-table-size %d" % (v * 1024)), serve=[[REQ, both(r(), d())]])
c("rxbuf", listen=tuned("tune.h2.be.rxbuf 256k"), serve=DOWN, unordered=True)
c("fragment", listen=tuned("tune.h2.fe.max-total-streams 1", "tune.h2.zero-copy-fwd-send off"), serve=DOWN, unordered=True)
for v in (1, 4):
    c("glitches-%d" % v, listen=tuned("tune.h2.be.glitches-threshold %d" % v), config="    http-reuse always\n",
      serve=[[REQ, both(lambda s: frame(0x42, 0, 0, b""), *[rs(8, i=99) for _ in range(6)]), 0.3, both(r(), d())]], clients=[[GET]], unordered=True)
c("gzip", config="    filter compression\n    compression algo gzip\n    compression direction response\n", serve=[[REQ, both(r(200, TEXT), d(b"z" * 4000))]], clients=[[GZ]])
c("gzip-pieces", config="    compression algo gzip\n", serve=[[REQ, r(200, TEXT), d(b"z" * 4000, es=False), 0.3, d(b"w" * 4000)]], clients=[[GZ]])
c("gzip-req", config="    filter compression\n    compression algo-req gzip\n    compression type-req text/plain\n    compression direction request\n",
  serve=[[REQ, ("read", DATA), 0.3, both(r(), d())]], clients=[[b"POST /p HTTP/1.1\r\nHost: a\r\nContent-Type: text/plain\r\nContent-Length: 4000\r\n\r\n" + b"q" * 4000]], unordered=True)
c("bwlim", config="    filter bwlim-out out default-limit 100k default-period 1s\n    http-response set-bandwidth-limit out\n", serve=DOWN, unordered=True)
c("trace", config="    filter trace quiet\n", serve=[[REQ, both(r(), d())]])
c("wait-body", config="    http-response wait-for-body time 1s\n    http-response set-header x-n %[res.body_len]\n", serve=[[REQ, r(), d(b"a", es=False), 0.2, d(b"b")]])
c("alpn-none", listen=CONFIG.replace("proto h2", "alpn h2"), serve=[[REQ, both(r(), d())]])

FMT = ('    log-format "%ST %tsc %B reused=%[bc_reused] nego=%[bc_nego_timeout] err=%[bc_err] strm=%[bs.id] '
       'bsrst=%[bs.rst_code] bsdbg=%[bs.debug_str] glitch=%[bc_glitches] srv=%[bc_dst] bs=%[be_side] '
       'nbs=%[bc_nb_streams] max=%[bc_setting_max_concurrent_streams] ws=%[bc_settings_streams_limit]"\n')
FMT = '    log-format "%ST %tsc %B reused=%[bc_reused] err=%[bc_err] strm=%[bs.id] bsrst=%[bs.rst_code] glitch=%[bc_glitches] srv=%[bc_dst] nbs=%[bc_nb_streams] lim=%[bc_setting_streams_limit] dbg=%[bs.debug_str]"\n'
for name, script in (("ok", [REQ, both(r(), d())]), ("rst", [REQ, rs(7)]), ("rst-head", [REQ, r(), 0.2, rs(8)]),
                     ("goaway", [REQ, ga(0, 2)]), ("close", [REQ, "CLOSE"])):
    for mode in ("never", "always"):
        c("fetch-%s-%s" % (name, mode), config="    http-reuse %s\n" % mode + FMT, serve=[script + [REQ, both(r(), d())]], clients=[[GET, ("wait", 0.3), GET]], unordered=True)
for name, extra in (("idle-ping", "idle-ping 200ms"), ("check-reuse", "check inter 300ms check-reuse-pool"), ("check-ping", "check inter 300ms idle-ping 500ms")):
    c(name, listen=CONFIG.replace("proto h2", "proto h2 " + extra), config="    option httpchk\n" if "check" in name else "",
      serve=[[REQ, both(r(), d()), REQ, both(r(), d()), REQ, both(r(), d())]], clients=[[GET]], after=0.45, unordered=True)

# A response which is over while the upload stands.
for proto in ("h2", "h1"):
    c("upload-stalls-" + proto, listen=CONFIG if proto == "h2" else CONFIG.replace(" proto h2", ""),
      serve=[[REQ, both(r(), d())]] if proto == "h2" else [[b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"]],
      clients=[[b"POST /p HTTP/1.1\r\nHost: a\r\nContent-Length: 9\r\n\r\nabc", ("wait", 2.6)]])

# Lua before the server.
import atexit as _atexit
import tempfile as _tempfile

LUA = _tempfile.NamedTemporaryFile("w", suffix=".lua", delete=False)
LUA.write('core.register_action("tag", {"http-req", "http-res"}, function(txn) core.msleep(20) txn:set_var("txn.t", "1") end)\n')
LUA.close()
_atexit.register(os.unlink, LUA.name)
for name, rules in (("lua-req", "    http-request lua.tag\n"), ("lua-res", "    http-response lua.tag\n")):
    c(name, listen=tuned("lua-load %s" % LUA.name), config=rules, serve=[[REQ, both(r(), d())]])
