#!/usr/bin/env python3
"""Messages only traffic or the CLI says, of rules, tables and filters: each case on both binaries, side by side.

    runtime_messages.py <reference haproxy> <our haproxy> [case...] [-v]

A case is a configuration ({d} a directory of its own, {p} the frontend's port, {p2} a free one) and what is sent: raw
requests (python escapes), `cli:<command>` to the socket {d}/s.sock, `sleep:<seconds>`. Answers, standard output and standard
error are compared with ports, pointers and times masked.
"""
import subprocess, sys, socket, time, tempfile, os, re, difflib, threading
from pathlib import Path
def port():
    s=socket.socket(); s.bind(("127.0.0.1",0)); p=s.getsockname()[1]; s.close(); return p
def run(exe, cfg, reqs, files={}):
    d=tempfile.mkdtemp(prefix="rules-rt-")
    p,p2=port(),port()
    for name, text in files.items():
        if callable(text):
            # A server of the case's own, on {p2}.
            text(p2)
            continue
        os.makedirs(os.path.dirname(d+"/"+name), exist_ok=True)
        open(d+"/"+name,"w").write(text.replace("{d}",d))
    open(d+"/c.cfg","w").write(cfg.replace("{d}",d).replace("{p2}",str(p2)).replace("{p}",str(p)))
    out=open(d+"/out","w+")
    first=cfg.split("\n",1)[0]
    extra=first[len("# args:"):].split() if first.startswith("# args:") else []
    h=subprocess.Popen([exe,"-db",*extra,"-f",d+"/c.cfg"],stdout=out,stderr=out)
    for i in range(200):
        try: socket.create_connection(("127.0.0.1",p),0.2).close(); break
        except OSError:
            if h.poll() is not None: break
            time.sleep(0.02)
    time.sleep(0.1)
    res=[]
    for r in reqs:
        try:
            if r.startswith("cli:"):
                s=socket.socket(socket.AF_UNIX); s.settimeout(3); s.connect(d+"/s.sock"); s.sendall(r[4:].replace("{d}",d).replace("{p}",str(p)).encode()+b"\n")
            elif r.startswith("sleep:"):
                time.sleep(float(r[6:])); continue
            else:
                s=socket.create_connection(("127.0.0.1",p),3); s.settimeout(3)
                s.sendall(r.encode().decode("unicode_escape").encode("latin1"))
            data=b""
            while True:
                b=s.recv(65536)
                if not b: break
                data+=b
                if len(data)>100000: break
            res.append(data.decode("latin1"))
        except Exception as e:
            res.append(type(e).__name__)
        time.sleep(0.05)
    time.sleep(0.2); h.terminate()
    try: h.wait(3)
    except: h.kill(); h.wait()
    out.seek(0); log=out.read()
    text="\n".join(res)+"\n--- log\n"+log
    text=text.replace(d,"{d}").replace(str(p),"{p}").replace(str(p2),"{p2}")
    for a,b in [(r"\(\d+\)","(PID)"),(r"0x[0-9a-f]{6,}","P"),(r"127\.0\.0\.1:\d+","ADDR"),(r"/\S*/haproxy\b","HAPROXY"),(r"\d\d/\w{3}/\d{4}:[\d:.]+","DATE"),(r"\d{10}\.\d{6}","TIME"),(r"for thread tid \d","for thread tid N"),(r"date: .*","date: D"),(r"\b\d+/\d+/\d+/\d+/\d+\b","T")]:
        text=re.sub(a,b,text)
    # Threads say their lines in any order.
    lines=text.split("\n")
    at=[i for i,l in enumerate(lines) if "for thread tid N" in l]
    for i,l in zip(at, sorted(lines[i] for i in at)):
        lines[i]=l
    import shutil; shutil.rmtree(d)
    return "\n".join(lines)


HEAD = """global
    log stdout format raw local0
    stats socket {d}/s.sock level admin
defaults
    mode http
    log global
    timeout client 1s
    timeout server 1s
    timeout connect 1s
"""
CASES = {}
# stick_table.c: an expression of sc-set-gpt, sc-set-gpt0 and sc-add-gpc which gives nothing
CASES["sc-expression-without-value"] = (HEAD + """frontend f
    bind 127.0.0.1:{p}
    http-request track-sc0 src table t
    http-request sc-set-gpt(1,0) req.hdr(x),mul(1)
    http-request sc-set-gpt0(0) req.hdr(x)
    http-request sc-add-gpc(1,0) req.hdr(y)
    http-request sc-set-gpt(9,0) req.hdr(x)
    http-response sc-add-gpc(0,0) res.hdr(x)
    http-after-response sc-set-gpt(2,0) res.hdr(x)
    http-request return status 200
backend t
    stick-table type ip size 10 store gpc(2),gpt(3)
""", ["GET / HTTP/1.0\\r\\n\\r\\n", "GET / HTTP/1.0\\r\\nx: 3\\r\\ny: 4\\r\\n\\r\\n", "cli:show table t"])

# http_htx.c: post_check_errors(), which -c does not get to
CASES["errorfile-overruns"] = (HEAD + """frontend f
    bind 127.0.0.1:{p}
    errorfile 500 {d}/big.http
    http-request return status 200
""", ["GET / HTTP/1.0\\r\\n\\r\\n"], {"big.http": "HTTP/1.1 500 x\r\n\r\n" + "a" * 15800})

# fcgi-app.c: post_check_fcgi_app(), at start too; the first one refuses the start
FCGI = HEAD + """listen l
    bind 127.0.0.1:{p}
    use-fcgi-app a
    server s 127.0.0.1:1 proto fcgi
fcgi-app a
    option max-reqs 5
"""
CASES["fcgi-without-docroot"] = (FCGI, [])
CASES["fcgi-max-reqs-without-mpxs"] = (FCGI + "    docroot /\n", [])

# map.c, pattern.c and http.c: what the CLI answers
CASES["cli-map-hardening"] = (HEAD + """http-hardening p
frontend f
    bind 127.0.0.1:{p}
    http-request return status 200 hdr a "%[src,map_ip_int({d}/m)]" hdr b "%[path,map_str({d}/n)]"
""", ["cli:prepare map {d}/m", "cli:set map {d}/m 10.0.0.1 x", "cli:set map {d}/m 10.0.0.9 1", "cli:set map {d}/m #0x1 1",
      "cli:set map {d}/m #zz 1", "cli:add map {d}/m 10.0.0.2 x", "cli:add map {d}/m <<\n10.0.0.3\n",
      "cli:add map @7 {d}/m 10.0.0.2 1", "cli:set http-hardening p allow-x on", "cli:set http-hardening p abort-on-clos on",
      "cli:set http-hardening p zzz on", "cli:set http-hardening p reject-lowercase-metho on", "cli:set http-hardening q zzz on", "cli:show map {d}/m"],
    {"m": "10.0.0.1 5\n", "n": "/a b\n"})

# arg.c and map.c: what only an expression from the CLI reaches
CASES["cli-set-var-arguments"] = (HEAD + """frontend f
    bind 127.0.0.1:{p}
    http-request return status 200
""", ["cli:experimental-mode on; set var proc.a str(a),field(1,\"ab)",
      "cli:experimental-mode on; set var proc.a str(a),field(1,\\'ab)", "cli:experimental-mode on; set var proc.a str(a),field(1,\\\\'ab)",
      "cli:experimental-mode on; set var proc.a str(a),map({d}/m)", "cli:get var proc.a"], {"m": "a b\n"})

# http_ana.c: option checkcache, which logs
CASES["checkcache"] = (HEAD + """frontend f
    bind 127.0.0.1:{p}
    default_backend b
backend b
    option checkcache
    server s 127.0.0.1:{p2}
frontend g
    bind 127.0.0.1:{p2}
    http-request return status 200 hdr set-cookie a=b hdr cache-control max-age=9
""", ["GET / HTTP/1.0\\r\\n\\r\\n", "GET / HTTP/1.1\\r\\nhost: a\\r\\nconnection: close\\r\\n\\r\\n"])

# stats-file.c: what is read at start; flt_trace.c: what the trace filter says at start; httpclient_cli.c
STATS = "global\n    stats-file {d}/st\n" + HEAD + "frontend f\n    bind 127.0.0.1:{p}\n"
CASES["stats-file-no-header"] = (STATS, [], {"st": "garbage\n"})
CASES["stats-file-bad-header"] = (STATS, [], {"st": "#garbage\n"})
CASES["trace-filter-init"] = (HEAD + """frontend f
    bind 127.0.0.1:{p}
    filter trace
    filter trace name x
    http-request return status 200
""", [])
CASES["cli-httpclient"] = (HEAD + """frontend f
    bind 127.0.0.1:{p}
    http-request return status 200
""", ["cli:expert-mode on; httpclient --zzz GET http://127.0.0.1:{p}/", "cli:expert-mode on; httpclient GET",
      "cli:expert-mode on; httpclient GET nourl", "cli:expert-mode on; httpclient WAT http://127.0.0.1:{p}/"])

# log.c, sink.c: postresolve_loggers(), which -c does not get to. What it finds wrong is a diagnostic warning alone.
LOGGERS = """# args: -dD
global
    nbthread 1
    log ring@nosuch local0
    log ring@buf len 6000 local0
log-profile bi
    on any format "%bi %bp"
log-profile sd
    on accept sd "%bi"
ring buf
    size 1000
    maxlen 500
ring notcp
    size 20000
""" + HEAD + """frontend f
    bind 127.0.0.1:{p}
    log ring@buf len 900 local0
    log ring@buf len 100 local0
    log ring@buf len 600 local0
    log ring@nosuch local0
    log 127.0.0.1:1 profile bi local0
    log 127.0.0.1:1 profile sd local0
    log 127.0.0.1:1 profile nosuch local0
    log backend@nosuch local0
    log backend@f local0
    log backend@b local0
    http-request return status 200
frontend t
    mode tcp
    bind 127.0.0.1:{p2}
    log 127.0.0.1:1 profile bi local0
backend b
    server s 127.0.0.1:1
log-forward lf
    log ring@nosuch2 local0
    log ring@notcp len 50000 local0
"""
CASES["start-loggers"] = (LOGGERS, ["GET / HTTP/1.0\\r\\n\\r\\n"])
CASES["start-loggers-without-dD"] = (LOGGERS.replace("# args: -dD", "# args:"), [])

# sink.c: a ring which is none, and a sink of `traces` which no section makes
CASES["start-sinks"] = ("""traces
    trace h1 sink nosuch
    trace h2 sink nosuch2 start now
global
    log ring@stdout local0
    log ring@stderr local0
""" + HEAD + "frontend f\n    bind 127.0.0.1:{p}\n    log ring@buf0 len 90 local0\n", [])

# log.c: a datagram logger whose socket is not there, said once on standard error
CASES["logger-send-fails"] = (HEAD.replace("    log stdout format raw local0\n", "    log {d}/nosuch.sock local0\n") + """frontend f
    bind 127.0.0.1:{p}
    http-request return status 200
""", ["GET / HTTP/1.0\\r\\n\\r\\n", "GET / HTTP/1.0\\r\\n\\r\\n"])

# log.c: lf_expr_postcheck() on a format given to the CLI, after the proxies were checked
CASES["cli-set-var-fmt"] = ("# args: -dD\n" + HEAD + """frontend f
    bind 127.0.0.1:{p}
    http-request return status 200
""", ["cli:experimental-mode on; set var proc.a fmt %bi", "cli:experimental-mode on; set var proc.a fmt %[req.hdr(x)]",
      "cli:experimental-mode on; set var proc.a fmt %HM%ci", "cli:experimental-mode on; set var proc.a fmt %[path]",
      "cli:get var proc.a"])

# sink.c: `size` and a second `backing-file` after a backing file
RING = HEAD + "ring r\n    backing-file {d}/%s\n    size 20000\n    backing-file {d}/other\nfrontend f\n    bind 127.0.0.1:{p}\n"
CASES["ring-backing-resize"] = (RING % "file", [])

# sink.c: sink_postcheck(), a sink of `traces` which nothing else mentions
CASES["start-traces-sink-missing"] = ("traces\n    trace h1 sink nosuch\n" + HEAD + "frontend f\n    bind 127.0.0.1:{p}\n", [])


# log.c: lf_expr_postcheck() in a proxy which was already checked, of a log-profile whose fetch needs HTTP
CASES["start-profile-needs-http"] = ("# args: -dD\n" + """log-profile cap
    on any format "%[capture.req.method]"
""" + HEAD.replace("    mode http\n", "") + """frontend f
    bind 127.0.0.1:{p}
    log 127.0.0.1:1 profile cap local0
""", [])


# hlua.c: what the start says of scripts which fail, or which register in some threads only
def lua(script, load="lua-load", glob="", request=()):
    """A start with one script, and what it prints."""
    return ("global\n" + glob + "    tune.lua.bool-sample-conversion normal\n    %s {d}/s.lua\n" % load + HEAD +
            "frontend f\n    bind 127.0.0.1:{p}\n    http-request return status 200\n", list(request), {"s.lua": script})


CASES["lua-init-runtime-error"] = lua('core.register_init(function() error("boom") end)\n')
CASES["lua-init-error-not-a-string"] = lua('core.register_init(function() error({}) end)\n')
CASES["lua-init-out-of-memory"] = lua('core.register_init(function() local t={} while true do t[#t+1]=string.rep("x", 100000) .. #t end end)\n',
                                      glob="    tune.lua.maxmem 2\n")
CASES["lua-load-error-in-thread"] = lua('if core.thread == 2 then error("late") end\n', "lua-load-per-thread",
                                        "    nbthread 2\n")
CASES["lua-function-in-some-threads"] = lua('if core.thread == 1 then core.register_fetches("x", function() return 1 end) end\n',
                                            "lua-load-per-thread", "    nbthread 2\n")
FILTER = 'local F = {}\nF.id = "x"\nF.__index = F\nfunction F:new() return setmetatable({}, F) end\n'
REGISTER = 'core.register_filter("x", F, function(f, args) return f end)\n'
CASES["lua-filter-in-some-threads"] = lua(FILTER + "if core.thread == 1 then " + REGISTER.strip() + " end\n",
                                          "lua-load-per-thread", "    nbthread 2\n")
BOTH = ('if core.thread < 1 then core.register_fetches("x", function() return 1 end) else core.register_fetches("x", function() return 1 end) end\n'
        + FILTER + REGISTER)
CASES["lua-both-states"] = ("global\n    nbthread 2\n    tune.lua.bool-sample-conversion normal\n    lua-load {d}/a.lua\n"
                            "    lua-load-per-thread {d}/a.lua\n" + HEAD + "frontend f\n    bind 127.0.0.1:{p}\n", [], {"a.lua": BOTH})
CASES["lua-shared-with-thread-groups"] = lua("", glob="    nbthread 4\n    thread-groups 2\n    expose-experimental-directives\n"
                                             "    tune.fd.tables per-thread-group\n")


def filtered(register, head=""):
    return (HEAD.replace("global\n", "global\n    tune.lua.bool-sample-conversion normal\n    lua-load {d}/s.lua\n" + head, 1)
            + "frontend f\n    bind 127.0.0.1:{p}\n    filter lua.x a b\n    http-request return status 200\n",
            [], {"s.lua": FILTER + register})


CASES["lua-filter-new-fails"] = filtered('core.register_filter("x", F, function(f, args) error("bad " .. args[1]) end)\n')
CASES["lua-filter-new-fails-without-text"] = filtered('core.register_filter("x", F, function(f, args) error({}) end)\n')

# hlua.c: LUA_ERRERR of a filter's init, a `__close` which overflows the stack again while an overflow is handled
CASES["lua-filter-handler-error"] = filtered('local function r() local x = r() return x end\n'
    'core.register_filter("x", F, function(f, args)\n local t <close> = setmetatable({}, {__close=function() r() end})\n r()\nend)\n')

# trace.c: _trace_get_sink() at run time
CASES["cli-trace-sink-unknown"] = (HEAD + "frontend f\n    bind 127.0.0.1:{p}\n", ["cli:trace h1 sink nosuch"])

# hlua_fcn.c and hlua.c: the deprecated attributes, and an action which may not wait any more
CASES["lua-deprecated-attributes"] = (HEAD.replace("global\n", "global\n    tune.lua.bool-sample-conversion normal\n    lua-load {d}/s.lua\n", 1)
                                      + """frontend f
    bind 127.0.0.1:{p}
    http-request lua.names
    http-request return status 200
backend b
    server s 127.0.0.1:1
""", ["GET / HTTP/1.0\\r\\n\\r\\n"], {"s.lua": 'core.register_action("names", {"http-req"}, function(txn)\n'
                                      ' local b = core.backends["b"]\n local s = b.servers["s"]\n'
                                      ' core.Info(tostring(b.name) .. " " .. tostring(b.uuid) .. " " .. tostring(s.name) .. " " .. tostring(s.puid))\nend)\n'})
CASES["lua-action-cannot-yield"] = (HEAD.replace("global\n", "global\n    tune.lua.bool-sample-conversion normal\n    lua-load {d}/s.lua\n", 1)
                                    + """    timeout client 300ms
frontend f
    bind 127.0.0.1:{p}
    tcp-request inspect-delay 200ms
    tcp-request content lua.wait
    default_backend b
backend b
    server s 127.0.0.1:1
""", ["GET / HTTP/1.0\\r\\n\\r\\n", "sleep:0.5"], {"s.lua": 'core.register_action("wait", {"tcp-req"}, function(txn) core.msleep(2000) end)\n'})

# hlua.c: what CertCache.set refuses
def pem():
    with tempfile.TemporaryDirectory(prefix="rules-rt-pem-") as d:
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                        "-days", "3000", "-subj", "/CN=x", "-keyout", d + "/k", "-out", d + "/c"],
                       check=True, stderr=subprocess.DEVNULL)
        return Path(d + "/c").read_text() + Path(d + "/k").read_text()


CASES["lua-certcache-refusals"] = (HEAD.replace("global\n", "global\n    tune.lua.bool-sample-conversion normal\n    lua-load {d}/s.lua\n", 1)
                                   + """frontend f
    bind 127.0.0.1:{p} ssl crt {d}/c.pem
""", ["sleep:0.3"], {"c.pem": pem(), "s.lua": """core.register_task(function()
  local d = debug.getinfo(1, "S").source:match("@(.*)/")
  for _, t in ipairs({{}, {filename = d .. "/none"}, {filename = d .. "/c.pem", zz = "1"}, {filename = d .. "/c.pem", key = "junk"}}) do
    local ok, e = pcall(CertCache.set, t)
    core.Info(tostring(ok) .. " " .. tostring(e))
  end
end)
"""})


# hlua.c: a subscription whose handler falls behind
CASES["lua-event-queue-full"] = (HEAD.replace("global\n", "global\n    tune.lua.bool-sample-conversion normal\n    lua-load {d}/s.lua\n", 1)
                                 + """frontend f
    bind 127.0.0.1:{p}
    http-request return status 200
backend b
    server s 127.0.0.1:1
""", ["cli:" + ";".join(["disable server b/s;enable server b/s"] * 70), "sleep:0.5"],
                                 {"s.lua": 'core.event_sub({"SERVER_ADMIN"}, function(event, data, sub) core.msleep(3000) end)\n'})


# hlua.c: lua-load-per-thread with a relative file and no directory to start from: a script before it removed the one
# which `default-path` moved into
CASES["lua-per-thread-directory-gone"] = ("""global
    tune.lua.bool-sample-conversion normal
    default-path origin {d}/e
    lua-load {d}/rm.lua
    lua-load-per-thread x.lua
""", [], {"e/keep": "", "rm.lua": 'os.remove("{d}/e/keep") os.remove("{d}/e")\n'})


# server.c: what a changing and a vanishing name say
def name_server(port):
    """127.0.0.1 for three queries, 127.0.0.2 for three, NXDOMAIN for eight, then 127.0.0.2 again."""
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "compare-resolvers"))
    import dns
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", port))

    def serve():
        asked = 0
        while True:
            data, peer = s.recvfrom(4096)
            query = dns.Query(data)
            asked += 1
            if 6 < asked <= 14:
                s.sendto(dns.reply(query, rcode=3), peer)
            else:
                records = [dns.a(query.name, "127.0.0.1" if asked <= 3 else "127.0.0.2")] if query.kind == dns.A else []
                s.sendto(dns.reply(query, records), peer)

    threading.Thread(target=serve, daemon=True).start()


CASES["resolvers-address-changes"] = (HEAD + """resolvers r
    nameserver n 127.0.0.1:{p2}
    timeout resolve 100ms
    timeout retry 100ms
    hold valid 50ms
    hold nx 100ms
frontend f
    bind 127.0.0.1:{p}
backend b
    server s a.test:80 resolvers r init-addr none resolve-prefer ipv4
""", ["sleep:2.5"], {"ns": name_server})


# proto_tcp.c and proto_quic.c: a source address which the machine does not have, and a transparent one whose port
# the frontend holds
for name, server in (("connect-source-not-local", "127.0.0.1:1 source 192.0.2.1"),
                     ("connect-tproxy-source-taken", "127.0.0.1:1 source 127.0.0.1 usesrc 127.0.0.1:{p}"),
                     ("quic-connect-source-not-local", "quic4@127.0.0.1:1 ssl verify none source 192.0.2.1")):
    CASES[name] = (HEAD.replace("global\n", "global\n    expose-experimental-directives\n", 1) + """listen f
    bind 127.0.0.1:{p}
    server s """ + server + "\n", ["GET / HTTP/1.0\r\n\r\n", "sleep:0.3"])

# The transparent source is of the other family than the server, which no socket can be bound to.
CASES["quic-connect-tproxy-source-other-family"] = (HEAD.replace("global\n", "global\n    expose-experimental-directives\n", 1) + """listen f
    bind 127.0.0.1:{p}
    server s quic4@127.0.0.1:1 ssl verify none source 127.0.0.1 usesrc ipv6@::1:0
""", ["GET / HTTP/1.0\r\n\r\n", "sleep:0.3"])

def main():
    args = [a for a in sys.argv[1:] if a != "-v"]
    ref, ours, names = args[0], args[1], args[2:]
    differ = 0
    for name, (cfg, reqs, *files) in CASES.items():
        if names and name not in names:
            continue
        a, b = (run(os.path.abspath(exe), cfg, reqs, *files) for exe in (ref, ours))
        d = list(difflib.unified_diff(a.split("\n"), b.split("\n"), "ref", "ours", lineterm="", n=2))
        differ += bool(d)
        print(name, "DIFFERS" if d else "same")
        for line in d:
            print("  " + line)
        if "-v" in sys.argv:
            print(a)
    sys.exit(differ > 0)


if __name__ == "__main__":
    main()
