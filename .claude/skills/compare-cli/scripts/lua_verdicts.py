"""What the client gets and what `show stat` counts when a Lua action or service returns each verdict or fails,
in every rule set.

    lua_verdicts.py <reference haproxy> <ours> [case:where...]     (SHOW=1 with ONE=1: one binary, with its log)

Ports are all held until the configuration is written: two proxies on one port would share its connections."""
import difflib, os, sys, subprocess, time, socket, threading, tempfile, shutil
if os.environ.get("ONE") is None:
    two = [subprocess.run([sys.executable, __file__, os.path.abspath(b)] + sys.argv[3:], capture_output=True, text=True,
                          env=dict(os.environ, ONE="1"), timeout=120).stdout.splitlines() for b in sys.argv[1:3]]
    sys.stdout.writelines(l + "\n" for l in difflib.unified_diff(*two, "reference", "ours", lineterm="", n=0))
    print(len(two[0]), "cases,", sum(a != b for a, b in zip(*two)), "differ")
    sys.exit()
b = sys.argv[1]; only = sys.argv[2:]
d = tempfile.mkdtemp(prefix="verdicts.")
lua = r'''
local acts = {err=act.ERROR, inv=act.INVALID, deny=act.DENY, abort=act.ABORT, done=act.DONE, stop=act.STOP}
for n, v in pairs(acts) do
  core.register_action(n, {"http-req","http-res","tcp-req","tcp-res"}, function(txn) return v end)
end
core.register_action("boom", {"http-req","http-res","tcp-req","tcp-res"}, function(txn) error("boom") end)
core.register_service("sboom", "http", function(a) error("boom") end)
core.register_service("sboom2", "http", function(a) a:set_status(200) a:start_response() error("boom") end)
core.register_service("snone", "http", function(a) end)
core.register_service("tboom", "tcp", function(a) error("boom") end)
'''
open(d+"/x.lua","w").write(lua)
srv = socket.socket(); srv.bind(("127.0.0.1",0)); srv.listen(100)
def serve():
    while True:
        c = srv.accept()[0]
        def one(c):
            try:
                c.recv(1000); c.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
                c.recv(1000)
            except OSError: pass
            c.close()
        threading.Thread(target=one, args=(c,), daemon=True).start()
threading.Thread(target=serve, daemon=True).start()
sp = srv.getsockname()[1]
held = []
def port():
    s = socket.socket(); s.bind(("127.0.0.1",0)); held.append(s); return s.getsockname()[1]
cases = []
for n in ("err","inv","deny","abort","done","stop","boom"):
    for where in ("http-req","http-res","tcp-req","tcp-res","tcpm-req","tcpm-res"):
        cases.append((n, where))
for s in ("sboom","sboom2","snone","tboom"):
    cases.append((s, "svc"))
if only: cases = [c for c in cases if c[0]+":"+c[1] in only]
cfg = "global\n  lua-load %s/x.lua\n  stats socket unix@%s/s.sock level admin\n  log stdout format raw local0\n  nbthread 1\ndefaults\n  log global\n  log-format \"%%ST %%ts %%ft %%b\"\n  timeout client 3s\n  timeout server 3s\n  timeout connect 3s\n" % (d,d)
ports = {}
for i,(n,where) in enumerate(cases):
    p = port(); name = "c%d" % i; ports[name] = p
    mode = "tcp" if where.startswith("tcpm") or n=="tboom" else "http"
    rule = {"http-req": "http-request lua.%s" % n, "http-res": "http-response lua.%s" % n,
            "tcp-req": "tcp-request inspect-delay 1s\n  tcp-request content lua.%s if { req.len gt 0 }" % n,
            "tcp-res": "tcp-response inspect-delay 1s\n  tcp-response content lua.%s if { res.len gt 0 }" % n,
            "tcpm-req": "tcp-request inspect-delay 1s\n  tcp-request content lua.%s if { req.len gt 0 }" % n,
            "tcpm-res": "tcp-response inspect-delay 1s\n  tcp-response content lua.%s if { res.len gt 0 }" % n,
            "svc": ("tcp-request content use-service lua.%s" if n=="tboom" else "http-request use-service lua.%s") % n}[where]
    cfg += "frontend f%s\n  mode %s\n  bind 127.0.0.1:%d\n  default_backend b%s\n" % (name, mode, p, name)
    front = rule if where in ("svc","tcp-req","tcpm-req","http-req") else ""
    back = rule if not front else ""
    cfg += "  %s\n" % front if front else ""
    cfg += "backend b%s\n  mode %s\n  server s 127.0.0.1:%d\n" % (name, mode, sp)
    if back: cfg += "  %s\n" % back
open(d+"/c.cfg","w").write(cfg)
for s in held: s.close()
pr = subprocess.Popen([b,"-db","-f",d+"/c.cfg"], stdout=open(d+"/out","w"), stderr=subprocess.STDOUT)
try:
    time.sleep(0.5)
    res = {}
    for name, p in ports.items():
        s = socket.create_connection(("127.0.0.1", p), timeout=4)
        s.sendall(b"GET / HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\r\n")
        r = b""
        try:
            while True:
                x = s.recv(1000)
                if not x: r += b"<EOF>"; break
                r += x
        except socket.timeout: r += b"<open>"
        except OSError as e: r += b"<reset>"
        res[name] = r.split(b"\r\n")[0][:40] + (b" " + r[-5:])
        s.close()
    time.sleep(0.5)
    q = socket.socket(socket.AF_UNIX); q.connect(d+"/s.sock"); q.sendall(b"show stat\n"); t = b""
    while True:
        x = q.recv(65536)
        if not x: break
        t += x
    lines = t.decode().splitlines(); head = lines[0].lstrip("# ").split(",")
    cols = "ereq econ eresp wretr wredis dreq dresp eint cli_abrt srv_abrt stot intercepted req_tot connect".split()
    rows = {}
    for l in lines[1:]:
        f = l.split(",")
        if len(f) < 3: continue
        rows[(f[0], f[1])] = " ".join("%s=%s" % (c, f[head.index(c)]) for c in cols if c in head and f[head.index(c)] not in ("", "0"))
    for i,(n,where) in enumerate(cases):
        name = "c%d" % i
        print(n, where, res[name], "| F:", rows.get(("f"+name,"FRONTEND")), "| B:", rows.get(("b"+name,"BACKEND")), "| S:", rows.get(("b"+name,"s")))
finally:
    pr.kill(); pr.wait()
    if os.environ.get("SHOW"): print(open(d+"/out").read())
    shutil.rmtree(d)
