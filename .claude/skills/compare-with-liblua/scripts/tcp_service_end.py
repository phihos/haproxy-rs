#!/usr/bin/env python3
"""The termination state and `%B %U` of a `mode tcp` `use-service`, for what the client sends and when.

    tcp_service_end.py <reference haproxy> <ours>

The reference gives the same lines on an idle machine (give it twice to see; under load, which side of the first
call data falls on moves). `%U` of `line big` shows that a service which has read
what it asked for and is blocked on its output takes no more in.
NAMES="now late" runs some of the services only.

What C does (`task_process_applet`): what the client has sent by the service's last run is consumed; if that run
left output, anything of the client which comes later ends the stream `SD`, else it is read and dropped."""
import difflib
LUA = r'''
core.register_service("now", "tcp", function(a) a:send("bye\n") end)
core.register_service("late", "tcp", function(a) core.msleep(300) a:send("bye\n") end)
core.register_service("line", "tcp", function(a) a:send("got " .. tostring(a:getline())) end)
core.register_service("none", "tcp", function(a) end)
core.register_service("lnone", "tcp", function(a) core.msleep(300) end)
core.register_service("err", "tcp", function(a) core.msleep(300) error("x") end)
core.register_service("talk", "tcp", function(a) a:send("bye\n") core.msleep(300) end)
core.register_service("rsleep", "tcp", function(a) a:getline() core.msleep(300) a:send("bye\n") end)
core.register_service("rtalk", "tcp", function(a) a:send("bye\n") a:getline() end)
'''
import os, sys, subprocess, time, socket, tempfile, shutil, re
if os.environ.get("ONE") is None:
    two = [subprocess.run([sys.executable, __file__, os.path.abspath(b)], capture_output=True, text=True,
                          env=dict(os.environ, ONE="1"), timeout=200).stdout.splitlines() for b in sys.argv[1:3]]
    sys.stdout.writelines(l + "\n" for l in difflib.unified_diff(*two, "reference", "ours", lineterm="", n=0))
    sys.exit()
b = sys.argv[1]; d = tempfile.mkdtemp(prefix="svc.")
open(d + "/s.lua", "w").write(LUA)
names = os.environ.get("NAMES", "now late line none lnone err talk rsleep rtalk").split(); held=[]
ports = {}
for n in names:
    s = socket.socket(); s.bind(("127.0.0.1",0)); held.append(s); ports[n]=s.getsockname()[1]
cfg = "global\n  lua-load %s\n  log stdout format raw local0\n  nbthread 1\ndefaults\n  log global\n  mode tcp\n  timeout client 2s\n  timeout server 2s\n  timeout connect 2s\n  log-format \"%%ft %%ts %%B %%U\"\n" % (d + "/s.lua")
for n in names: cfg += "frontend %s\n  bind 127.0.0.1:%d\n  tcp-request content use-service lua.%s\n" % (n, ports[n], n)
open(d+"/c","w").write(cfg)
for s in held: s.close()
pr = subprocess.Popen([b,"-db","-f",d+"/c"], stdout=open(d+"/o","w"), stderr=subprocess.STDOUT); time.sleep(0.5)
def run(n, what):
    s = socket.create_connection(("127.0.0.1", ports[n]), timeout=3); r=b""
    try:
        what(s)
        while True:
            x=s.recv(100)
            if not x: r+=b"<EOF>"; break
            r+=x
    except socket.timeout: r+=b"<open>"
    except OSError as e: r+=b"<%s>" % type(e).__name__.encode()
    s.close(); return r
def nothing(s): pass
def data(s): s.sendall(b"hello\nmore\n")
def shut(s): s.sendall(b"hello\nmore\n"); s.shutdown(1)
def two(s): s.sendall(b"hel"); time.sleep(0.1); s.sendall(b"lo\nmore\n")
def after(s): time.sleep(0.6); s.sendall(b"zzz\n")
def halves(s): s.sendall(b"hello\n"); time.sleep(0.15); s.sendall(b"more\n")
def during(s): time.sleep(0.1); s.sendall(b"zzz\n")
def big(s): s.sendall(b"x"*100000)
res = []
for n in names:
    for w in (nothing, data, shut, two, during, after, halves, big):
        out = run(n, w); time.sleep(0.5)
        res.append("%s %s %r" % (n, w.__name__, out[:30]))
pr.kill(); pr.wait()
log = [l for l in open(d+"/o").read().splitlines() if re.match(r"(%s) " % "|".join(names), l)]
for a, l in zip(res, log): print(a, "|", l)
print(len(res), len(log)); shutil.rmtree(d)
