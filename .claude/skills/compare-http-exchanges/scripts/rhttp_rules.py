#!/usr/bin/env python3
"""Lua actions, fetches, services and `tcp-request` rules on reversed
connections: the reference dials and attaches, then ours takes one side.

    python3 -B rhttp_rules.py OUR_BINARY     # 1 min
"""
import difflib, os, re, socket, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from exchange import free_port as port, REF as R  # noqa: E402
LUA = r'''
core.register_action("note", {"tcp-req","http-req","http-res"}, function(txn)
  local f = txn.f
  txn:set_var("txn.note", string.format("src=%s fe=%s sid=%s dl=%s", f:src() or "nil", f:fe_name() or "nil", tostring(f:srv_id()), tostring(f:req_ver())))
  core.Info("note " .. (txn:get_var("txn.note") or "?"))
end, 0)
core.register_fetches("who", function(txn) return txn.f:src() .. "/" .. txn.f:dst_port() * 0 .. "/" .. tostring(txn.f:ssl_fc()) end)
core.register_converters("tag", function(s) return "<" .. s .. ">" end)
core.register_service("svc", "http", function(applet)
  local body = applet:get_body()
  local out = "svc " .. applet.method .. " " .. applet.path .. " " .. applet.version .. " " .. #body .. " " .. applet.f:src()
  applet:set_status(200)
  applet:add_header("content-length", tostring(#out))
  applet:start_response()
  applet:send(out)
end)
core.register_service("tsvc", "tcp", function(applet) applet:send("x") end)
'''
# `%bi:%bp` of a reversed connection tells whether something asked for `dst` before the attach.
FMT = '"%ST %tsc %B %U %f %b/%s rc=%rc %[var(txn.note)] %[var(sess.n)] bi=%bi:%bp %{+Q}r"'
def req(p, method="GET", path="/x", body=b"", headers=""):
    try:
        s=socket.create_connection(('127.0.0.1',p)); s.settimeout(6)
        s.sendall(("%s %s HTTP/1.1\r\nHost: a\r\nConnection: close\r\ncontent-length: %d\r\n%s\r\n"%(method,path,len(body),headers)).encode()+body)
        out=b""
        while True:
            g=s.recv(4096)
            if not g: break
            out+=g
        return re.sub(r"date: [^\r]*\r\n","",out.decode(errors="replace")).replace("\r\n","|")
    except OSError as e: return type(e).__name__
def run(edge, dev, devrules, edgerules="", backrules=""):
    d=tempfile.mkdtemp(prefix="rhr-")
    pub, priv = port(), port()
    open(d+"/s.lua","w").write(LUA)
    head=f'''global
    expose-experimental-directives
    nbthread 1
    uid 0
    log stdout format raw daemon
    lua-load {d}/s.lua
defaults
    mode http
    log global
    log-format {FMT}
    timeout client 3s
    timeout connect 1s
    timeout server 3s
'''
    open(d+"/edge.cfg","w").write(head+f'''frontend pub
    bind 127.0.0.1:{pub}
    default_backend dev
backend dev
    server srv rhttp@
    {backrules}
frontend reg
    bind 127.0.0.1:{priv} proto h2
    {edgerules}
    tcp-request session attach-srv dev/srv
''')
    open(d+"/dev.cfg","w").write(head+f'''backend be
    server gw 127.0.0.1:{priv} proto h2
frontend f
    bind rhttp@be/gw
    {devrules}
    http-request return status 200 content-type text/plain lf-string "ok %[var(txn.note)] %[var(sess.n)]"
''')
    procs=[]; out=[]
    try:
        for n,b in (("edge",edge),("dev",dev)):
            procs.append(subprocess.Popen([b,"-db","-f",d+f"/{n}.cfg"], stdout=open(d+f"/{n}.log","w"), stderr=subprocess.STDOUT))
            time.sleep(0.3)
        time.sleep(0.4)
        out.append(req(pub)); out.append(req(pub,"POST","/p",b"abc")); out.append(req(pub, headers="x-kill: 1\r\n"))
        time.sleep(0.3); out.append("fourth " + req(pub)); time.sleep(2); out.append("alive %s" % [p.poll() for p in procs])
    finally:
        for p in reversed(procs): p.kill(); p.wait()
    for n in ("edge","dev"):
        for l in open(d+f"/{n}.log").read().splitlines():
            if l.startswith("[NOTICE]") or "root user" in l: continue
            l=l.replace(d,"D").replace(str(priv),"PRIV").replace(str(pub),"PUB").replace("haproxy.main","x.main")
            out.append(n+": "+re.sub(r"\(\d+\)","(P)",l))
    subprocess.run(["rm","-rf",d])
    return out
DEV = {
 "lua-http": "http-request lua.note",
 "lua-fetch": "http-request set-var(txn.note) lua.who,lua.tag",
 "lua-svc": "http-request use-service lua.svc",
 "lua-conn": "tcp-request connection set-var(sess.n) src\n    tcp-request session set-var(sess.n) fe_name",
 "content": "tcp-request content set-var(txn.note) src\n    tcp-request content set-var(sess.n) req.ver",
 "content-lua": "tcp-request content lua.note",
 "content-reject": "tcp-request content reject if { req.hdr(x-kill) -m found }",
 "content-delay": "tcp-request inspect-delay 500ms\n    tcp-request content accept if { req.hdr(x-kill) -m found }\n    tcp-request content set-var(txn.note) str(late)",
 "content-capture": "tcp-request content capture req.hdr(host) len 20\n    tcp-request content track-sc0 src table tb\n    http-request return status 200 hdr sc %[sc_http_req_cnt(0)]\nbackend tb\n    stick-table type ip size 10 expire 1m store http_req_cnt,conn_cur,conn_cnt\nfrontend f2\n    bind 127.0.0.1:0",
 "conn-silent": "tcp-request connection silent-drop if { src 10.0.0.0/8 }\n    tcp-request session silent-drop if { src 10.0.0.0/8 }",
 "content-switch": "tcp-request content switch-mode http\n    tcp-request content set-priority-class int(1)",
 "content-send": "tcp-request content send-spoe-group x y",
 "http-reject": "http-request reject if { req.hdr(x-kill) -m found }",
 "http-silent": "http-request silent-drop if { req.hdr(x-kill) -m found }",
 "http-tarpit": "timeout tarpit 300ms\n    http-request tarpit if { req.hdr(x-kill) -m found }",
 "conn-track": "tcp-request connection track-sc0 src table tb\n    http-request return status 200 hdr sc %[sc_conn_cur(0)]/%[sc_conn_cnt(0)]\nbackend tb\n    stick-table type ip size 10 expire 1m store http_req_cnt,conn_cur,conn_cnt\nfrontend f2\n    bind 127.0.0.1:0",
}
EDGE = {
 "e-lua": ("tcp-request session lua.note", ""),
 "e-content": ("tcp-request content set-var(sess.n) src", ""),
 "e-content-reject": ("tcp-request content reject if { src 127.0.0.0/8 }", ""),
 "e-delay": ("tcp-request inspect-delay 500ms\n    tcp-request content accept if WAIT_END", ""),
 "e-back-lua": ("", "http-request lua.note\n    http-response lua.note"),
 "e-back-content": ("", "tcp-request content set-var(txn.note) be_name\n    tcp-response content set-var(sess.n) res.ver"),
 "e-dst": ("tcp-request session set-var(sess.n) dst", ""),
 "e-dst-port": ("tcp-request connection set-var(sess.n) dst_port", ""),
 "e-fc-dst": ("tcp-request session set-var(sess.n) fc_dst", ""),
 "e-dst-local": ("tcp-request session accept if { dst_is_local }", ""),
 "e-dst-unasked": ("tcp-request session accept if { src 10.0.0.0/8 } { dst 10.0.0.1 }", ""),
 "e-set-dst": ("tcp-request session set-dst ipv4(10.1.2.3)", ""),
 "e-set-src": ("tcp-request session set-src ipv4(10.1.2.3)", ""),
 "e-back-fetch": ("", "http-response set-header x-b %[bc_src]-%[bc_dst]-%[bc_reused]-%[srv_name]\n    http-request set-var(txn.note) lua.who"),
}
ours=os.path.abspath(sys.argv[1])
cases=[(n,(v,)) for n,v in DEV.items()]+[(n,("",v[0],v[1])) for n,v in EDGE.items()]
def one(c):
    name,args=c
    want=run(R,R,*args)
    if name.startswith("e-"): got=run(ours,R,*args)
    else: got=run(R,ours,*args)
    return name,want,got
n=0
with ThreadPoolExecutor(4) as ex:
    for name,a,b in ex.map(one,cases):
        if a!=b:
            n+=1; print("== DIFF",name); print("\n".join(difflib.unified_diff(a,b,lineterm="",n=1)))
        else: print("same",name,len(a),a[0][:60])
print(len(cases),"cases",n,"differ")
