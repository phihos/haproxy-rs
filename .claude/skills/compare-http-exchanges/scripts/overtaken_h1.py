#!/usr/bin/env python3
"""An HTTP/1 client which leaves while its server is connecting: one line per case, for a diff of two binaries.
usage: overtaken_h1.py HAPROXY"""
import os,re,shutil,socket,struct,subprocess,sys,tempfile,threading,time
from concurrent.futures import ThreadPoolExecutor
def free():
    s=socket.socket(); s.bind(("127.0.0.1",0)); p=s.getsockname()[1]; s.close(); return p
TMP=tempfile.mkdtemp(prefix="overtaken-h1-")
def run(binary,srv,body,flt,end,gap,name):
    got=[]
    ok=socket.socket(); ok.bind(("127.0.0.1",0)); ok.listen(5 if srv!="hole" else 0)
    ap=ok.getsockname()[1]; fill=[]
    if srv=="hole":
        for i in range(3):
            c=socket.socket(); c.setblocking(False); c.connect_ex(("127.0.0.1",ap)); fill.append(c)
    if srv=="dead": ok.close()
    def serve():
        try:
            while True:
                c,_=ok.accept(); data=b""; c.settimeout(0.5)
                try:
                    while True:
                        d=c.recv(65536)
                        if not d: break
                        data+=d
                        if b"\r\n\r\n" in data and len(data.split(b"\r\n\r\n",1)[1])>=body:
                            c.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"); 
                except Exception: pass
                got.append("head=%d body=%d"%(b"\r\n\r\n" in data, len(data.split(b"\r\n\r\n",1)[-1]) if b"\r\n\r\n" in data else 0))
                c.close()
        except OSError: pass
    if srv in ("up","pause"): threading.Thread(target=serve,daemon=True).start()
    p=free(); d=os.path.join(TMP,name); os.makedirs(d,exist_ok=True)
    lua=""
    if flt=="lua":
        lua="  lua-load %s\n"%os.path.join(TMP,"pass.lua")
    open(d+"/h.cfg","w").write("""global
  log stdout format raw local0
  nbthread 1
%sdefaults
  mode http
  timeout client 2s
  timeout server 2s
  timeout connect 300ms
  option httplog
  retries 0
  log global
listen li
  bind 127.0.0.1:%d
%s%s  server s1 127.0.0.1:%d
""" % (lua,p, {"none":"","trace":"  filter trace quiet\n","lua":"  filter lua.pass\n"}[flt], "  http-request pause 100\n" if srv=="pause" else "", ap))
    pr=subprocess.Popen([binary,"-db","-f",d+"/h.cfg"],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
    for i in range(100):
        try: socket.create_connection(("127.0.0.1",p),0.1).close(); break
        except OSError: time.sleep(0.02)
    time.sleep(0.05)
    c=socket.create_connection(("127.0.0.1",p)); c.settimeout(1.5)
    req=b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: %d\r\n\r\n"%body+b"b"*body
    resp=b""
    try:
        c.sendall(req)
        if gap: time.sleep(gap)
        if end=="shut": c.shutdown(socket.SHUT_WR)
        if end in ("close","reset"):
            if end=="reset": c.setsockopt(socket.SOL_SOCKET,socket.SO_LINGER,struct.pack("ii",1,0))
            c.close()
        else:
            while True:
                d_=c.recv(65536)
                if not d_: resp+=b"<eof>"; break
                resp+=d_
    except Exception as e: resp+=type(e).__name__.encode()
    time.sleep(0.9)
    pr.kill(); out=pr.stdout.read().decode(); ok.close()
    lg=[]
    for l in out.splitlines():
        m=re.search(r'li/(\S+) (-?\d+)/(-?\d+)/(-?\d+)/(-?\d+)/\S+ (-?\d+) .* (\S\S\S\S) \d',l)
        if m and "BADREQ" not in l: lg.append("%s %s %s"%(m[1],m[6],m[7]))
    return "%s | %s | %s | %s"%(name, resp[:12].decode("latin1")+("<eof>" if resp.endswith(b"<eof>") else ""), ";".join(got), ";".join(lg))
open(os.path.join(TMP,"pass.lua"),"w").write("""
local F = {}
F.__index = F
F.id = "pass"
F.flags = filter.FLT_CFG_FL_HTX
function F:new() return setmetatable({}, F) end
function F:start_analyze(txn, chn) filter.register_data_filter(self, chn) end
function F:http_payload(txn, msg) end
core.register_filter("pass", F, function(f, args) return f end)
""")
cases=[(s,b,f,e,g) for s in ["up","hole","dead","pause"] for b in [0,5,20000,100000] for f in ["none","trace","lua"] for e in ["none","shut","close","reset"] for g in [0,0.05] if not (e=="none" and g)]
with ThreadPoolExecutor(8) as ex:
    for r in ex.map(lambda c: run(sys.argv[1],*c,"%s.%d.%s.%s.%s"%c), cases): print(r,flush=True)
shutil.rmtree(TMP)
