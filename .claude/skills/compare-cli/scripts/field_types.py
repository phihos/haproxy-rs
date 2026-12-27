#!/usr/bin/env python3
"""Name, tags and type of every field of `show info` and `show stat`, typed and JSON, with a configuration that
has each kind of object. Run it for each binary and diff the lines which do not start with `[`.

    python3 -B field_types.py <haproxy>
"""
import os,sys,socket,subprocess,time,tempfile,threading,re,shutil
if len(sys.argv)<2: sys.exit(__doc__)
binary=os.path.abspath(sys.argv[1]); d=tempfile.mkdtemp()
def freeport():
    s=socket.socket(); s.bind(("127.0.0.1",0)); p=s.getsockname()[1]; s.close(); return p
fp,fs,sp,ss_=freeport(),freeport(),freeport(),freeport()
subprocess.run(f"cd {d}; openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=a -keyout k -out c 2>/dev/null; cat c k > pem",shell=True,check=True)
srv=socket.socket(); srv.bind(("127.0.0.1",sp)); srv.listen(50)
def serve():
    while True:
        c,_=srv.accept()
        def h(c):
            try:
                while c.recv(4096): c.sendall(b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncache-control: max-age=60\r\ncontent-length: 2\r\n\r\nok")
            except OSError: pass
        threading.Thread(target=h,args=(c,),daemon=True).start()
threading.Thread(target=serve,daemon=True).start()
open(d+"/c.cfg","w").write(f"""global
    stats socket {d}/s.sock level admin
    description dd
    node nn
    ssl-server-verify none
defaults
    mode http
    timeout client 5s
    timeout server 5s
    timeout connect 5s
    option socket-stats
cache c
    total-max-size 1
frontend f
    bind 127.0.0.1:{fp} name l1
    bind 127.0.0.1:{fs} ssl crt {d}/pem alpn h2,http/1.1 name l2


    http-request cache-use c
    http-response cache-store c
    filter cache c
    filter compression
    compression algo gzip
    stick-table type ip size 100 expire 1m store http_req_cnt
    http-request track-sc0 src
    default_backend b
backend b
    cookie SRV insert
    server s 127.0.0.1:{sp} check agent-check agent-port {sp} inter 100ms cookie a maxconn 5 track-never
    server s2 127.0.0.1:{sp} cookie b backup observe layer4 check
    server s3 127.0.0.1:{sp} ssl track b/s2
listen t
    mode tcp
    bind 127.0.0.1:{ss_}
    server s 127.0.0.1:{sp}
""".replace(" track-never",""))
p=subprocess.Popen([binary,"-db","-f",d+"/c.cfg"],stdout=subprocess.DEVNULL,stderr=sys.stdout)
for _ in range(200):
    if os.path.exists(d+"/s.sock"): break
    time.sleep(0.02)
time.sleep(0.4)
def cmd(c):
    s=socket.socket(socket.AF_UNIX); s.connect(d+"/s.sock"); s.sendall(c.encode()+b"\n"); o=b""
    while x:=s.recv(65536): o+=x
    return o.decode()
for port in (fp,fp,ss_):
    subprocess.run(["curl","-s","-m","2","--compressed",f"http://127.0.0.1:{port}/a"],stdout=subprocess.DEVNULL)
subprocess.run(["curl","-sk","-m","2",f"https://127.0.0.1:{fs}/b"],stdout=subprocess.DEVNULL)
time.sleep(1.2)
for c in ("show info typed","show info typed float","show stat typed","show info json","show info json float","show stat json"):
    out=cmd(c); print("#",c)
    if "json" in c:
        for m in re.finditer(r'"(?:field)":\{"pos":(\d+),"name":"([^"]*)"\},(?:"processNum":\d+,)?"tags":(\{[^}]*\}),"value":\{"type":"(\w+)"',out):
            print(m[1],m[2],m[3],m[4])
        objs=re.findall(r'"objType":"(\w+)"',out); print(len(objs),"objects", out.count("}"))
    else:
        for line in out.splitlines():
            f=line.split(":",3)
            if len(f)>=3: print(f[0],f[1],f[2])
p.kill(); p.wait(); shutil.rmtree(d)

