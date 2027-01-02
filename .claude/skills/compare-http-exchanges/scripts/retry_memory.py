#!/usr/bin/env python3
"""retry_memory.py BINARY N KIND: VmRSS per request held while the server has it whole and has answered
nothing. KIND: get, post4k, post16k; prefix 'none-' for `retry-on none`, 'h2-' for HTTP/2 clients;
'filter-' (`filter trace quiet`), 'tls-' (HTTP/1 over TLS) and 'buffer-' (`option http-buffer-request`)."""
import socket,subprocess,sys,threading,time,os,tempfile,resource,struct
resource.setrlimit(resource.RLIMIT_NOFILE,(20000,20000))
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
sys.dont_write_bytecode=True
import ssl
from exchange import REF
from h2frames import PREFACE,settings,frame,field,HEADERS,DATA,EH,ES
b,n,kind=sys.argv[1],int(sys.argv[2]),sys.argv[3]
on="none" if kind.startswith("none-") else "all-retryable-errors"
h2=kind.startswith("h2-"); k=kind.split("-")[-1]
prefixes=kind.split("-")[:-1]; tls="tls" in prefixes
CERT=os.path.join(os.path.dirname(REF),"reg-tests/ssl/certs/common.pem")
size={"get":0,"post4k":4000,"post16k":15000}[k]
W=tempfile.mkdtemp(prefix="held-")
def free():
    with socket.socket() as s: s.bind(('127.0.0.1',0)); return s.getsockname()[1]
srv=socket.socket(); srv.bind(('127.0.0.1',0)); srv.listen(4096); sp=srv.getsockname()[1]
keep=[]; got=[]
def serve(c):
    d=b""
    while True:
        x=c.recv(65536)
        if not x: return
        d+=x
        i=d.find(b"\r\n\r\n")
        if i>=0 and len(d)-i-4>=size: break
    got.append(1)
def accept():
    while True:
        c,_=srv.accept(); keep.append(c); threading.Thread(target=serve,args=(c,),daemon=True).start()
threading.stack_size(65536)
threading.Thread(target=accept,daemon=True).start()
port=free()
open(W+"/c","w").write(f"global\n nbthread 1\n maxconn 2000\ndefaults\n mode http\n timeout client 60s\n timeout server 60s\n timeout connect 5s\nfrontend f\n bind 127.0.0.1:{port}{' proto h2' if h2 else ''}{' ssl crt '+CERT if tls else ''}\n{' filter trace quiet'+chr(10) if 'filter' in prefixes else ''}{' option http-buffer-request'+chr(10) if 'buffer' in prefixes else ''} default_backend b\nbackend b\n retry-on {on}\n server s 127.0.0.1:{sp}\n")
p=subprocess.Popen([b,"-db","-f",W+"/c"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
def rss(): return int([l for l in open(f'/proc/{p.pid}/status') if l.startswith('VmRSS')][0].split()[1])
time.sleep(0.5)
cs=[]
def send():
    c=socket.create_connection(('127.0.0.1',port))
    if tls:
        x=ssl.create_default_context(); x.check_hostname=False; x.verify_mode=ssl.CERT_NONE
        c=x.wrap_socket(c)
    cs.append(c)
    body=b"x"*size
    if h2:
        f=field(":method","POST" if size else "GET")+field(":scheme","http")+field(":path","/a")+field(":authority","a")
        if size: f+=field("content-length",str(size))
        c.sendall(PREFACE+settings()+frame(HEADERS,EH|(0 if size else ES),1,f)+(frame(DATA,ES,1,body) if size else b""))
    else:
        head=(b"POST /a HTTP/1.1\r\nHost: a\r\nContent-Length: %d\r\n\r\n"%size if size else b"GET /a HTTP/1.1\r\nHost: a\r\n\r\n")
        c.sendall(head+body)
try:
    # one first, so that what is made once does not count
    send(); time.sleep(0.5); base=rss()
    for i in range(n): send()
    for _ in range(100):
        time.sleep(0.1)
        if len(got)>=n+1: break
    time.sleep(0.5)
    print(f"{os.path.basename(os.path.dirname(b)) or b:10} {kind:14} held={len(got)-1} {(rss()-base)/n:.1f} kB/request")
finally:
    p.kill(); p.wait()
    import shutil; shutil.rmtree(W,ignore_errors=True)
