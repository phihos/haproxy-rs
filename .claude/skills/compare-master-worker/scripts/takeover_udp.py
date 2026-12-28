#!/usr/bin/env python3
"""Sends syslog datagrams and QUIC requests through a `log-forward` section and a QUIC bind line while the process
behind them is replaced eight times with `-x`, the two binaries in turn.

    takeover_udp.py REFERENCE OLD NEW      as root; REFERENCE is also the QUIC client

Says how many datagrams were lost and what the requests got. A request in flight during a takeover may get a 502.
"""
import collections, os, shutil, socket, subprocess, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "../../compare-namespaces"))
import lab

R, o, n = (os.path.abspath(a) for a in sys.argv[1:4])
lab.enter()
os.chdir(tempfile.mkdtemp(prefix="tu"))
subprocess.run("openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout k.pem -out c.pem "
               "-days 2 -subj /CN=a 2>/dev/null && cat c.pem k.pem > crt.pem", shell=True, check=True)

open('q.cfg','w').write("""global
    nbthread 4
    stats socket unix@q.sock level admin expose-fd listeners
    hard-stop-after 3s
defaults
    mode http
    timeout client 3s
    timeout server 3s
    timeout connect 3s
frontend q
    bind quic4@127.0.0.1:12781 ssl crt crt.pem alpn h3
    http-request return status 200
log-forward lf
    dgram-bind 127.0.0.1:12782
    log 127.0.0.1:12783 local0
""")
open('qc.cfg','w').write("""global
    expose-experimental-directives
defaults
    mode http
    timeout client 3s
    timeout server 2s
    timeout connect 2s
    retries 0
    http-reuse never
frontend f
    bind 127.0.0.1:12784
    default_backend b
backend b
    server s quic4@127.0.0.1:12781 ssl verify none alpn h3
""")
col=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); col.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,1<<23); col.bind(('127.0.0.1',12783)); col.settimeout(0.5)
got=set(); stop=False; sent=[0]; res=collections.Counter()
def collect():
    while not stop:
        try: d=col.recv(4096)
        except OSError: continue
        got.add(int(d.rsplit(b'n=',1)[1]))
def udp():
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    while not stop:
        sent[0]+=1; s.sendto(b'<13>Jan  1 00:00:00 h t: n=%d'%sent[0],('127.0.0.1',12782)); time.sleep(0.001)
def quic():
    while not stop:
        try:
            s=socket.create_connection(('127.0.0.1',12784),timeout=5); s.sendall(b'GET / HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\r\n'); res[s.recv(20)[:12]]+=1; s.close()
        except OSError as e: res[type(e).__name__]+=1
        time.sleep(0.01)
def start(b,*extra): return subprocess.Popen([b,'-db','-q','-f','q.cfg',*extra],stderr=subprocess.DEVNULL)
p=start(o); cl=subprocess.Popen([R,'-db','-q','-f','qc.cfg'],stderr=subprocess.DEVNULL); time.sleep(0.5)
ts=[threading.Thread(target=f) for f in (collect,udp,quic,quic)]
for t in ts: t.start()
time.sleep(1)
for i in range(8):
    b=[n,o][i%2]; q=start(b,'-x','q.sock','-sf',str(p.pid)); p.wait(10); p=q; time.sleep(0.4)
time.sleep(1); stop=True
for t in ts: t.join()
print('datagrams lost',sent[0]-len(got),'of',sent[0],'quic requests',dict(res))
p.kill(); cl.kill(); p.wait(); cl.wait(); shutil.rmtree(os.getcwd(), ignore_errors=True)
