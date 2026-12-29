#!/usr/bin/env python3
"""When an HTTP/2 connection whose client sends no byte is closed, and what it is sent, by the kind of handshake.

h2_silent.py REFERENCE OURS      prints the cases which differ (0.3 s are let go) and how many there were
"""
import ssl,socket,subprocess,sys,time,random
from concurrent.futures import ThreadPoolExecutor
import tempfile, pathlib
HERE=pathlib.Path(__file__).resolve()
REF,OURS=sys.argv[1:3]
PLACE=tempfile.mkdtemp()
crt=str(pathlib.Path(REF).resolve().parent/'reg-tests/ssl/certs/common.pem')
PP=b'PROXY TCP4 1.2.3.4 5.6.7.8 1 2\r\n'
def one(b,name,port,opts,tls,pp,extra,ver):
    cfg=f"{PLACE}/{port}.cfg"
    open(cfg,'w').write(f"""defaults
 mode http
 {'' if 'no-client' in extra else 'timeout client 5s'}
 timeout http-request 2s
 timeout connect 1s
 timeout server 5s
 {extra.replace('no-client','')}
frontend f
 bind 127.0.0.1:{port} {opts}
 http-request return status 200
""")
    p=subprocess.Popen([b,'-db','-f',cfg],stderr=subprocess.DEVNULL,stdout=subprocess.DEVNULL); time.sleep(1)
    c=socket.create_connection(('127.0.0.1',port))
    if pp: c.sendall(PP)
    if pp==2: time.sleep(.3)
    if tls:
        x=ssl._create_unverified_context(); x.set_alpn_protocols(['h2'])
        if ver: x.maximum_version=ssl.TLSVersion.TLSv1_2
        c=x.wrap_socket(c)
    t=time.time(); c.settimeout(12); end='closed'; got=[]
    try:
        while True:
            d=c.recv(4096)
            if not d: break
            got.append((round(time.time()-t,1),len(d)))
    except socket.timeout: end='open'
    except OSError as e: end=type(e).__name__
    r=round(time.time()-t,1); p.kill(); p.wait(); return name,opts.replace(crt,'')+f" pp={pp} v12={ver} "+extra,end,r,got
T='ssl crt '+crt+' alpn h2'
jobs=[]; port=random.randint(11000,14000)
for opts,tls,pp,extra,ver in [('proto h2',0,0,'',0),('proto h2 accept-proxy',0,1,'',0),('proto h2 accept-proxy',0,2,'',0),(T,1,0,'',0),(T,1,0,'',1),(T+' accept-proxy',1,1,'',0),(T+' proto h2',1,0,'',0),(T,1,0,'timeout client-fin 1s',0),(T,1,0,'option idle-close-on-response',0),(T+' allow-0rtt',1,0,'',0),('proto h2',0,0,'timeout client-fin 1s',0),('proto h2 defer-accept',0,0,'',0),
   (T+' idle-ping 1s',1,0,'',0),('proto h2 idle-ping 1s',0,0,'',0),(T+' idle-ping 1s',1,0,'no-client',0),('proto h2 idle-ping 1s',0,0,'no-client',0),(T+' idle-ping 1s',1,0,'timeout client-fin 1s',0),(T,1,0,'no-client',0),('proto h2 idle-ping 1s accept-proxy',0,1,'',0),(T+' idle-ping 3s',1,0,'',0)]:
    for b in (REF,OURS):
        port+=1; jobs.append((b,b,port,opts,tls,pp,extra,ver))
with ThreadPoolExecutor(12) as e: out=[r[1:] for r in e.map(lambda j: one(*j),jobs)]
def near(a,b):
    return a[:2]==b[:2] and abs(a[2]-b[2])<=.3 and [n for _,n in a[3]]==[n for _,n in b[3]] and all(abs(x-y)<=.3 for (x,_),(y,_) in zip(a[3],b[3]))
bad=0
for c,o in zip(out[::2],out[1::2]):
    if not near(c,o): bad+=1; print('C   ',*c); print('ours',*o)
print(bad,'of',len(out)//2,'differ')
import shutil; shutil.rmtree(PLACE)
