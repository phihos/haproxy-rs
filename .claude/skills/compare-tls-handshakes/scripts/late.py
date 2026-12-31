"""late.py BINARY: when the pieces of a message which pauses arrive at the other end, by client and server TLS or
clear. One letter a piece: n = at once (< 80 ms), h = held by MSG_MORE (~200 ms), l = later. Run it for the reference
(twice: the first letter is n or h by timing) and ours and diff the columns. `KTLS=1` (in vm.sh): `ktls on`."""
import os,subprocess,sys,time,socket,ssl,tempfile,threading,shutil
b=sys.argv[1]; W=tempfile.mkdtemp(prefix='late-'); GAP=0.45
subprocess.run(f"openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=localhost -keyout {W}/k -out {W}/c 2>/dev/null && cat {W}/c {W}/k >{W}/p",shell=True,check=True)
sctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); sctx.load_cert_chain(f'{W}/p')
cctx=ssl.create_default_context(); cctx.check_hostname=False; cctx.verify_mode=ssl.CERT_NONE
sends={}  # case -> send times at the origin
got={}
def resp(case):
    big=b'x'*40000
    if case=='clen': return [b'HTTP/1.1 200 OK\r\nContent-Length: 300\r\n\r\n'+b'a'*100,b'b'*100,b'c'*100]
    if case=='head-alone': return [b'HTTP/1.1 200 OK\r\nContent-Length: 200\r\n\r\n',b'b'*100,b'c'*100]
    if case=='chunked': return [b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n64\r\n'+b'a'*100+b'\r\n',b'64\r\n'+b'b'*100+b'\r\n',b'64\r\n'+b'c'*100+b'\r\n0\r\n\r\n']
    if case=='close': return [b'HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n'+b'a'*100,b'b'*100,b'c'*100]
    if case=='sse': return [b'HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 300\r\n\r\n'+b'a'*100,b'b'*100,b'c'*100]
    if case=='big': return [b'HTTP/1.1 200 OK\r\nContent-Length: 120000\r\n\r\n'+big,big,big]
    if case=='interim': return [b'HTTP/1.1 103 Early Hints\r\nLink: x\r\n\r\n',b'HTTP/1.1 200 OK\r\nContent-Length: 200\r\n\r\n'+b'a'*100,b'c'*100]
def serve(c,tls):
    try:
        if tls: c=sctx.wrap_socket(c,server_side=True)
        kept=b''
        while True:
            while b'\r\n\r\n' not in kept:
                d=c.recv(65536)
                if not d: return
                kept+=d
            head,kept=kept.split(b'\r\n\r\n',1)
            path=head.split()[1].decode(); case=path.split('/')[-1]
            if case.startswith('up'):
                left=300-len(kept); seen=[]
                if kept: seen.append((time.time(),len(kept)))
                if b'100-continue' in head: c.sendall(b'HTTP/1.1 100 Continue\r\n\r\n')
                n=len(kept); kept=b''
                while n<300:
                    d=c.recv(65536)
                    if not d: break
                    n+=len(d); seen.append((time.time(),len(d)))
                got[path]=seen
                c.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n'); continue
            for i,piece in enumerate(resp(case)):
                if i: time.sleep(GAP)
                sends.setdefault(path,[]).append(time.time()); c.sendall(piece)
            if case=='close': c.close(); return
    except OSError: pass
def listen(tls):
    l=socket.socket(); l.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); l.bind(('127.0.0.1',0)); l.listen(100)
    def run():
        while True: threading.Thread(target=serve,args=(l.accept()[0],tls),daemon=True).start()
    threading.Thread(target=run,daemon=True).start(); return l.getsockname()[1]
def free():
    with socket.socket() as s: s.bind(('127.0.0.1',0)); return s.getsockname()[1]
op,ot=listen(False),listen(True)
ports={k:free() for k in ('cp','ct','nd')}
k=' ktls on' if os.environ.get('KTLS') else ''
cfg=f"""global
 expose-experimental-directives
 ssl-server-verify none
defaults
 mode http
 timeout client 5s
 timeout server 5s
 timeout connect 5s
frontend f
 bind 127.0.0.1:{ports['cp']}
 bind 127.0.0.1:{ports['ct']} ssl crt {W}/p{k}
 use_backend tls if {{ path_beg /t/ }}
 default_backend clear
frontend nd
 option http-no-delay
 bind 127.0.0.1:{ports['nd']} ssl crt {W}/p{k}
 default_backend nodelay
backend clear
 server s 127.0.0.1:{op}
backend tls
 server s 127.0.0.1:{ot} ssl{k}
backend nodelay
 option http-no-delay
 server s 127.0.0.1:{op}
"""
open(f'{W}/cfg','w').write(cfg)
p=subprocess.Popen([b,'-db','-f',f'{W}/cfg'],stdout=-3,stderr=-3)
for _ in range(600):
    try: socket.create_connection(('127.0.0.1',ports['nd']),1).close(); break
    except OSError: time.sleep(.1)
def conn(port,tls):
    s=socket.create_connection(('127.0.0.1',port),5)
    return cctx.wrap_socket(s) if tls else s
def bucket(dt): return 'n' if dt<0.08 else 'h' if dt<0.33 else 'l'
def download(case,fe,be,out):
    if os.environ.get('KTLS') and fe=='cp': return
    s=conn(ports[fe],fe!='cp'); path=f'/{be}/{fe}/{case}'
    s.sendall(f'GET {path} HTTP/1.1\r\nHost: x\r\n\r\n'.encode())
    marks=[]; data=b''; s.settimeout(3)
    pieces=resp(case); total=None
    body_marks={'clen':[b'a'*100,b'b'*100,b'c'*100]}.get(case)
    arrivals=[]
    try:
        while True:
            d=s.recv(65536)
            if not d: break
            arrivals.append((time.time(),len(d))); data+=d
            if case=='big' and len(data)>120000: break
            if case in('clen','sse') and data.count(b'c')>=100: break
            if case=='head-alone' and data.count(b'c')>=100: break
            if case=='chunked' and data.endswith(b'0\r\n\r\n'): break
            if case=='interim' and data.count(b'c')>=100: break
    except OSError: pass
    s.close()
    # when each piece of the origin was complete at the client, after it was sent
    res=[]; 
    marker={'clen':[b'a',b'b',b'c'],'sse':[b'a',b'b',b'c'],'chunked':[b'a',b'b',b'c'],'close':[b'a',b'b',b'c'],'head-alone':[b'200 OK',b'b',b'c'],'interim':[b'103',b'a',b'c'],'big':None}[case]
    seen=0; buf=b''; times=[]; k=0
    for i,sent in enumerate(sends.get(path,[])):
        need=None
        if case=='big': need=lambda x,i=i: x.count(b'x')>=40000*(i+1)
        elif marker[i] in (b'a',b'b',b'c'): need=lambda x,m=marker[i]: x.split(b'\r\n\r\n',1)[-1].count(m)>=100
        else: need=lambda x,m=marker[i]: m in x
        at=0; t=None
        for when,n in arrivals:
            at+=n
            if need(data[:at]): t=when; break
        res.append('-' if t is None else bucket(t-sent))
    out[f'{case} client={"clear" if fe=="cp" else "tls"}{" nodelay" if fe=="nd" else ""} server={"tls" if be=="t" else "clear"}']=''.join(res)
def upload(kind,fe,be,out):
    if os.environ.get('KTLS') and fe=='cp': return
    s=conn(ports[fe],fe!='cp'); path=f'/{be}/{fe}/up-{kind}'
    ex='Expect: 100-continue\r\n' if kind=='expect' else ''
    if kind=='chunked':
        pieces=[f'POST {path} HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n'.encode()+b'64\r\n'+b'a'*100+b'\r\n',b'64\r\n'+b'b'*100+b'\r\n',b'64\r\n'+b'c'*100+b'\r\n0\r\n\r\n']
    else:
        pieces=[f'POST {path} HTTP/1.1\r\nHost: x\r\nContent-Length: 300\r\n{ex}\r\n'.encode()+b'a'*100,b'b'*100,b'c'*100]
    ts=[]
    for i,pc in enumerate(pieces):
        if i: time.sleep(GAP)
        ts.append(time.time()); s.sendall(pc)
    s.settimeout(3); 
    try: s.recv(1000)
    except OSError: pass
    time.sleep(.1); s.close()
    seen=got.get(path,[]); 
    out[f'up-{kind} client={"clear" if fe=="cp" else "tls"}{" nodelay" if fe=="nd" else ""} server={"tls" if be=="t" else "clear"}']=''.join(bucket(min((t-sent for t,n in seen if t>=sent),default=9)) for sent in ts)
out={}; th=[]
for case in ('clen','head-alone','chunked','close','sse','big','interim'):
    for fe,be in (('cp','c'),('ct','c'),('ct','t'),('nd','c')):
        if fe=='nd' and be=='t': continue
        th.append(threading.Thread(target=download,args=(case,fe,be,out)))
for kind in ('clen','chunked','expect'):
    for fe,be in (('cp','c'),('cp','t'),('ct','c'),('ct','t')):
        th.append(threading.Thread(target=upload,args=(kind,fe,be,out)))
for t in th:
    t.start(); time.sleep(.01)
    if os.environ.get('KTLS'): t.join()
for t in th: t.join()
p.kill(); p.wait(); shutil.rmtree(W)
for k in sorted(out): print(f'{k:45} {out[k]}')
