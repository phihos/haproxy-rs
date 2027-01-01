#!/usr/bin/env python3
"""stall_memory.py BINARY N: VmRSS a transfer of N which stand still: downloads which the client does not read or the server
pauses, uploads which the server does not read or the client pauses. Run it for the reference too. `FILTERS=` puts filter lines on the proxy.
Each kind has a proxy
of its own: one which has had another kind holds freed buffers, and the next one seems to cost nothing.

`stall_memory.py BINARY N KIND...` runs only those. `SMAPS=1` says by kind of mapping where it went: at N=300 ours has 4 to
6 kB of code pages first run then, which are no memory of a transfer; take 900. With `MASSIF=FILE` the proxy runs under valgrind's massif, which writes
FILE.KIND when it ends (`massif_peak.py FILE.KIND`: who holds what); take a build with symbols and a small N.

With `DHAT=FILE` (symbols too, N of 100) it runs under dhat, which is ended while the transfers still stand, so that FILE.KIND
has what they hold: `dhat_live.py FILE.KIND 100 90 4`. The system's certificates are among the sites: leave out `hap_tls`.

The h2- kinds are clients of four downloads each: h2-window gives the streams no window, h2-unread reads nothing
although all windows are open, h2-reset does that and then resets the streams."""
import socket,struct,subprocess,sys,time,threading,tempfile,shutil,resource
resource.setrlimit(resource.RLIMIT_NOFILE,(20000,20000))
import os
MASSIF=os.environ.get('MASSIF'); DHAT=os.environ.get('DHAT'); VALGRIND=MASSIF or DHAT
b,n=sys.argv[1],int(sys.argv[2]); W=tempfile.mkdtemp(prefix='stall-')
def free():
    with socket.socket() as s: s.bind(('127.0.0.1',0)); return s.getsockname()[1]
srv=socket.socket(); srv.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,4096); srv.bind(('127.0.0.1',0)); srv.listen(4096); sp=srv.getsockname()[1]
keep=[]
def serve(c):
    try: serve1(c)
    except OSError: pass
def serve1(c):
    buf=b''
    while b'\r\n\r\n' not in buf:
        d=c.recv(4096)
        if not d: return
        buf+=d
    if buf.startswith(b'GET /pause'):
        c.sendall(b'HTTP/1.1 200 OK\r\ncontent-length: 1000000\r\n\r\n'+b'a'*40000)
    elif buf.startswith(b'GET'):
        c.sendall(b'HTTP/1.1 200 OK\r\ncontent-length: 8000000\r\n\r\n')
        try:
            c.sendall(b'a'*8000000)
        except OSError: pass
def accept():
    while True:
        c,_=srv.accept(); keep.append(c); threading.Thread(target=serve,args=(c,),daemon=True).start()
threading.stack_size(65536)
threading.Thread(target=accept,daemon=True).start()
port=free(); port2=free()
# FILTERS="filter x ...;;http-response ...": lines of both frontends.
filters=''.join(f' {l}\n' for l in os.environ.get('FILTERS','').split(';;') if l)
open(f'{W}/c','w').write("global\n"+(" chroot /\n" if VALGRIND else "")+f" nbthread 1\n maxconn 1000\ndefaults\n mode http\n timeout client 60s\n timeout server 60s\n timeout connect 5s\nfrontend f\n bind 127.0.0.1:{port}\n{filters} default_backend b\nfrontend f2\n bind 127.0.0.1:{port2} proto h2\n{filters} default_backend b\nbackend b\n server s 127.0.0.1:{sp}\n")
def rss():
    return int([l for l in open(f'/proc/{p.pid}/status') if l.startswith('VmRSS')][0].split()[1])
def parts():
    """kB resident by kind of mapping."""
    out,name={},'?'
    for l in open(f'/proc/{p.pid}/smaps'):
        f=l.split()
        if '-' in f[0]: name=f[5] if len(f)>5 else 'anon'
        elif f[0]=='Rss:': out[name]=out.get(name,0)+int(f[1])
    return out
def frame(t,f,s,x=b''): return len(x).to_bytes(3,'big')+bytes([t,f])+struct.pack('>I',s)+x
def lit(n,v): return b'\0'+bytes([len(n)])+n+bytes([len(v)])+v
def h2conn(kind):
    win=0 if kind=='h2-window' else 2**31-1
    s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,4096); s.connect(('127.0.0.1',port2))
    head=lit(b':method',b'GET')+lit(b':scheme',b'http')+lit(b':path',b'/x')+lit(b':authority',b'a')
    s.sendall(b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'+frame(4,0,0,struct.pack('>HI',4,win))
        +(frame(8,0,0,struct.pack('>I',win-65535)) if win else b'')+b''.join(frame(1,5,i,head) for i in (1,3,5,7)))
    return s
def run(kind):
    global p
    wrap=['valgrind','--tool=massif','--threshold=0.1','--detailed-freq=1',f'--massif-out-file={MASSIF}.{kind}'] if MASSIF else []
    if DHAT: wrap=['valgrind','--tool=dhat',f'--dhat-out-file={DHAT}.{kind}']
    p=subprocess.Popen(wrap+[b,'-db','-f',f'{W}/c'],stdout=-3,stderr=-3 if VALGRIND else None); time.sleep(25 if VALGRIND else 1)
    cs=[]; before=rss(); was=parts()
    for i in range(n):
        if kind.startswith('h2-'): cs.append(h2conn(kind)); continue
        s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,4096); s.connect(('127.0.0.1',port)); cs.append(s)
        if kind=='down-unread': s.sendall(b'GET /x HTTP/1.1\r\nHost: x\r\n\r\n')
        elif kind=='down-paused': s.sendall(b'GET /pause HTTP/1.1\r\nHost: x\r\n\r\n')
        else:
            s.sendall(b'POST /x HTTP/1.1\r\nHost: x\r\ncontent-length: 8000000\r\n\r\n'+b'b'*40000)
            s.setblocking(False)
            if kind=='up-unread':
                try: s.send(b'b'*4000000)
                except OSError: pass
    time.sleep(10 if VALGRIND else 3)
    if kind=='down-paused':
        for s in cs:
            s.settimeout(1); got=0
            while got<40000:
                d=s.recv(65536)
                if not d: break
                got+=len(d)
    if kind=='h2-reset':
        for s in cs: s.sendall(b''.join(frame(3,0,i,struct.pack('>I',8)) for i in (1,3,5,7)))
        time.sleep(3)
    after=rss()
    if os.environ.get('SMAPS'):
        now=parts()
        for k,v in sorted(now.items(),key=lambda e:was.get(e[0],0)-e[1])[:5]:
            print(f'   {k}: {(v-was.get(k,0))/n:.1f}')
    if DHAT: p.terminate(); p.wait()
    for s in cs: s.close()
    time.sleep(2)
    if not DHAT: print(f'{kind}: {(after-before)/n:.1f} kB each, after close {(rss()-before)/n:.1f}')
    p.terminate() if MASSIF else p.kill()
    p.wait()
for k in sys.argv[3:] or ['down-unread','down-paused','up-paused','up-unread','h2-window','h2-unread','h2-reset']: run(k)
shutil.rmtree(W)
