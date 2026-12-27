#!/usr/bin/env python3
"""A TLS server with early data which goes away: what a binary makes of the
next two requests, by the multiplexer, what session it has and how the server
is gone. Run it for the reference and for ours and diff the statuses and logs:

    earlydown.py <binary> <base port> <reference directory> [mux:session:how:retries...]

mux: h2alpn proto h1alpn h1 tcp. session: early (takes early data), plain
(takes none), none. how: refused timeout rst rst-now fin hang (accepts, never
answers). Without cases, all of
those worth comparing (about five minutes). Refusals and timeouts are stable;
after a reset or FIN the reference differs from itself in bc_err, and at times
in SH or SC: run it twice before believing such a difference.
Uses the ports <base> and <base+1>.
"""
import socket,subprocess,sys,tempfile,threading,time,os,struct,shutil,atexit,resource
resource.setrlimit(resource.RLIMIT_AS,(2<<30,2<<30))
b=os.path.abspath(sys.argv[1]); base=int(sys.argv[2]); R=os.path.abspath(sys.argv[3]); d=tempfile.mkdtemp(prefix='down-')
procs=[]; atexit.register(lambda:[p.kill() for p in procs])
MUXES={'h2alpn':('http','alpn h2','alpn h2'),'proto':('http','proto h2','alpn h2'),'h1alpn':('http','alpn http/1.1','alpn http/1.1'),
 'h1':('http','','alpn http/1.1'),'tcp':('tcp','alpn http/1.1','alpn http/1.1')}
def run(mux,sess,how,retries):
    mode,line,salpn=MUXES[mux]; t,f=base,base+1
    D='defaults\n mode %s\n timeout client 8s\n timeout server 3s\n timeout connect 1s\n'
    early='allow-0rtt' if sess=='early' else ''
    open(d+'/t','w').write(f'global\n{D%"http"}listen t\n bind 127.0.0.1:{t} ssl crt {R}/reg-tests/ssl/certs/common.pem {early} {salpn}\n http-request return status 200\n')
    rt='retry-on 0rtt-rejected conn-failure'
    buf=' option http-buffer-request\n' if mode=='http' else ''
    open(d+'/c','w').write(f'global\n log stdout format raw local0\n{D%mode} log global\n log-format "%ST %ts rc=%rc err=%[bc_err] res=%[ssl_bc_is_resumed] alpn=%[ssl_bc_alpn]"\n retries {retries}\n {rt}\n{buf} http-reuse never\nlisten a\n bind 127.0.0.1:{f}\n server s 127.0.0.1:{t} ssl verify none allow-0rtt {line}\n')
    N=subprocess.DEVNULL
    def go(x,c,out=N):
        p=subprocess.Popen([x,'-db','-f',d+c],stderr=N,stdout=out); procs.append(p); return p
    def ask():
        c=socket.create_connection(('127.0.0.1',f)); c.settimeout(12); t0=time.time(); x=b''
        c.sendall(b'POST / HTTP/1.1\r\nhost: a\r\nconnection: close\r\ncontent-length: 3\r\n\r\nabc')
        try:
            while y:=c.recv(9999): x+=y
        except OSError as e: x=b'         '+type(e).__name__.encode()
        c.close(); return (x[9:12].decode() or '-')+' %ds'%round(time.time()-t0)
    T=go(R+'/haproxy','/t'); time.sleep(.3)
    p=go(b,'/c',open(d+'/log','w')); time.sleep(.5)
    got=[]
    if sess!='none': got=[ask() for _ in range(2)]
    time.sleep(.1); T.kill(); T.wait()
    held=[]; l=None
    if how!='refused':
        l=socket.socket(); l.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); l.bind(('127.0.0.1',t))
        if how=='timeout':
            l.listen(0)
            for _ in range(3):
                s=socket.socket(); s.setblocking(False); s.connect_ex(('127.0.0.1',t)); held.append(s)
            time.sleep(.2)
        else:
            l.listen(50)
            def serve():
                accepted=[]
                while True:
                    try: c,_=l.accept()
                    except OSError: return
                    if how=='rst': c.recv(9999); c.setsockopt(socket.SOL_SOCKET,socket.SO_LINGER,struct.pack('ii',1,0))
                    if how=='fin': c.recv(9999)
                    if how=='hang': accepted.append(c); continue
                    if how=='rst-now': c.setsockopt(socket.SOL_SOCKET,socket.SO_LINGER,struct.pack('ii',1,0))
                    c.close()
            threading.Thread(target=serve,daemon=True).start()
    n=len(open(d+'/log').read().split('\n'))
    a=ask(); b2=ask(); time.sleep(.2)
    if l: l.close()
    p.kill(); p.wait()
    log=[x for x in open(d+'/log').read().split('\n') if ' rc=' in x][-2:]
    print(mux,sess,how,retries,'|',a,'|',b2,'|',' ; '.join(log),flush=True)
def every():
    for m in MUXES:
        for s in ('early','plain','none'): yield f'{m}:{s}:refused:5'
        for h in ('timeout','rst','fin','rst-now','hang'):
            for s in ('early','plain'): yield f'{m}:{s}:{h}:5'
        yield f'{m}:early:refused:0'; yield f'{m}:none:timeout:5'
for c in sys.argv[4:] or every():
    run(*c.split(':'))
shutil.rmtree(d)
