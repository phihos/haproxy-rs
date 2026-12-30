"""In which order do the reference and ours write to client and log, and close the server's connection?

    python3 -B close_order.py REFERENCE OURS [CASE...]      # no CASE: all of them

One request (or a few) per case under strace, the calls of both side by side: C<fd> the client's
connection, S<fd> the server's, L the log. `recv` lines are left out except ends and errors.
The cases: see CASES (kept and closed, errors, timeouts, tunnels, retries, streams ended over the CLI,
mode tcp, HTTP/2 client, HTTP/2 and FastCGI server). Reference against itself first: a case may race
(which side C closes first when both sides are done).
"""
import socket,subprocess,sys,tempfile,threading,time,os,re,signal,struct,itertools
S=tempfile.mkdtemp()
REF=sys.argv[1] if len(sys.argv)>1 else ''
def port():
    s=socket.socket(); s.bind(('127.0.0.1',0)); p=s.getsockname()[1]; s.close(); return p
# server behaviours, chosen by request path
def rst(c): c.setsockopt(socket.SOL_SOCKET,socket.SO_LINGER,struct.pack('ii',1,0)); c.close()
def one(c):
    d=b''
    while True:
        while b'\r\n\r\n' not in d:
            try: x=c.recv(4096)
            except OSError: return
            if not x: c.close(); return
            d+=x
        head,d=d.split(b'\r\n\r\n',1)
        path=head.split()[1]
        ok=b'HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok'
        if path==b'/ok': c.sendall(ok)
        elif path==b'/sclose': c.sendall(b'HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok'); time.sleep(.3); c.close(); return
        elif path==b'/sclosenow': c.sendall(b'HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok'); c.close(); return
        elif path==b'/eof': c.sendall(b'HTTP/1.1 200 OK\r\n\r\nok'); time.sleep(.05); c.close(); return
        elif path==b'/empty': c.close(); return
        elif path==b'/trunc': c.sendall(b'HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\nok'); time.sleep(.05); c.close(); return
        elif path==b'/bad': c.sendall(b'HTTP/1.1 2x0 OK\r\n\r\n'); time.sleep(.3); c.close(); return
        elif path==b'/slow': time.sleep(1); c.close(); return
        elif path==b'/half': c.sendall(b'HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\nok'); time.sleep(1); c.close(); return
        elif path.startswith(b'/up'):
            c.sendall(b'HTTP/1.1 101 Switching\r\nupgrade: x\r\nconnection: upgrade\r\n\r\n')
            if path==b'/upsrv': time.sleep(.2); c.close(); return
            while c.recv(100): pass
            c.close(); return
        else: c.sendall(ok)
def serve(l):
    while True:
        c,_=l.accept(); threading.Thread(target=one,args=(c,),daemon=True).start()
def run(binary,extra_def,extra_back,reqs,tag,srvline='',bindopt='',client=None,extra_front='',extra_global='',origin=None):
    srv=socket.create_server(('127.0.0.1',0),backlog=64); threading.Thread(target=serve,args=(srv,),daemon=True).start()
    if origin: srv=origin
    u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); u.bind(('127.0.0.1',0)); p=port()
    f=f'{S}/{tag}.cfg'
    open(f,'w').write(f"""global
 nbthread 1
{extra_global}
defaults
 mode http
 timeout client 700ms
 timeout server 500ms
 timeout connect 500ms
 timeout tunnel 500ms
 option httplog
{extra_def}
frontend f
 bind 127.0.0.1:{p} {bindopt}
 log 127.0.0.1:{u.getsockname()[1]} local0
 default_backend b
{extra_front}
backend b
 server s 127.0.0.1:{srv.getsockname()[1]} {srvline}
{extra_back}
""")
    out=f'{S}/{tag}.strace'
    h=subprocess.Popen(['strace','-D','-f','-qq','-o',out,'-e','trace=sendto,sendmsg,write,writev,recvfrom,close,shutdown,setsockopt,epoll_ctl,fcntl,socket,connect,accept4,splice',binary,'-db','-f',f],stderr=subprocess.DEVNULL)
    # A loaded machine is slow to start it: a port which cannot be taken is listened on.
    for _ in range(100):
        time.sleep(.1)
        probe=socket.socket()
        try: probe.bind(('127.0.0.1',p))
        except OSError: break
        finally: probe.close()
    time.sleep(.3)
    try:
        if client: client(p)
        else:
            c=socket.create_connection(('127.0.0.1',p)); c.settimeout(2)
            for r in reqs:
                if isinstance(r,float): time.sleep(r); continue
                if r=='close': c.close(); break
                if r=='rst': rst(c); break
                if r=='shut': c.shutdown(socket.SHUT_WR); continue
                c.sendall(r)
                d=b''
                if r.startswith((b'GET /slow',b'GET /half')): continue
                try:
                    while b'ok' not in d and b'</body>' not in d:
                        x=c.recv(4096)
                        if not x: break
                        d+=x
                        if x.startswith(b'HTTP/1.1 101'): break
                except OSError: pass
        time.sleep(1.2)
    finally:
        h.kill(); h.wait()
    time.sleep(.2)
    lines=open(out).read().splitlines()
    return lines, u.getsockname()[1], srv.getsockname()[1]
def digest(lines,uport,sport):
    cli=set(); srvfd=set(); log=set(); res=[]; started=False
    pend={}
    for l in lines:
        m=re.match(r'(\d+)\s+(.*)',l); tid,s=m.groups()
        if s.endswith('<unfinished ...>'): pend[tid]=s[:-len('<unfinished ...>')]; continue
        r=re.match(r'<\.\.\. \S+ resumed>(.*)',s)
        if r: s=pend.pop(tid,'')+r.group(1)
        a=re.match(r'accept4\(.*= (\d+)$',s)
        if a: cli.add(a.group(1)); srvfd.discard(a.group(1)); started=True; res.append(f'accept C{a.group(1)}'); continue
        a=re.match(r'connect\((\d+),.*htons\((\d+)\)',s)
        if a and int(a.group(2))==sport: srvfd.add(a.group(1)); cli.discard(a.group(1)); res.append(f'connect S{a.group(1)}'); continue
        if f'htons({uport})' in s:
            a=re.match(r'(\w+)\((\d+)',s)
            log.add(a.group(2))
        if not started: continue
        a=re.match(r'(\w+)\((\d+)(.*)',s)
        if not a: continue
        call,fd,rest=a.groups()
        if call=='epoll_ctl':
            b=re.match(r', (EPOLL_CTL_\w+), (\d+)',rest)
            if not b: continue
            fd=b.group(2); rest=b.group(1)
        name='L' if fd in log and call in('sendto','sendmsg','write','writev') else 'C'+fd if fd in cli else 'S'+fd if fd in srvfd else None
        if name is None: continue
        d=call
        if call=='setsockopt': d='setsockopt '+('LINGER' if 'SO_LINGER' in rest else rest.split(',')[1].strip())
        if call=='epoll_ctl': d=rest
        if call=='shutdown': d='shutdown '+rest.split(')')[0].strip(', ')
        if call=='fcntl': d='fcntl '+rest.split(')')[0].strip(', ')
        if call=='recvfrom':
            d='recv='+rest.rsplit('= ',1)[1].split()[0]
        if call in('recvfrom',) and 'EAGAIN' in rest: continue
        res.append(f'{name} {d}')
    return res
H=b' HTTP/1.1\r\nhost: a\r\n'
def get(p,close=False,extra=b''): return b'GET '+p+H+(b'connection: close\r\n' if close else b'')+extra+b'\r\n'
CASES={
 'close':('','',[get(b'/ok',True)]),
 'keepcli':('','',[get(b'/ok'),.3,'close']),
 'two':('','',[get(b'/ok'),.2,get(b'/ok'),.2,'close']),
 'never':(' http-reuse never','',[get(b'/ok'),.3,'close']),
 'neverclose':(' http-reuse never','',[get(b'/ok',True)]),
 'srvclose':('','',[get(b'/sclose',True)]),
 'srvclosenow':('','',[get(b'/sclosenow',True)]),
 'sclosekeep':('','',[get(b'/sclose'),.5,'close']),
 'httpclose':(' option httpclose','',[get(b'/ok')]),
 'serverclose':(' option http-server-close','',[get(b'/ok'),.3,'close']),
 'eof':('','',[get(b'/eof',True)]),
 'empty':('','',[get(b'/empty',True)]),
 'trunc':('','',[get(b'/trunc',True)]),
 'bad':('','',[get(b'/bad',True)]),
 'slow':('','',[get(b'/slow',True),1.0]),
 'half':('','',[get(b'/half',True),1.0]),
 'cliabort':('','',[get(b'/slow',False),.2,'close']),
 'clirst':('','',[get(b'/slow',False),.2,'rst']),
 'cliaborthalf':('','',[get(b'/half',False),.2,'close']),
 'deny':('',' http-response deny',[get(b'/ok',True)]),
 'refused':('',' server s2 127.0.0.1:1 disabled',[get(b'/ok',True)]),
 'maxqueue':('','',[get(b'/ok',True)]),
 'upcli':('','',[get(b'/upcli',False,b'upgrade: x\r\nconnection: upgrade\r\n'),.2,'close']),
 'upsrv':('','',[get(b'/upsrv',False,b'upgrade: x\r\nconnection: upgrade\r\n'),.5,'close']),
 'uptimeout':('','',[get(b'/upcli',False,b'upgrade: x\r\nconnection: upgrade\r\n'),1.0]),
 'post':('','',[b'POST /ok'+H+b'content-length: 3\r\nconnection: close\r\n\r\nabc']),
 'early':('','',[b'POST /ok'+H+b'content-length: 30\r\n\r\nabc',.3,'close']),
}
def cli_cmd(path,cmd):
    u=socket.socket(socket.AF_UNIX); u.connect(path); u.sendall(cmd+b'\n'); r=b''
    while True:
        x=u.recv(4096)
        if not x: break
        r+=x
    u.close(); return r
def mk(f,sock): return lambda p: f(p,sock)
def killer(cmd,path=b'/slow',first=False):
    def f(p,sock):
        c=socket.create_connection(('127.0.0.1',p)); c.settimeout(2)
        c.sendall(get(path)); time.sleep(.25)
        if cmd.startswith(b'shutdown session '):
            r=cli_cmd(sock,b'show sess'); ids=[l.split(b':')[0] for l in r.split(b'\n') if b'fe=f' in l]
            cli_cmd(sock,cmd+ids[0])
        else: cli_cmd(sock,cmd)
        try:
            while c.recv(4096): pass
        except OSError: pass
        c.close()
    return f
def curl(path=b'/ok',*extra):
    def f(p,sock):
        subprocess.run(['curl','-s','-m','2','--http2-prior-knowledge',f'http://127.0.0.1:{p}{path.decode()}',*extra],stdout=subprocess.DEVNULL)
    return f
SOCK={'extra_global':' stats socket SOCK level admin'}
CASES.update({
 'kill':('','',[],dict(SOCK,cli=killer(b'shutdown session '))),
 'killsrv':('','',[],dict(SOCK,cli=killer(b'shutdown sessions server b/s'))),
 'killhalf':('','',[],dict(SOCK,cli=killer(b'shutdown session ',b'/half'))),
 'markdown':(' default-server on-marked-down shutdown-sessions','',[],dict(SOCK,cli=killer(b'set server b/s health down'))),
 'retry':(' retries 2\n option redispatch\n retry-on empty-response','',[get(b'/empty',True)]),
 'retry503':(' retries 1\n retry-on 503 conn-failure empty-response','',[get(b'/empty',True)]),
 'h2ok':('','',[],dict(bindopt='proto h2',cli=curl())),
 'h2never':(' http-reuse never','',[],dict(bindopt='proto h2',cli=curl())),
 'h2close':(' option httpclose','',[],dict(bindopt='proto h2',cli=curl())),
 'h2slow':('','',[],dict(bindopt='proto h2',cli=curl(b'/slow'))),
 'h2half':('','',[],dict(bindopt='proto h2',cli=curl(b'/half'))),
 'h2sclose':('','',[],dict(bindopt='proto h2',cli=curl(b'/sclose'))),
 'tcp':(' mode tcp\n option tcplog','',[get(b'/ok'),.2,'close']),
 'tcpsclose':(' mode tcp\n option tcplog','',[get(b'/sclosenow')]),
 'tcpcli':(' mode tcp\n option tcplog','',[get(b'/slow'),.1,'close']),
 'tcptimeout':(' mode tcp\n option tcplog','',[get(b'/slow'),1.0]),
})
def fcgi_one(c,behave):
    buf=b''
    def rec(t,body,rid): return struct.pack('>BBHHBB',1,t,rid,len(body),0,0)+body
    while True:
        while True:
            if len(buf)>=8:
                v,t,rid,n,pad,_=struct.unpack('>BBHHBB',buf[:8])
                if len(buf)>=8+n+pad:
                    buf=buf[8+n+pad:]
                    if t==5 and n==0: break
                    continue
            try: x=c.recv(4096)
            except OSError: return
            if not x: c.close(); return
            buf+=x
        if behave=='slow': time.sleep(1); c.close(); return
        c.sendall(rec(6,b'Status: 200\r\nContent-Length: 2\r\n\r\nok',rid)+rec(6,b'',rid)+rec(3,b'\0'*8,rid))
def fcgi_origin(behave):
    l=socket.create_server(('127.0.0.1',0),backlog=64)
    def s():
        while True:
            c,_=l.accept(); threading.Thread(target=fcgi_one,args=(c,behave),daemon=True).start()
    threading.Thread(target=s,daemon=True).start()
    return l
class Port:
    def __init__(s,p): s.p=p
    def getsockname(s): return ('127.0.0.1',s.p)
H2PORT=port()
h2cfg=f'{S}/h2o.cfg'
open(h2cfg,'w').write(f"defaults\n mode http\n timeout client 5s\n timeout server 5s\n timeout connect 5s\nfrontend o\n bind 127.0.0.1:{H2PORT} proto h2\n http-request return status 200 content-type text/plain string ok\n")
_o=subprocess.Popen([REF,'-db','-f',h2cfg],stderr=subprocess.DEVNULL)
import atexit as _a; _a.register(_o.kill)
FC='fcgi-app a\n docroot /tmp\n'
for name,ed,behave in (('fcgi','','ok'),('fcgiclose',' http-reuse never','ok'),('fcgislow','','slow')):
    CASES[name]=(ed,' use-fcgi-app a\n'+FC,[get(b'/ok',True)],dict(srvline='proto fcgi',origin=fcgi_origin(behave)))
for name,ed in (('h2srv',''),('h2srvnever',' http-reuse never'),('h2srvclose',' option httpclose')):
    CASES[name]=(ed,'',[get(b'/ok',True)],dict(srvline='proto h2',origin=Port(H2PORT)))
if __name__=='__main__':
    ref=REF; ours=sys.argv[2]; names=sys.argv[3:] or list(CASES)
    def do(n):
        c=CASES[n]; ed,eb,reqs=c[:3]; kw=dict(c[3]) if len(c)>3 else {}
        out={}
        for tag,b in (('C',ref),('ours',ours)):
            if tag=='ours' and ref==ours: out[tag]=[]; continue
            out[tag]=[x for x in digest(*run(b,ed,eb,reqs,n+tag,**{k:(v.replace('SOCK',f'{S}/{n}{tag}.sock') if isinstance(v,str) else v) for k,v in kw.items() if k!='cli'},client=(mk(kw['cli'],f'{S}/{n}{tag}.sock') if 'cli' in kw else None))) if 'recv=' not in x or x.endswith('=0') or x.endswith('=-1')]
            out[tag]=[x for x in out[tag] if 'EPOLL_CTL_MOD' not in x and 'EPOLL_CTL_ADD' not in x and 'fcntl' not in x]
        return out
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(4) as pool:
        for n,out in zip(names,pool.map(do,names)):
            print('=====',n)
            for x,y in itertools.zip_longest(out['C'],out['ours'],fillvalue=''): print(f'  {x:36}| {y}')
import shutil,atexit
atexit.register(lambda: shutil.rmtree(S,ignore_errors=True))
