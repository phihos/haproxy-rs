#!/usr/bin/env python3
# hostile.py ref|ours seconds mode[,mode...] [mpxs]
# Clients of every kind (leaving, stalling, reading slowly, pipelining) against an
# application which does one of the modes per request; prints descriptors and
# VmRSS at the start, after a third and at the end. REF, OURS, WORK as run.py.
# Modes: reset ok big never split shortlen longlen unknown midend stderr badend hugeend
# closehdr closebody proto hugehdr zeros garbage noread noread_later closeconn
# Every tenth of the time: VmRSS, its anonymous part (the heap, what can be held) and its file part (code paged in as
# paths first run), and descriptors. `long` runs one burst of all the time, to see whether the growth levels off.
import sys,socket,struct,threading,time,random,subprocess,os,resource
resource.setrlimit(resource.RLIMIT_AS,(3<<30,3<<30)); threading.stack_size(262144)
D=os.environ.get('WORK','/tmp/compare-fastcgi')
os.makedirs(D,exist_ok=True)
BIN={'ref':os.environ.get('REF','../upstream/ref')+'/haproxy','ours':os.environ.get('OURS','target/debug/haproxy')}
which,secs,modes=sys.argv[1],float(sys.argv[2]),sys.argv[3].split(',')
mpxs='mpxs' in sys.argv[4:]
steady='long' in sys.argv[4:]
def rec(t,i,c=b'',pad=0): return struct.pack('>BBHHBB',1,t,i,len(c),pad,0)+c+b'\0'*pad
def read(c,n):
    b=b''
    while len(b)<n:
        d=c.recv(n-len(b))
        if not d: raise EOFError
        b+=d
    return b
END=lambda i,st=0: rec(3,i,struct.pack('>IB3x',0,st))
HDR=b'Content-Type: a\r\n\r\n'
def answer(c,i,m,lock):
    def s(b):
        with lock: c.sendall(b)
    try:
        if m=='ok': s(rec(6,i,HDR+b'hello')+rec(6,i)+END(i))
        elif m=='big': s(rec(6,i,HDR)+b''.join(rec(6,i,b'x'*60000,8) for _ in range(20))+rec(6,i)+END(i))
        elif m=='never': pass
        elif m=='split':
            for k in rec(6,i,HDR+b'ab',5)+rec(6,i)+END(i): s(bytes([k]))
        elif m=='shortlen': s(struct.pack('>BBHHBB',1,6,i,5000,0,0)+b'abc')
        elif m=='longlen': s(rec(6,i,HDR)[:-3]+END(i))
        elif m=='unknown': s(b''.join(rec(random.randrange(20),random.randrange(1,65535),b'y'*random.randrange(3000),random.randrange(255)) for _ in range(20))+rec(6,i,HDR+b'ok')+rec(6,i)+END(i))
        elif m=='midend': s(rec(6,i,HDR+b'abc')+END(i)+rec(6,i,b'more'))
        elif m=='stderr':
            while True: s(rec(7,i,b'e'*1000+b'\n'))
        elif m=='badend': s(rec(3,i,b'ab'))
        elif m=='hugeend': s(rec(3,i,b'z'*60000))
        elif m=='closehdr': s(rec(6,i,b'Content-Ty')); c.shutdown(socket.SHUT_RDWR)
        elif m=='reset': s(rec(6,i,HDR+b'abc')); c.setsockopt(socket.SOL_SOCKET,socket.SO_LINGER,struct.pack('ii',1,0)); c.close()
        elif m=='closebody': s(rec(6,i,HDR+b'abc')); c.shutdown(socket.SHUT_RDWR)
        elif m=='proto': s(END(i,random.choice([1,2,3,9])))
        elif m=='hugehdr': s(rec(6,i,b'X: '+b'a'*30000+b'\r\n')+rec(6,i,b'Y: '+b'a'*30000+b'\r\n\r\n')+rec(6,i)+END(i))
        elif m=='zeros':
            while True: s(rec(6,i,b'',200))
        elif m=='garbage': s(os.urandom(5000))
    except OSError: pass
def serve(c):
    lock=threading.Lock(); ms={}
    try:
        m=random.choice(modes)
        if m=='noread': time.sleep(secs+20); return
        if m=='closeconn': c.close(); return
        while True:
            v,t,i,l,p,_=struct.unpack('>BBHHBB',read(c,8)); d=read(c,l); read(c,p)
            if t==9:
                c.sendall(rec(10,0,b'\x0f\x01FCGI_MPXS_CONNS1\x0d\x02FCGI_MAX_REQS20')); continue
            if t==4 and l:
                m=random.choice(modes); ms[i]=m
                if m=='noread_later': time.sleep(secs+20); return
            if t==5 and not l:
                m=ms.pop(i,'ok'); threading.Thread(target=answer,args=(c,i,m,lock),daemon=True).start()
    except (EOFError,OSError,struct.error): pass
    finally: c.close()
def free():
    s=socket.socket(); s.bind(('127.0.0.1',0)); p=s.getsockname()[1]; s.close(); return p
fe,ap=free(),free()
srv=socket.socket(); srv.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); srv.bind(('127.0.0.1',ap)); srv.listen(1024)
def acc():
    while True:
        try: c,_=srv.accept()
        except OSError: return
        threading.Thread(target=serve,args=(c,),daemon=True).start()
threading.Thread(target=acc,daemon=True).start()
opts=''
if mpxs: opts='    option mpxs-conns\n    option get-values\n'
open(f'{D}/h-{which}.cfg','w').write(f'''global
    maxconn 200
    nbthread 4
    log 127.0.0.1:9 local0
defaults
    mode http
    timeout connect 2s
    timeout client 1500ms
    timeout server 1500ms
    log global
frontend fe
    bind 127.0.0.1:{fe}
    default_backend be
backend be
    use-fcgi-app app
    server s1 127.0.0.1:{ap} proto fcgi
fcgi-app app
    log-stderr global
    docroot /srv/www
{opts}''')
hl=open(f'{D}/h-{which}.log','w')
ha=subprocess.Popen([BIN[which],'-db','-f',f'{D}/h-{which}.cfg'],stdout=hl,stderr=hl)
time.sleep(0.5)
def stat():
    d={l.split(':')[0]:int(l.split()[1]) for l in open(f'/proc/{ha.pid}/status') if l.startswith(('VmRSS','RssAnon','RssFile'))}
    return d.get('VmRSS',0),d.get('RssAnon',0),d.get('RssFile',0),len(os.listdir(f'/proc/{ha.pid}/fd'))
codes={}
stop=time.time()+secs
def client():
    while time.time()<stop:
        try:
            c=socket.create_connection(('127.0.0.1',fe),timeout=4)
            kind=random.choice(['get','get','post','postbig','leave_head','leave_body','leave_wait','stall','slowread','pipeline'])
            body=b'b'*(random.randrange(200000) if kind=='postbig' else 100)
            if kind=='leave_head': c.sendall(b'GET / HTTP/1.1\r\nHo'); c.close(); continue
            if kind in('post','postbig'): req=b'POST / HTTP/1.1\r\nHost: h\r\nContent-Length: %d\r\n\r\n'%len(body)+body
            elif kind=='leave_body': req=b'POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 90000\r\n\r\n'+b'x'*random.randrange(80000)
            else: req=b'GET / HTTP/1.1\r\nHost: h\r\n\r\n'
            if kind=='pipeline': req=req*5
            c.sendall(req)
            if kind=='leave_body': c.close(); continue
            if kind=='leave_wait': time.sleep(random.random()*0.3); c.close(); continue
            if kind=='stall': time.sleep(2); c.close(); continue
            c.settimeout(3); got=b''; end=time.time()+4
            if kind=='slowread':
                c.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,2048); time.sleep(1)
            while True:
                d=c.recv(65536)
                if not d or time.time()>end: break
                got=got or d
                if kind!='pipeline' and b'0\r\n\r\n' in d[-5:]: break
                if kind=='get' and got.startswith(b'HTTP/1.1 200') and b'content-length: 5' in got: break
            codes[got[9:12]]=codes.get(got[9:12],0)+1
            c.close()
        except OSError as e: codes[type(e).__name__]=codes.get(type(e).__name__,0)+1
def burst(n):
    ts=[threading.Thread(target=client,daemon=True) for _ in range(n)]
    for t in ts: t.start()
    for t in ts: t.join()
# warm up, then measure
s0=stat()
began=time.time()
def sample():
    while ha.poll() is None:
        time.sleep(max(secs/10,1))
        if ha.poll() is None: print(which,int(time.time()-began),'s rss/anon/file/fds',stat(),flush=True)
threading.Thread(target=sample,daemon=True).start()
if steady:
    stop=began+secs; burst(40); r1=stat()
else:
    stop=began+secs/3; burst(40); r1=stat(); stop=began+secs*2/3; burst(40)
time.sleep(5.5); r2=stat()
alive=ha.poll() is None
print(which,modes,'mpxs' if mpxs else '','alive' if alive else 'DIED %s'%ha.poll(),'start',s0,'third',r1,'end',r2,{(k.decode() if isinstance(k,bytes) else k):v for k,v in sorted(codes.items(),key=str)})
if os.environ.get('SMAPS'):
    # Where the memory is: resident kB of each kind of mapping.
    of={}
    for line in open(f'/proc/{ha.pid}/smaps'):
        if '-' in line.split()[0]: f=line.split(); name=f[5] if len(f)>5 else 'anon'; name=name if name[0]=='[' or name=='anon' else 'files'
        elif line.startswith('Rss:'): of[name]=of.get(name,0)+int(line.split()[1])
    print(which,'smaps',of)
ha.kill(); ha.wait(); srv.close()
