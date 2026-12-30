#!/usr/bin/env python3
"""The descriptors of a process after its start, for configurations of several shapes, with Maxsock and Ulimit-n.

    descriptors.py HAPROXY [SHAPE...]      BASE moves the ports (21100); run it for both and compare

A shape ends in the number of threads: plain many check peers resolv logs quic abns shards groups mw.
"""
import os,sys,time,socket,subprocess,shutil,re,signal,collections,tempfile
BIN=os.path.abspath(sys.argv[1]); D=tempfile.mkdtemp(prefix='fds-')
P=int(os.environ.get('BASE','21100'))
def cfg(name):
    g="global\n maxconn 100\n nbthread {nt}\n stats socket {D}/s.sock level admin\n"
    d="defaults\n mode http\n timeout client 5s\n timeout server 5s\n timeout connect 5s\n"
    nt=int(name[-1]); base=name[:-1]
    g=g.format(nt=nt,D=D)
    fe=f"frontend f\n bind 127.0.0.1:{P}\n http-request return status 200\n"
    if base=='plain': return g+d+fe
    if base=='many': return g+d+''.join(f"frontend f{i}\n bind 127.0.0.1:{P+i}\n http-request return status 200\n" for i in range(20))
    if base=='check': return g+d+fe+f"backend b\n server a 127.0.0.1:{P+1} check\n server c 127.0.0.1:{P+2} check\n"
    if base=='peers': return g+d+fe+f"peers p\n bind 127.0.0.1:{P+5}\n server {os.uname().nodename}\n table t type ip size 10 expire 1m\n"
    if base=='resolv': return g+d+fe+f"resolvers r\n nameserver n 127.0.0.1:{P+7}\nbackend b\n server a x.invalid:80 check resolvers r init-addr none\n"
    if base=='logs': return g+f" log 127.0.0.1:{P+8} local0\n log {D}/log.sock local1\n"+d+" log global\n"+fe+f"ring rg\n server s 127.0.0.1:{P+9}\n timeout connect 1s\n timeout server 1s\nlog-forward lf\n dgram-bind 127.0.0.1:{P+10}\n bind 127.0.0.1:{P+11}\n log global\n"
    if base=='quic': return g+d+fe+f"frontend q\n bind quic4@127.0.0.1:{P+12} ssl crt {D}/c.pem alpn h3\n http-request return status 200\n"
    if base=='abns': return g+d+fe+f" bind abns@ld{os.getpid()}\n bind {D}/u.sock\n"
    if base=='shards': return g+d+fe.replace(f":{P}\n",f":{P} shards by-thread\n")
    if base=='groups': return g.replace('global\n','global\n thread-groups 2\n')+d+fe
    if base=='mw': return g+d+fe
    raise SystemExit(name)
os.system(f"openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=a -keyout {D}/k.pem -out {D}/cr.pem 2>/dev/null; cat {D}/cr.pem {D}/k.pem > {D}/c.pem")
def fds(pid):
    r=collections.Counter()
    for f in os.listdir(f'/proc/{pid}/fd'):
        try: t=os.readlink(f'/proc/{pid}/fd/{f}')
        except OSError: continue
        t=re.sub(r':\[\d+\]','',t); t=re.sub(r'.*/(\S+)$',r'\1',t) if t.startswith('/') else t
        r[t]+=1
    return r
def cli(c):
    s=socket.socket(socket.AF_UNIX); s.settimeout(2); s.connect(D+'/s.sock'); s.send(c.encode()+b'\n'); o=b''
    while True:
        x=s.recv(65536)
        if not x: break
        o+=x
    return o.decode()
for name in sys.argv[2:] or 'plain1 plain4 many1 many4 check4 peers4 resolv4 logs4 quic4 abns4 shards4 groups4 mw4'.split():
    open(D+'/h.cfg','w').write(cfg(name))
    args=[BIN,'-db','-f',D+'/h.cfg']
    if name.startswith('mw'): args=[BIN,'-W','-db','-f',D+'/h.cfg']
    err=open(D+'/err','w')
    p=subprocess.Popen(args,stdout=err,stderr=err)
    time.sleep(0.8)
    try:
        if p.poll() is not None: print(name,'EXIT',p.returncode,open(D+'/err').read()[:600]); continue
        pid=p.pid
        if name.startswith('mw'):
            pid=int(open(f'/proc/{p.pid}/task/{p.pid}/children').read().split()[0])
        try:
            s=socket.create_connection(('127.0.0.1',P),2); s.send(b'GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n'); r=s.recv(100).split(b'\r\n')[0]; s.close()
        except OSError as e: r=str(e)
        time.sleep(0.3)
        c=fds(pid); nums=sorted(int(f) for f in os.listdir(f'/proc/{pid}/fd'))
        info=dict(l.split(': ',1) for l in cli('show info').split('\n') if ': ' in l)
        print(name,r,'n=%d max=%d'%(sum(c.values()),nums[-1]),{k:info.get(k) for k in ('Maxsock','Ulimit-n','Maxconn')},dict(sorted(c.items())))
    finally:
        p.send_signal(signal.SIGKILL) if not name.startswith('mw') else p.send_signal(signal.SIGTERM)
        try: p.wait(3)
        except subprocess.TimeoutExpired: p.kill()
shutil.rmtree(D)
