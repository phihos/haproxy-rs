#!/usr/bin/env python3
"""The proxy's memory while one way of ending a lookup is repeated.

    leak.py WAY BINARY [SECONDS]

WAY: ok, nx, timeout, junk, big, reset, close (do-resolve streams and how they
end), tcpclose, tcpjunk, tcpstall (the name server's connections), srv (records
of a server-template which all change), mix (checks that no stream gets the
address of another's name). Run it on both binaries and compare the growth.
The `tls*` ways have `ssl` lines: tlsok (each session ends after an answer),
tlsslow (answers after 3 s), and a handshake which fails by tlsclose (closing),
tlsjunk (random bytes), tlsstall (silence) or tlslate (closing after 2 s).
NS=n gives the section n name servers."""
import sys,time,os,tempfile,resource,socket,threading,random,struct,select,ssl,subprocess
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
from dns import *
from run import Proxy,free_port
resource.setrlimit(resource.RLIMIT_AS,(8<<30,8<<30))  # address space of this script
threading.stack_size(1<<16)
way=sys.argv[1]; binary=sys.argv[2]; secs=float(sys.argv[3]) if len(sys.argv)>3 else 15
# How many name servers the section has.
servers=int(os.environ.get('NS','1'))
context=None
if way.startswith('tls'):
    d=tempfile.mkdtemp()
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','2','-keyout',d+'/key',
                    '-out',d+'/crt','-subj','/CN=ns'],check=True,capture_output=True)
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); context.load_cert_chain(d+'/crt',d+'/key')

class Tls(Server):
    def session(self,conn):
        try:
            conn.settimeout(60)
            if way=='tlsclose': conn.recv(1)
            elif way=='tlsjunk': conn.sendall(os.urandom(random.randrange(1,2000)))
            elif way=='tlsstall':
                while conn.recv(65536): pass
            elif way=='tlslate': time.sleep(2)
            else:
                super().session(context.wrap_socket(conn,server_side=True)); return
        except (OSError,ssl.SSLError): pass
        conn.close()
count=[0]; wrong=[]; empty=[0]
def ans(q,tcp,times):
    n=q.name
    if way=='srv':
        g=random.randrange(1<<30)
        if q.kind==SRV:
            ts=["t%d-%d.test"%(g,i) for i in range(30)]
            return [(0,reply(q,[srv(q.name,t,80) for t in ts],additional=[a(t,"127.1.%d.%d"%(g%200,i+1)) for i,t in enumerate(ts[::2])]))]
        return [(0,reply(q,[a(q.name,"127.0.%d.1"%(g%200))]))] if g%3 else []
    if way in('tlsok','tlsslow'):
        if way=='tlsslow': time.sleep(3)
        ip="127.0.%d.%d"%(random.randrange(250),1+random.randrange(250))
        out=[(0,reply(q,[a(q.name,ip)] if q.kind==A else []))]
        return out+[(0,None)] if way=='tlsok' else out
    if way in('tcpclose','tcpjunk','tcpstall'):
        if not tcp: return [(0,reply(q,[],flags=0x8380))]
        if way=='tcpclose': return [(0,None)]
        if way=='tcpjunk': return [(0,os.urandom(random.randrange(2,3000)))]
        return []
    if n.startswith('n'): return [(0,reply(q,[],rcode=3))]
    if n.startswith('t') or way in('timeout','reset','close'): return []
    if way=='junk':
        return [(0,q.id+os.urandom(random.randrange(0,60)))]
    ip="127.0.%d.%d"%(random.randrange(250),1+random.randrange(250))
    if way=='mix':
        v=int(n.split('.')[0][1:])
        d=random.random()
        ip="127.%d.%d.%d"%(v%200,(v//200)%200,1+(v//40000)%200)
        if d<0.02: return []
        if d<0.04: return [(0,reply(q,[],rcode=2))]
        return [(random.choice([0,0,0,0.01,0.05,0.2]),reply(q,[a(q.name,ip)] if q.kind==A else []))]
    if way=='big':
        return [(0,reply(q,[a(q.name,"127.%d.%d.%d"%(i,random.randrange(250),1+random.randrange(250))) for i in range(30)]))]
    return [(0,reply(q,[a(q.name,ip)] if q.kind==A else []))]
ss=[(Tls if context else Server)(ans) for _ in range(servers)]
s=ss[0]
port=free_port()
def line(n,s):
    if way.startswith('tls'): return 'nameserver ns%d tcp@127.0.0.1:%d ssl verify none'%(n,s.port)
    return 'nameserver ns%d '%n+('tcp@127.0.0.1:%d'%s.port if way.startswith('tcp') else '127.0.0.1:%d'%s.port)
ns='\n    '.join(line(n,s) for n,s in enumerate(ss))
extra = "backend be\n    server-template s 40 _x.test resolvers dns init-addr none\n" if way=='srv' else ""
cfg="""global
    stats socket @cli@ level admin
    maxconn 1000
    nbthread 4
defaults
    mode http
    timeout client 3s
    timeout server 3s
    timeout connect 3s
resolvers dns
    %s
    accepted_payload_size 1500
    timeout resolve 100ms
    timeout retry 100ms
    hold valid 10ms
    hold obsolete %s
frontend fe
    bind 127.0.0.1:%d
    http-request do-resolve(txn.ip,dns,ipv4) hdr(host)
    http-request return status 200 hdr x-ip "%%[var(txn.ip)]"
%s""" % (ns, '0' if way=='srv' else '10ms', port, extra)
p=Proxy(binary,tempfile.mkdtemp(),cfg)
def rss():
    return int([l for l in open('/proc/%d/status'%p.process.pid) if l.startswith('VmRSS')][0].split()[1])
end=time.time()+secs
def client():
    while time.time()<end:
        kind='n' if way=='nx' else 'h'
        name='%s%d.test'%(kind,random.randrange(1<<40))
        if way=='mix' and random.random()<0.5: name='h%d.test'%random.randrange(8)
        try:
            c=socket.create_connection(('127.0.0.1',port),timeout=5)
            c.sendall(b'GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n'%name.encode())
            if way in('reset','close'):
                time.sleep(random.random()*0.05)
                if way=='reset': c.setsockopt(socket.SOL_SOCKET,socket.SO_LINGER,struct.pack('ii',1,0))
                c.close()
            else:
                got=b''
                while True:
                    x=c.recv(4096)
                    if not x: break
                    got+=x
                if way=='mix':
                    v=int(name.split('.')[0][1:]); want="127.%d.%d.%d"%(v%200,(v//200)%200,1+(v//40000)%200)
                    h=[l.split(b': ')[1].decode() for l in got.split(b'\r\n') if l.startswith(b'x-ip')]
                    if h and h[0] and h[0]!=want: wrong.append((name,h[0],want))
                    if not h or not h[0]: empty[0]+=1
                c.close()
            count[0]+=1
        except OSError: time.sleep(0.01)
time.sleep(0.3)
r0=rss()
ts=[threading.Thread(target=client) for _ in range(8 if way.startswith(("tcp","tls")) else 40)]
if way=='srv': ts=[]
for t in ts: t.start()
marks=[]
for i in range(4):
    time.sleep(secs/4); marks.append(rss()); print('  threads',threading.active_count(),file=sys.stderr) if way.startswith('tcp') else None
for t in ts: t.join(8)
fds=len(os.listdir('/proc/%d/fd'%p.process.pid))
print('%-8s %s start %d marks %s requests %d queries %d fds %d alive %s'%(way,'ref' if 'upstream' in binary else 'ours',r0,marks,count[0],sum(len(s.log) for s in ss),fds,p.process.poll() is None),flush=True)
if way=='mix': print('wrong',len(wrong),wrong[:3],'empty',empty[0])
p.stop()
for s in ss: s.stop()
