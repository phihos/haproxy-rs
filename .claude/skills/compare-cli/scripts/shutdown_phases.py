#!/usr/bin/env python3
"""`shutdown session` while a stream is in each of its phases: what client,
server and log see of the end, to diff between two binaries.

Usage: shutdown_phases.py <haproxy> <work dir>. Listens on 8611-8613 and 8619.
The log's times differ by a millisecond now and then.
"""
import socket,sys,time,threading,subprocess,os,re,resource,select
resource.setrlimit(resource.RLIMIT_AS,(2<<30,2<<30))
binary=sys.argv[1]; d=sys.argv[2]; os.makedirs(d,exist_ok=True)
cfg='''global
  stats socket %s/s.sock level admin
  nbthread 2
  log stdout format raw local0
defaults
  mode http
  log global
  option httplog
  timeout client 30s
  timeout server 30s
  timeout connect 30s
  timeout queue 30s
frontend fe
  bind 127.0.0.1:8611
  use_backend queued if { path_beg /queue }
  use_backend hole if { path_beg /hole }
  http-request tarpit if { path_beg /tarpit }
  timeout tarpit 30s
  default_backend be
frontend ft
  bind 127.0.0.1:8612
  mode tcp
  option tcplog
  default_backend bt
frontend f2
  bind 127.0.0.1:8613 proto h2
  default_backend be
backend be
  server s1 127.0.0.1:8619
backend queued
  server s1 127.0.0.1:8619 maxconn 1
backend hole
  server s1 10.255.255.1:80
backend bt
  mode tcp
  server s1 127.0.0.1:8619
''' % d
open(d+'/c.cfg','w').write(cfg)
srv=socket.socket(); srv.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); srv.bind(('127.0.0.1',8619)); srv.listen(100)
events=[]
def ending(c):
    try:
        while True:
            x=c.recv(4096)
            if not x: return 'fin'
    except ConnectionResetError: return 'rst'
    except OSError as e: return 'timeout'
def serve(c):
    c.settimeout(3)
    b=b''
    try:
        while b'\r\n\r\n' not in b:
            x=c.recv(4096)
            if not x: events.append('srv: early fin'); return
            b+=x
        path=b.split()[1]
        if path.startswith(b'/half'): c.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc')
        elif path.startswith(b'/chunk'): c.sendall(b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n')
        elif path.startswith(b'/close'): c.sendall(b'HTTP/1.0 200 OK\r\n\r\nabc')
        elif path.startswith(b'/early'): c.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok')
        elif path.startswith(b'/ws'): c.sendall(b'HTTP/1.1 101 Sw\r\nUpgrade: ws\r\nConnection: upgrade\r\n\r\nhi')
        events.append('srv: '+ending(c))
    except ConnectionResetError: events.append('srv: rst')
    except OSError: events.append('srv: timeout')
def acc():
    while True:
        c,_=srv.accept(); threading.Thread(target=serve,args=(c,),daemon=True).start()
threading.Thread(target=acc,daemon=True).start()
logf=open(d+'/log','w+')
p=subprocess.Popen([binary,'-db','-f',d+'/c.cfg'],stdout=logf,stderr=subprocess.DEVNULL)
time.sleep(0.5)
def cli(cmd):
    s=socket.socket(socket.AF_UNIX); s.settimeout(3); s.connect(d+'/s.sock'); s.sendall(cmd.encode()+b'\n')
    out=b''
    while True:
        x=s.recv(65536)
        if not x: break
        out+=x
    return out.decode()
def conn(port,data):
    c=socket.create_connection(('127.0.0.1',port)); c.settimeout(3)
    if data: c.sendall(data)
    time.sleep(0.2); return c
def read(c,limit=2.0):
    got=b''; c.settimeout(limit)
    try:
        while True:
            x=c.recv(65536)
            if not x: return got,'fin'
            got+=x
    except ConnectionResetError: return got,'rst'
    except OSError: return got,'open'
def show(x):
    return re.sub(rb'date: [^\r]*\r\n',b'',x)
def req(path,extra=b'',body=b''):
    return b'GET '+path+b' HTTP/1.1\r\nHost: a\r\n'+extra+b'\r\n'+body
H2=b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'+bytes.fromhex('000000040000000000')+bytes.fromhex('000000040100000000')
def h2head(path,end=True):
    block=b'\x82\x86\x04'+bytes([len(path)])+path+b'\x41\x01a'
    return len(block).to_bytes(3,'big')+bytes([1, 5 if end else 4])+(1).to_bytes(4,'big')+block
cases={
 'waiting': (8611, req(b'/wait')),
 'half': (8611, req(b'/half')),
 'chunked': (8611, req(b'/chunk')),
 'until-close': (8611, req(b'/close')),
 'response-before-body': (8611, req(b'/early',b'Content-Length: 10\r\n',b'ab')),
 'body': (8611, req(b'/wait',b'Content-Length: 10\r\n',b'ab')),
 'ws': (8611, req(b'/ws',b'Upgrade: ws\r\nConnection: upgrade\r\n')),
 'queued': (8611, req(b'/queue')),
 'connecting': (8611, req(b'/hole')),
 'tarpit': (8611, req(b'/tarpit')),
 'pipelined': (8611, req(b'/wait')+req(b'/early')),
 'tcp-silent': (8612, b''),
 'tcp': (8612, req(b'/half')),
 'h2-waiting': (8613, H2+h2head(b'/wait')),
 'h2-half': (8613, H2+h2head(b'/half')),
}
try:
    if 'queued' in cases:
        holder=conn(8611,req(b'/queue-holder'))
    for name,(port,data) in cases.items():
        events.clear(); logf.seek(0,2); at=logf.tell()
        before=set(re.findall(r'^0x\w+(?=: proto=tcp)',cli('show sess'),re.M))
        c=conn(port,data)
        now=[x for x in re.findall(r'^0x\w+(?=: proto=tcp)',cli('show sess'),re.M) if x not in before]
        answers=[cli('shutdown session '+x) for x in now]
        got,how=read(c,1.0)
        time.sleep(0.3)
        after=[x for x in re.findall(r'^0x\w+(?=: proto=tcp)',cli('show sess'),re.M) if x not in before]
        if port==8613:
            frames=[];i=0
            while i+9<=len(got):
                n=int.from_bytes(got[i:i+3],'big'); t,f=got[i+3],got[i+4]; sid=int.from_bytes(got[i+5:i+9],'big')
                if t not in (4,8): frames.append((t,f,sid,got[i+9:i+9+n] if t!=1 else n>0))
                i+=9+n
            seen=repr(frames)
        else: seen=repr(show(got))
        logf.seek(at); log=logf.read()
        log=re.sub(r'^[^ ]+ \[[^]]*\] ','',log,flags=re.M)
        log=re.sub(r'\d+/\d+/\d+/\d+/\d+|(?<= )-?\d+/-?\d+/\d+(?= )','T',log)
        log=re.sub(r'\d+/\d+/\d+/\d+/\d+(?= \d+/\d+ )','C',log)
        print(f'== {name}: found {len(now)} {answers} after {len(after)}\n  client {how} {seen}\n  {sorted(events)}\n  {log.strip()}')
        c.close(); time.sleep(0.2)
finally:
    p.kill(); p.wait()
