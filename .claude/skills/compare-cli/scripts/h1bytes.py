#!/usr/bin/env python3
"""`h1_bytes_in` and `h1_bytes_out` of one request over HTTP/1, both haproxies side by side: bodies of several
sizes, with content-length, chunked and close-delimited, one request per process.

    python3 -B h1bytes.py <reference haproxy> <our haproxy> [line for the global section]

Prints F (frontend) and B (backend) as (in, out) of the reference and the reference minus ours; WIRE where the
two clients sent or got different numbers of bytes. What differs by up to a buffer depends on how reads fall:
run twice before believing a line.
"""
import os, shutil, socket, subprocess, sys, tempfile, threading, time
def recv_all(s,n=None):
    out=b''
    while True:
        d=s.recv(65536)
        if not d: return out
        out+=d
        if n and len(out)>=n: return out
def head_and_body(c,buf=b''):
    while b'\r\n\r\n' not in buf:
        d=c.recv(65536)
        if not d: return None
        buf+=d
    h,rest=buf.split(b'\r\n\r\n',1)
    l=h.lower()
    if b'content-length:' in l:
        n=int(l.split(b'content-length:')[1].split(b'\r\n')[0])
        while len(rest)<n: rest+=c.recv(65536)
    elif b'chunked' in l:
        while not rest.endswith(b'0\r\n\r\n'): rest+=c.recv(65536)
    return h
def response(kind,n,chunk,split):
    body=b'x'*n
    if kind=='cl': head=b'HTTP/1.1 200 OK\r\ncontent-length: %d\r\n\r\n'%n; wire=body
    elif kind=='chunk':
        head=b'HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n'
        wire=b''.join(b'%x\r\n%s\r\n'%(len(body[i:i+chunk]),body[i:i+chunk]) for i in range(0,n,chunk))+b'0\r\n\r\n'
    else: head=b'HTTP/1.1 200 OK\r\n\r\n'; wire=body
    if split: return [head,0.05,wire]
    return [head+wire]
def run(binary,kind,n,chunk,split,post,cfg='',reqsplit=False,getkind=None):
    tmp=tempfile.mkdtemp(prefix='h1b')
    ls=socket.socket(); ls.bind(('127.0.0.1',0)); ls.listen(8); port=ls.getsockname()[1]
    def serve():
        c,_=ls.accept()
        if head_and_body(c) is None: return
        for step in response(kind,n if not post else 2,chunk,split):
            if isinstance(step,float): time.sleep(step)
            else: c.sendall(step)
        if kind=='close': c.close()
        else: time.sleep(2)
    threading.Thread(target=serve,daemon=True).start()
    fs=socket.socket(); fs.bind(('127.0.0.1',0)); fe=fs.getsockname()[1]; fs.close()
    open(tmp+'/c.cfg','w').write('''global
  stats socket %s/s level admin
  %s
defaults
  mode http
  timeout client 3s
  timeout server 3s
  timeout connect 1s
frontend fe
  bind 127.0.0.1:%d
  default_backend b
backend b
  server s 127.0.0.1:%d
''' % (tmp, cfg, fe, port))
    p=subprocess.Popen([binary,'-db','-f',tmp+'/c.cfg'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    for _ in range(100):
        if os.path.exists(tmp+'/s'): break
        time.sleep(0.01)
    time.sleep(0.05)
    s=socket.create_connection(('127.0.0.1',fe)); sent=b''
    if post:
        body=b'y'*n
        if kind=='chunk':
            head=b'POST / HTTP/1.1\r\nhost: a\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n'
            wire=b''.join(b'%x\r\n%s\r\n'%(len(body[i:i+chunk]),body[i:i+chunk]) for i in range(0,n,chunk))+b'0\r\n\r\n'
        else:
            head=b'POST / HTTP/1.1\r\nhost: a\r\ncontent-length: %d\r\nconnection: close\r\n\r\n'%n; wire=body
        s.sendall(head)
        if split: time.sleep(0.05)
        s.sendall(wire); sent=head+wire
    else:
        sent=b'GET / HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\r\n'; s.sendall(sent)
    got=recv_all(s); s.close(); time.sleep(0.1)
    c=socket.socket(socket.AF_UNIX); c.connect(tmp+'/s'); c.sendall(b'show stat\n'); st=recv_all(c).decode(); c.close()
    p.kill(); p.wait(); ls.close()
    rows=st.splitlines(); names=rows[0].lstrip('# ').split(',')
    res={}
    for r in rows[1:]:
        d=dict(zip(names,r.split(',')))
        if d.get('svname') in ('FRONTEND','BACKEND'):
            res[d['svname'][0]]=(int(d.get('h1_bytes_in') or 0),int(d.get('h1_bytes_out') or 0))
    res['wire']=(len(sent),len(got))
    shutil.rmtree(tmp)
    return res
if __name__=='__main__':
    REF,ours=sys.argv[1],sys.argv[2]
    cfg=sys.argv[3] if len(sys.argv)>3 else ''
    for post in (False,True):
      for kind in (['cl','chunk'] if post else ['cl','chunk','close']):
        for n,chunk,split in [(100,100,False),(100,100,True),(100000,100000,False),(100000,100000,True),(100000,1000,False),(100000,1000,True),(20000,20000,False),(1000000,50000,True)]:
            a=run(REF,kind,n,chunk,split,post,cfg); b=run(ours,kind,n,chunk,split,post,cfg)
            d={k:(a[k][0]-b[k][0],a[k][1]-b[k][1]) for k in 'FB'}
            print('POST' if post else 'GET ',kind,n,chunk,split,'ref F',a['F'],'B',a['B'],'diff F',d['F'],'B',d['B'], '' if a['wire']==b['wire'] else 'WIRE %s %s'%(a['wire'],b['wire']),flush=True)
