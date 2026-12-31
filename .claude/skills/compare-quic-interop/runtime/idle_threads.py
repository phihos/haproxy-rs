#!/usr/bin/env python3
"""idle_threads.py SERVER_BINARY...: 24 idle QUIC connections of a listener with thread groups each get another request
after 5 s and 10 s (upstream a70b65ade6dc: a connection given to a thread of another group was not read again; the
reference before it answers 20 of 24). About 15 s a binary. The client is the reference."""
import os, tempfile
import subprocess,sys,time,socket,concurrent.futures as cf
C='/home/user/upstream/ref/reg-tests/ssl/certs/common.pem'; REF='/home/user/upstream/ref/haproxy'
os.chdir(tempfile.mkdtemp())
open('s.cfg','w').write(f"global\n nbthread 4\n thread-groups 2\ndefaults\n mode http\n timeout client 60s\n timeout server 60s\n timeout connect 5s\nfrontend f\n bind quic4@127.0.0.1:29301 ssl crt {C} alpn h3 shards 1\n http-request return status 200 hdr x-t %[thread]\n")
open('c.cfg','w').write("global\n expose-experimental-directives\n nbthread 1\ndefaults\n mode http\n timeout client 60s\n timeout server 6s\n timeout connect 5s\n retries 0\n"+"".join(f"listen l{i}\n bind 127.0.0.1:{29310+i}\n http-reuse always\n server s quic4@127.0.0.1:29301 ssl verify none alpn h3 pool-purge-delay 60s\n" for i in range(24)))
def ask(i):
    t=time.time(); s=socket.create_connection(('127.0.0.1',29310+i)); s.settimeout(9); s.sendall(b'GET / HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n'); d=b''
    try:
        while True:
            x=s.recv(4096)
            if not x: break
            d+=x
    except OSError: d=b'timeout -'
    return d.split(b' ')[1].decode(), d.split(b'x-t: ')[-1][:1].decode() if b'x-t' in d else '-', round(time.time()-t,2)
import collections
for b in sys.argv[1:]:
    p=subprocess.Popen([b,'-db','-f','s.cfg']); q=subprocess.Popen([REF,'-db','-f','c.cfg'],stderr=-3); time.sleep(1.5)
    with cf.ThreadPoolExecutor(24) as ex:
        for wait in(0,5,5): time.sleep(wait); r=list(ex.map(ask,range(24))); print(flush=True,*[b.split('/')[-2],'after',wait,'s',collections.Counter(x[0] for x in r),'threads',sorted(collections.Counter(x[1] for x in r).items()),'slowest',max(x[2] for x in r)])
    p.terminate(); q.terminate(); p.wait(); q.wait()
