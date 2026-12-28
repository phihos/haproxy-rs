#!/usr/bin/env python3
"""Which queued request a server with `maxconn` gets next when the requests come from two
thread groups: compare the lines of the reference and of ours for one seed.

    python3 -B group_queues.py BINARY SEED [rounds]

Each `bind` line belongs to one group, which makes the order the same from run to run.
One line per round: the labels (group, with or without cookie, number) as the server got them."""
import random, socket, subprocess, sys, tempfile, threading, time, queue
def port():
    s=socket.socket(); s.bind(('127.0.0.1',0)); p=s.getsockname()[1]; s.close(); return p
def serve(ls, q):
    while True:
        try: c,_=ls.accept()
        except OSError: return
        def one(c):
            b=b''
            while b'\r\n\r\n' not in b:
                d=c.recv(4096)
                if not d: return
                b+=d
            go=threading.Event(); q.put((b.split()[1].decode()[1:],go)); go.wait(60)
            c.sendall(b'HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n'); c.close()
        threading.Thread(target=one,args=(c,),daemon=True).start()
def run(binary, rng):
    ls=socket.socket(); ls.bind(('127.0.0.1',0)); ls.listen(100); q=queue.Queue(); threading.Thread(target=serve,args=(ls,q),daemon=True).start()
    a,b=port(),port(); maxconn=rng.choice([1,1,2,3]); srv=rng.choice([True,False])
    d=tempfile.mkdtemp(prefix='gq-')
    open(d+'/c.cfg','w').write(f"""global
 nbthread 2
 thread-groups 2
 chroot /
defaults
 mode http
 timeout client 60s
 timeout server 60s
 timeout connect 60s
 timeout queue 60s
frontend f
 bind 127.0.0.1:{a} thread 1/1
 bind 127.0.0.1:{b} thread 2/1
 default_backend be
backend be
 balance roundrobin
{' cookie S' if srv else ''}
 server s1 127.0.0.1:{ls.getsockname()[1]} maxconn {maxconn}{' cookie x' if srv else ''}
""")
    p=subprocess.Popen([binary,'-f',d+'/c.cfg','-db'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    order=[]; clients=[]; held=[]
    try:
        for _ in range(100):
            try: socket.create_connection(('127.0.0.1',a),1).close(); break
            except OSError: time.sleep(.05)
        time.sleep(.2)
        def drain(w=.3):
            try:
                while True:
                    l,go=q.get(timeout=w); order.append(l); held.append(go); w=.1
            except queue.Empty: pass
        n=0; total=rng.randint(20,45); bias=rng.choice([.5,.8,.9])
        first=rng.randint(total//2,total)
        def send():
            nonlocal n
            g=1 if rng.random()<bias else 2
            s=socket.create_connection(('127.0.0.1',a if g==1 else b)); clients.append(s)
            cookie='Cookie: S=x\r\n' if srv and rng.random()<.5 else ''
            s.sendall(f'GET /{g}{"s" if cookie else "p"}{n} HTTP/1.1\r\nhost: a\r\n{cookie}\r\n'.encode()); n+=1
            time.sleep(.05)
        for _ in range(first): send()
        drain()
        for _ in range(200):
            if n<total and rng.random()<.3:
                for _ in range(rng.randint(1,3)):
                    if n<total: send()
                drain()
            elif held:
                held.pop(0).set(); drain()
            elif n<total: send(); drain()
            else: break
    finally:
        p.kill(); p.wait(); ls.close()
        for s in clients: s.close()
        subprocess.run(['rm','-rf',d])
    return f"max={maxconn} cookie={srv} n={n} " + ' '.join(order)
if __name__=='__main__':
    rng=random.Random(int(sys.argv[2]))
    for i in range(int(sys.argv[3]) if len(sys.argv)>3 else 6):
        print(run(sys.argv[1], random.Random(rng.random())),flush=True)
