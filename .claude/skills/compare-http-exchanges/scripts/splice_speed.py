"""Requests and bytes a second and CPU of a proxy passing bodies, with and without splicing.
The server uses sendfile and the client discards with MSG_TRUNC, so that the proxy is what is measured.

    splice_speed.py OURS_RELEASE REFERENCE SIZES THREADS [MODE]    # 1024,1048576 1,4 tcp
"""
import os, socket, subprocess, sys, tempfile, threading, time, resource, multiprocessing as mp
resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))
D=tempfile.mkdtemp(prefix='splice-')
def free():
    s=socket.socket(); s.bind(('127.0.0.1',0)); p=s.getsockname()[1]; s.close(); return p
def server(ls):
    f=os.open(D+'/body.bin', os.O_RDONLY)
    def h(c):
        b=b''
        try:
            while True:
                while b'\r\n\r\n' not in b:
                    x=c.recv(4096)
                    if not x: return
                    b+=x
                hd,b=b.split(b'\r\n\r\n',1); n=int(hd.split()[1][1:])
                head=b'HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n'%n
                if n<=65536: c.sendall(head+os.pread(f,n,0)); continue
                c.sendall(head, socket.MSG_MORE); at=0
                while at<n:
                    k=os.sendfile(c.fileno(), f, at%(64<<20), min(n-at,(64<<20)-at%(64<<20)))
                    at+=k
        except OSError: pass
    while True:
        c,_=ls.accept(); threading.Thread(target=h,args=(c,),daemon=True).start()
def client(port,n,secs,q):
    c=socket.create_connection(('127.0.0.1',port)); done=0; total=0; end=time.time()+secs
    req=b'GET /%d HTTP/1.1\r\nHost: a\r\n\r\n'%n
    buf=bytearray(1<<20)
    while time.time()<end:
        c.sendall(req); h=b''
        while True:
            x=c.recv(4096, socket.MSG_PEEK)
            i=(h+x).find(b'\r\n\r\n')
            if i>=0: c.recv(i+4-len(h)); break
            h+=c.recv(len(x))
        left=n
        while left:
            k=c.recv_into(buf, min(left,1<<30) if left<len(buf) else len(buf), socket.MSG_TRUNC)
            if not k: raise EOFError
            left-=k; total+=k
        done+=1
    q.put((done,total))
def run(binary,n,threads,opt,args,secs,conns,mode):
    fp,sp=free(),free(); cfg=f'{D}/bench.cfg'
    open(cfg,'w').write(f'global\n nbthread {threads}\n maxconn 1000\ndefaults\n mode {mode}\n timeout client 30s\n timeout server 30s\n timeout connect 5s\n {opt}\nlisten h\n bind 127.0.0.1:{fp}\n server s 127.0.0.1:{sp}\n')
    ls=socket.socket(); ls.bind(('127.0.0.1',sp)); ls.listen(128)
    s=mp.Process(target=server,args=(ls,),daemon=True); s.start()
    p=subprocess.Popen([binary,'-f',cfg,'-db']+args,stderr=subprocess.DEVNULL,stdout=subprocess.DEVNULL); time.sleep(0.4)
    def cpu():
        f=open(f'/proc/{p.pid}/stat').read().split(') ')[1].split(); return (int(f[11])+int(f[12]))/os.sysconf('SC_CLK_TCK')
    try:
        c0=cpu(); t=time.time(); q=mp.Queue()
        cs=[mp.Process(target=client,args=(fp,n,secs,q)) for _ in range(conns)]
        [c.start() for c in cs]; res=[q.get(timeout=200) for _ in cs]; [c.join() for c in cs]
        t=time.time()-t; c=cpu()-c0
        reqs=sum(r[0] for r in res); tot=sum(r[1] for r in res)
        return reqs/t, tot/t, c, reqs, tot
    finally:
        p.terminate(); p.wait(); s.terminate(); ls.close(); os.unlink(cfg)
if __name__=='__main__':
    if not os.path.exists(D+'/body.bin'):
        open(D+'/body.bin','wb').write(os.urandom(1<<20)*64)
    W,C=sys.argv[1],sys.argv[2]; mode=sys.argv[5] if len(sys.argv)>5 else 'http'
    builds=[('before',W,'option splice-response',['-dS']),('ours ',W,'option splice-response',[]),('auto ',W,'option splice-auto',[]),('C    ',C,'option splice-response',[]),('C-off',C,'option splice-response',['-dS'])]
    sizes=[int(x) for x in sys.argv[3].split(',')]; threads=[int(x) for x in sys.argv[4].split(',')]
    for n in sizes:
        for th in threads:
            for name,b,opt,a in builds:
                rps,bps,c,reqs,tot=run(b,n,th,opt,a,3,2 if n>=1<<20 else 4,mode)
                extra=f'cpu/GB {c/(tot/1e9):.3f}s' if n>=65536 else f'cpu/req {c/reqs*1e6:.1f}us'
                print(f'n={n:>10} t={th} {name} {rps:9.0f} req/s {bps/1e9:6.2f} GB/s {extra}',flush=True)
