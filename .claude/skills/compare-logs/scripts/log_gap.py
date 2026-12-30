"""How long after the response does a client's request appear in the access log?

    python3 -B log_gap.py 1200 C=<reference> ours=<binary>

Each request has a connection of its own. Both sockets are polled, so p90 and p99 say more than the median.
"""
import socket,subprocess,sys,tempfile,threading,time
S=tempfile.mkdtemp()
n=int(sys.argv[1]); bins=[a.split('=') for a in sys.argv[2:]]
srv=socket.create_server(('127.0.0.1',0),backlog=64)
def serve():
    while True:
        c,_=srv.accept(); threading.Thread(target=one,args=(c,),daemon=True).start()
def one(c):
    while True:
        d=b''
        while b'\r\n\r\n' not in d:
            try: x=c.recv(4096)
            except ConnectionError: return
            if not x: c.close(); return
            d+=x
        c.sendall(b'HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n')
threading.Thread(target=serve,daemon=True).start()
def port():
    s=socket.socket(); s.bind(('127.0.0.1',0)); p=s.getsockname()[1]; s.close(); return p
ps=[]
for name,b in bins:
    u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); u.bind(('127.0.0.1',0)); p=port(); f=f'{S}/lg-{name}.cfg'
    open(f,'w').write(f"""global
 nbthread 4
defaults
 mode http
 timeout client 5s
 timeout server 5s
 timeout connect 5s
 option httplog
frontend f
 bind 127.0.0.1:{p}
 log 127.0.0.1:{u.getsockname()[1]} local0
 default_backend b
backend b
 server s 127.0.0.1:{srv.getsockname()[1]}
""")
    ps.append((name,subprocess.Popen([b,'-db','-f',f],stderr=subprocess.DEVNULL),u,p))
time.sleep(1.5)
for keep in (True,False):
    r={x[0]:[] for x in ps}
    for i in range(n):
        for name,_,u,p in ps:
            c=socket.create_connection(('127.0.0.1',p)); time.sleep(.0005)
            c.sendall(b'GET / HTTP/1.1\r\nhost: a\r\n'+(b'' if keep else b'connection: close\r\n')+b'\r\n')
            tr=tl=None; d=b''
            c.setblocking(0); u.setblocking(0); end=time.perf_counter()+2
            while (tr is None or tl is None) and time.perf_counter()<end:
                if tr is None:
                    try: d+=c.recv(4096)
                    except BlockingIOError: pass
                    if b'\r\n\r\n' in d: tr=time.perf_counter()
                if tl is None:
                    try: u.recv(4096); tl=time.perf_counter()
                    except BlockingIOError: pass
            c.close()
            if tr and tl: r[name].append((tl-tr)*1e6)
    for k,v in r.items():
        v.sort(); q=lambda f:v[int(f*(len(v)-1))]
        print('keep ' if keep else 'close',f'{k:8} n {len(v)} median {q(.5):7.0f} us  p90 {q(.9):7.0f}  p99 {q(.99):7.0f}  max {v[-1]:7.0f}  log first {sum(x<0 for x in v)}')
for x in ps: x[1].kill()
