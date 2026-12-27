"""UDP relay which swaps datagrams: with probability 0.3 one is held until the next of its direction, or 20 ms.
    REORDER=seed [RLOG=file] reorder.py LISTENPORT TARGETPORT   (ends after 30 s without traffic)"""
import socket,select,sys,time,random,os
lp,sp=int(sys.argv[1]),int(sys.argv[2]); rng=random.Random(int(os.environ['REORDER']))
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(('127.0.0.1',lp))
up={}; rev={}; held={}
t0=time.time(); log=open(os.environ.get('RLOG','/dev/null'),'w')
def send(k,d):
    a,down=k
    print('%.3f c%d %s %d %s'%(time.time()-t0,list(up).index(a),'<' if down else '>',len(d),'%02x'%d[0]),file=log,flush=True)
    try: s.sendto(d,a) if down else up[a].send(d)
    except OSError: pass
while True:
    r,_,_=select.select([s]+list(up.values()),[],[],0.005 if held else 30)
    if not r and not held: break
    for x in r:
        try: d,a=x.recvfrom(65536)
        except OSError: continue
        if x is s:
            if a not in up:
                u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); u.connect(('127.0.0.1',sp)); up[a]=u; rev[u]=a
            k=(a,False)
        else: k=(rev[x],True)
        if k in held: send(k,d); send(k,held.pop(k)[0])
        elif rng.random()<.3: held[k]=(d,time.time()+.02)
        else: send(k,d)
    for k in [k for k,v in held.items() if v[1]<time.time()]: send(k,held.pop(k)[0])
