#!/usr/bin/env python3
"""3300 requests of eleven kinds over 60 connections and two threads: no line
may be lost, doubled or mixed up. Prints how many lines of each shape came."""
import socket,subprocess,threading,time,sys,re,collections,tempfile
from concurrent.futures import ThreadPoolExecutor as P
# usage: python3 -B logload.py BINARY NAME BASE-PORT   (compare the histograms of both proxies)
B,n,b=sys.argv[1],sys.argv[2],int(sys.argv[3])
D=tempfile.mkdtemp()
def srv():
    s=socket.socket(); s.setsockopt(1,2,1); s.bind(('127.0.0.1',b+5)); s.listen(500)
    def one(c):
        try:
            d=b''
            while b'\r\n\r\n' not in d:
                x=c.recv(9999)
                if not x: return
                d+=x
            p=d.split(b' ')[1]
            if p.startswith(b'/cut'): c.sendall(b'HTTP/1.1 200 OK\r\ncontent-length: 50\r\n\r\nabc')
            elif p.startswith(b'/none'): pass
            elif p.startswith(b'/bad'): c.sendall(b'junk\r\n\r\n')
            elif p.startswith(b'/late'): time.sleep(1.2)
            else: c.sendall(b'HTTP/1.1 200 OK\r\nset-cookie: SID=%s; path=/\r\nx-r: v\r\ncontent-length: 5\r\nconnection: close\r\n\r\nhello'%p[-3:])
        except OSError: pass
        finally: c.close()
    def loop():
        while 1: c,_=s.accept(); threading.Thread(target=one,args=(c,),daemon=True).start()
    threading.Thread(target=loop,daemon=True).start()
srv(); u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); u.setsockopt(1,33,8<<20); u.bind(('127.0.0.1',b+6)); u.settimeout(1.5); got=[]
def rx():
    while 1:
        try: got.append(u.recv(9000))
        except OSError: return
open(f'{D}/{n}.cfg','w').write(f"""global
 nbthread 2
 log 127.0.0.1:{b+6} len 900 local0
defaults
 mode http
 log global
 option httplog
 timeout client 1s
 timeout server 800ms
 timeout connect 800ms
 retries 0
frontend f
 bind 127.0.0.1:{b}
 capture request header x-q len 9
 capture response header x-r len 3
 capture cookie SID len 9
 http-request deny if {{ path_beg /deny }}
 default_backend b
backend b
 server s 127.0.0.1:{b+5}
frontend dead
 bind 127.0.0.1:{b+1}
 default_backend d
backend d
 server s 127.0.0.1:{b+9}
""")
h=subprocess.Popen([B,'-f',f'{D}/{n}.cfg'],stdout=-3,stderr=-3); time.sleep(.5); T=threading.Thread(target=rx); T.start()
K=['/ok','/ok','/ok','/deny','/cut','/none','/bad','/late','/dead','/abort','/broken']
def req(i):
    k=K[i%len(K)]; port=b+(k=='/dead')
    try:
        c=socket.create_connection(('127.0.0.1',port),5); c.settimeout(5)
        if k=='/broken': c.sendall(b'G(T /x%05d HTTP/1.1\r\n\r\n'%i)
        else: c.sendall(b'GET %s/%05d HTTP/1.1\r\nhost: a\r\nx-q: q%05d\r\ncookie: a=1; SID=c%d\r\nconnection: close\r\n\r\n'%(k.encode(),i,i,i%7))
        if k=='/abort': time.sleep(.01); c.close(); return
        while c.recv(9999): pass
    except OSError: pass
N=3300; t=time.time()
with P(60) as ex: list(ex.map(req,range(N)))
T.join(); h.kill(); f=collections.Counter(); ids=collections.Counter()
for l in got:
    l=l.decode('latin1'); m=re.search(r'"(?:GET )?(/\w+)?/?(\d{5})? ?',l.split('"',1)[1] if '"' in l else ''); q=re.search(r'"GET (/\w+)/(\d{5}) HTTP/1.1"',l)
    if q: ids[q.group(2)]+=1
    if q and q.group(1)!='/abort' : ok=('{q'+q.group(2)+'|}' in l or '{q'+q.group(2)+'}' in l)
    else: ok=True
    f[(q.group(1) if q else '-',ok,re.sub(r'\d+','N',re.sub(r'^<\d+>\w+ +\d+ [\d:]+ \S+ 127\.0\.0\.1:\d+ \[[^\]]*\]','',l.split('"')[0])).replace('-N','n')[:70], re.search(r'/\S+ (-?\d+) \d+ ',l).group(1) if re.search(r'/\S+ (-?\d+) \d+ ',l) else '')]+=1
print(n,len(got),'lines',sum(v>1 for v in ids.values()),'twice',round(time.time()-t,1),'s')
for k,v in sorted(f.items(),key=lambda x:(str(x[0][0]),-x[1])): 
    if v>5: print('  ',v,k)
