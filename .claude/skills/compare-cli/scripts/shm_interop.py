# Two processes on one `shm-stats-file`, each side the reference (r) or ours (o):
# together, after one of them left, over reloads, and `clear counters`.
#   REF=... OURS=... python3 -B shm_interop.py TAG A B [first port]
# Run `o o`, `r o` and `o r` and diff with `r r`; ages and current rates differ.
import subprocess,socket,time,os,sys,csv,signal
R=os.environ['REF']; O=os.path.abspath(os.environ['OURS'])
W=os.path.abspath('iw_'+sys.argv[1]); os.makedirs(W,exist_ok=True)
base=int(sys.argv[4]) if len(sys.argv)>4 else 18200
A,B=sys.argv[2],sys.argv[3]  # r or o
BIN={'r':R,'o':O}
def cfg(n,port,extra=''):
    p=f'{W}/{n}.cfg'
    open(p,'w').write(f'''global
 shm-stats-file {W}/f.shm
 shm-stats-file-max-objects 50
 stats socket {W}/{n}.sock mode 600 level admin
{extra}
defaults
 mode http
 timeout client 5s
 timeout server 5s
 timeout connect 5s
frontend fe
 guid fe
 bind 127.0.0.1:{port} guid-prefix li
 option socket-stats
 default_backend be
backend be
 guid be
 server s1 127.0.0.1:{base+9} guid s1
 server s2 127.0.0.1:{base+9} backup
''')
    return p
open(W+'/back.cfg','w').write(f'''defaults
 mode http
 timeout client 5s
 timeout server 5s
 timeout connect 5s
frontend b
 bind 127.0.0.1:{base+9}
 http-request return status 200 content-type text/plain string hello
''')
try: os.unlink(W+'/f.shm')
except: pass
procs=[]
def start(kind,n,port,extra='',args=[]):
    p=subprocess.Popen([BIN[kind],'-f',cfg(n,port,extra)]+args,stderr=open(f'{W}/{n}.err','w'),stdout=subprocess.STDOUT if False else open(f'{W}/{n}.out','w'))
    procs.append(p)
    for _ in range(200):
        try: socket.create_connection(('127.0.0.1',port),0.2).close() if False else cli(n,'show info'); return p
        except Exception: time.sleep(0.02)
    raise SystemExit('no start '+n+open(f'{W}/{n}.err').read())
def cli(n,cmd):
    s=socket.socket(socket.AF_UNIX); s.settimeout(3); s.connect(f'{W}/{n}.sock'); s.sendall((cmd+'\n').encode())
    d=b''
    while True:
        x=s.recv(65536)
        if not x: break
        d+=x
    s.close(); return d.decode()
def get(port,count,keep=False):
    for i in range(count):
        s=socket.create_connection(('127.0.0.1',port),3)
        s.sendall(b'GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n')
        while s.recv(4096): pass
        s.close()
F='stot bin bout req_tot hrsp_2xx conn_tot lbtot connect reuse lastsess lastchg rate rate_max req_rate req_rate_max conn_rate smax cli_abrt'.split()
def stat(n,label):
    time.sleep(0.05)
    out=cli(n,'show stat').lstrip('# ')
    for r in csv.DictReader(out.splitlines()):
        print(label,r['pxname'],r['svname'],' '.join(f'{f}={r[f]}' for f in F if r.get(f)))
back=subprocess.Popen([R,'-f',W+'/back.cfg'],stderr=subprocess.DEVNULL,stdout=subprocess.DEVNULL); procs.append(back)
for _ in range(300):
    try: socket.create_connection(('127.0.0.1',base+9),0.2).close(); break
    except OSError: time.sleep(0.02)
try:
    a=start(A,'a',base+1)
    get(base+1,5); stat('a','A after 5 on A:')
    b=start(B,'b',base+2)
    time.sleep(1.2)
    stat('b','B start:'); get(base+2,3); stat('a','A after 3 on B:'); stat('b','B after 3 on B:')
    time.sleep(2.2)
    get(base+1,2); get(base+2,2); stat('a','A both:'); stat('b','B both:')
    a.send_signal(signal.SIGUSR1); a.wait(10)
    stat('b','B after A left:')
    c=start(A,'c',base+3,args=['-sf',str(b.pid)]); b.wait(10)
    stat('c','C after reload:'); get(base+3,4); stat('c','C +4:')
    d=start(B,'d',base+4,args=['-sf',str(c.pid)]); c.wait(10)
    stat('d','D after reload:'); get(base+4,1); stat('d','D +1:')
    e=start(A,'e',base+5)
    print(cli('d','clear counters server be/s1').strip())
    print(cli('e','clear counters server be/s1').strip())
    print(cli('d','clear counters server be/s2').strip())
    print(cli('d','clear counters server be/s1 force').strip())
    stat('d','D cleared s1:'); stat('e','E cleared s1:')
    get(base+4,2); cli('e','clear counters all'); stat('d','D after E clear all:')
    get(base+5,2); stat('d','D +2 on E:')
finally:
    for p in procs:
        if p.poll() is None: p.kill(); p.wait()
