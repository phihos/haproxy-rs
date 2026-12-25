# servers_leak.py KIND ROUNDS PER_ROUND [ref] [ours]: requests which end in one way over connections to a server
# (ok, reject, silent, half, chalf, abort, timeout, stall, goaway, big): the RSS, descriptors and sockets of the
# proxy which connects. Run from the repository root.
import sys, subprocess, time, socket, threading, resource, os, re, tempfile
sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
UP = os.environ.get("UPSTREAM", "/home/user/upstream/ref")
R = UP
O = os.environ.get("OURS", os.path.abspath("target/debug/haproxy"))
W = os.environ.get("W") or tempfile.mkdtemp(prefix="quic-servers-")
os.chdir(W)
ORIGIN = HERE + "/origin.py"
resource.setrlimit(resource.RLIMIT_AS, (3 << 30, 3 << 30))
SRV=f'''global
  thread-groups 1
defaults
  mode http
  timeout connect 3s
  timeout client 10s
  timeout server 10s
listen h3_fe
  bind quic4@127.0.0.1:24451 ssl crt {UP}/reg-tests/ssl/certs/common.pem
  http-request reject if {{ path /reject }}
  http-request silent-drop if {{ path /silent }}
  server srv 127.0.0.1:24452
'''
CLI=f'''global
  expose-experimental-directives
defaults
  mode http
  timeout connect 2s
  timeout client 5s
  timeout server 1s
  log stdout format raw local0
frontend fe
  bind 127.0.0.1:24453
  option httplog
  default_backend be
backend be
  server h3 quic4@127.0.0.1:24451 ssl verify none
'''
kind, rounds, per = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
who = sys.argv[4] if len(sys.argv)>4 else 'ref ours'
paths={'ok':'/ok','reject':'/reject','silent':'/silent','half':'/half','chalf':'/chalf','abort':'/slow','timeout':'/slow','stall':'/stall','goaway':'/ok','big':'/big=50000'}
srv=SRV
if kind=='goaway': srv=srv.replace('  thread-groups 1\n','  thread-groups 1\n  tune.quic.fe.stream.max-total 5\n')
open('lsrv.cfg','w').write(srv)
cli=CLI
if kind=='abort': cli=cli.replace('timeout server 1s','timeout server 5s')
if kind in('timeout','stall'): cli=cli.replace('timeout server 1s','timeout server 100ms')
cli=cli.replace('global\n','global\n  nbthread 1\n')
open('lcli.cfg','w').write(cli)
def rss(p): return int([l for l in open(f'/proc/{p.pid}/status') if l.startswith('VmRSS')][0].split()[1])
def one(path, statuses):
    s=socket.create_connection(('127.0.0.1',24453),timeout=8)
    s.sendall(f'GET {path} HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\r\n'.encode())
    if kind=='abort':
        time.sleep(0.05); s.close(); statuses['aborted']=statuses.get('aborted',0)+1; return
    buf=b''
    try:
        while True:
            d=s.recv(65536)
            if not d: break
            buf+=d
    except OSError as e: statuses['err']=statuses.get('err',0)+1
    k=buf[9:12].decode(); statuses[k]=statuses.get(k,0)+1
    s.close()
def run(name, binary):
    o=subprocess.Popen(["python3",ORIGIN,"24452"])
    s=subprocess.Popen(['timeout','300',R+'/haproxy','-db','-f','lsrv.cfg'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    c=subprocess.Popen([binary,'-db','-f','lcli.cfg'],stdout=open(f'l-{name}.log','w'),stderr=subprocess.DEVNULL)
    try:
        time.sleep(.5)
        st={}; marks=[rss(c)]
        t0=time.time()
        for r in range(rounds):
            left=[per]
            lock=threading.Lock()
            def work():
                while True:
                    with lock:
                        if left[0]==0: return
                        left[0]-=1
                    one(paths[kind],st)
            ts=[threading.Thread(target=work) for _ in range(20)]
            [t.start() for t in ts]; [t.join() for t in ts]
            time.sleep(.2); marks.append(rss(c))
        fds=len(os.listdir(f'/proc/{c.pid}/fd')); kinds={}; [kinds.__setitem__(os.readlink(f'/proc/{c.pid}/fd/{x}').split(':')[0], kinds.get(os.readlink(f'/proc/{c.pid}/fd/{x}').split(':')[0],0)+1) for x in os.listdir(f'/proc/{c.pid}/fd')]; print(kinds, 'udp', subprocess.run(f'ss -uanp | grep -c pid={c.pid},',shell=True,capture_output=True,text=True).stdout.strip(), 'tcp', subprocess.run(f'ss -tanp | grep pid={c.pid}, | cut -c1-12 | sort | uniq -c',shell=True,capture_output=True,text=True).stdout)
        inodes={os.readlink(f'/proc/{c.pid}/fd/{x}')[8:-1] for x in os.listdir(f'/proc/{c.pid}/fd') if os.readlink(f'/proc/{c.pid}/fd/{x}').startswith('socket')}
        for t in ('udp','tcp'):
            st2={}
            for l in open(f'/proc/net/{t}').read().split('\n')[1:]:
                f=l.split()
                if len(f)>9 and f[9] in inodes: k=(f[2][-4:],f[3]); st2[k]=st2.get(k,0)+1
            print(t, dict(list(sorted(st2.items(),key=lambda x:-x[1]))[:6]))
        print(kind,name,'rss',marks,'fds',fds,st,f'{time.time()-t0:.1f}s', flush=True)
    finally:
        c.kill(); s.terminate(); o.kill(); c.wait(); s.wait(); o.wait()
for name in who.split():
    run(name, R+'/haproxy' if name=='ref' else O)
