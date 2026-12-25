# servers.py [SCENARIO...]: our "server quic4@" lines and the reference's, each against the reference's QUIC listener:
# reuse, max-reuse, maxconn and queue, retries, idle and purge timers. Prints "same" or "DIFF" with statuses,
# the connections requests went over, counters and termination flags. Run from the repository root.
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
base_srv=f'''global
  thread-groups 1
  nbthread 1
defaults
  mode http
  timeout connect 3s
  timeout client 10s
  timeout server 10s
  log stdout format raw local0
listen h3_fe
  bind quic4@127.0.0.1:24461 ssl crt {R}/reg-tests/ssl/certs/common.pem
  option httplog
  http-request return status 200 content-type text/plain lf-string "%[src_port]\\n" if {{ path_beg /id }}
  server srv 127.0.0.1:24462
'''
def cli(glob='', be='', server='', dflt=''):
    return f'''global
  nbthread 1
  expose-experimental-directives
  stats socket {os.getcwd()}/p.sock level admin
{glob}
defaults
  mode http
  timeout connect 500ms
  timeout client 5s
  timeout server 3s
  log stdout format raw local0
{dflt}
frontend fe
  bind 127.0.0.1:24463
  option httplog
  default_backend be
backend be
{be}
  server h3 quic4@127.0.0.1:24461 ssl verify none {server}
'''
def get(path, extra=''):
    s=socket.create_connection(('127.0.0.1',24463),timeout=8)
    s.sendall(f'GET {path} HTTP/1.1\r\nhost: a\r\n{extra}connection: close\r\n\r\n'.encode())
    b=b''
    try:
        while True:
            d=s.recv(65536)
            if not d: break
            b+=d
    except OSError: pass
    s.close()
    return b[9:12].decode(), b.split(b'\r\n\r\n',1)[-1].strip().decode(errors='replace')
def seq(paths, gap=0.0):
    ports={}; out=[]
    for p in paths:
        st,body=get(p)
        if p.startswith('/id') and st=='200': out.append((st, ports.setdefault(body,len(ports))))
        else: out.append(st)
        time.sleep(gap)
    return out
def par(n, path):
    res=[None]*n; ports={}
    def w(i): res[i]=get(path)
    ts=[threading.Thread(target=w,args=(i,)) for i in range(n)]
    for t in ts: t.start(); time.sleep(0.02)
    for t in ts: t.join()
    return sorted(r[0] for r in res), len(set(r[1] for r in res if r[0]=='200' and path.startswith('/id')))
def cli_cmd(c):
    s=socket.socket(socket.AF_UNIX); s.connect('p.sock'); s.sendall((c+'\n').encode())
    b=b''
    while True:
        d=s.recv(65536)
        if not d: break
        b+=d
    return b.decode()
def stat():
    for l in cli_cmd('show stat').split('\n'):
        if l.startswith('be,h3,'):
            f=l.split(',')
            h=cli_cmd('show stat').split('\n')[0].lstrip('# ').split(',')
            d=dict(zip(h,f))
            return {k:d.get(k) for k in ('stot','econ','eresp','wretr','wredis','connect','reuse','qtime_max','qcur','qmax')}
S={
 'reuse': (dict(), lambda: (seq(['/id']*5), stat())),
 'always': (dict(be='  http-reuse always'), lambda: (seq(['/id']*5), par(6,'/id'), stat())),
 'never': (dict(be='  http-reuse never'), lambda: (seq(['/id']*4), stat())),
 'maxreuse': (dict(server='max-reuse 2', be='  http-reuse always'), lambda: (seq(['/id']*7), stat())),
 'maxreuse0': (dict(server='max-reuse 0'), lambda: (seq(['/id']*3), stat())),
 'poolmax0': (dict(server='pool-max-conn 0'), lambda: (seq(['/id']*3), stat())),
 'purge': (dict(server='pool-purge-delay 200ms'), lambda: (seq(['/id']*3, 0.6), stat())),
 'maxconn': (dict(server='maxconn 1', dflt='  timeout queue 5s'), lambda: (par(3,'/slow'), stat())),
 'queueto': (dict(server='maxconn 1', dflt='  timeout queue 300ms'), lambda: (par(3,'/slow'), stat())),
 'streams1': (dict(glob='  tune.quic.be.stream.max-concurrent 1', be='  http-reuse always'), lambda: (par(4,'/slow'), seq(['/id']*3), stat())),
 'idle': (dict(dflt='  timeout server 300ms'), lambda: (seq(['/id']*3, 0.8), stat())),
 'srvidle': (dict(), lambda: (seq(['/id']*3, 0.8), stat())),
 'refused': (dict(server='', be='  server x quic4@127.0.0.1:24468 ssl verify none backup'), lambda: (seq(['/id']*2), stat())),
 'retry': (dict(), lambda: (seq(['/id']*2), stat())),
 'saddr': (dict(server='source 127.0.0.5'), lambda: (seq(['/id']*2), stat())),
 'sni': (dict(server='sni str(a.example) check-sni b', be='  http-reuse always'), lambda: (seq(['/id']*3), stat())),
 'pp2': (dict(server='send-proxy-v2'), lambda: (seq(['/id']*2), stat())),
}
def run(name, binary, sc):
    kw,fn=S[sc]
    srv=base_srv
    if sc=='srvidle': srv=srv.replace('timeout client 10s','timeout client 300ms')
    open('p-srv.cfg','w').write(srv)
    c=cli(**kw)
    if sc=='retry': c=c.replace('127.0.0.1:24461','127.0.0.1:24469')
    open('p-cli.cfg','w').write(c)
    o=subprocess.Popen(['python3',ORIGIN,'24462'])
    s=subprocess.Popen(['timeout','60',R+'/haproxy','-db','-f','p-srv.cfg'],stdout=open(f'p-srv-{name}.log','w'),stderr=subprocess.STDOUT)
    time.sleep(.3)
    p=subprocess.Popen(['timeout','60',binary,'-db','-f','p-cli.cfg'],stdout=open(f'p-cli-{name}.log','w'),stderr=subprocess.STDOUT)
    try:
        time.sleep(.4)
        r=fn()
        time.sleep(.1)
    except Exception as e: r=repr(e)
    finally:
        p.terminate(); s.terminate(); o.kill(); p.wait(); s.wait(); o.wait()
    import re
    flags=[]
    for l in open(f'p-cli-{name}.log'):
        m=re.search(r' be/\S+ [-0-9/+]+ (\d+) \d+ \S+ \S+ (\S{4}) [0-9/]+ \d+/\d+ ', l)
        if m: flags.append((m[1],m[2]))
        elif 'ALERT' in l or 'WARNING' in l and 'root' not in l: flags.append(l.strip()[:100])
    return r, flags
for sc in sys.argv[1:] or S:
    a=run('ref',R+'/haproxy',sc); b=run('ours',O,sc)
    if a!=b: print('DIFF',sc,'\n ref ',a,'\n ours',b, flush=True)
    else: print('same',sc,a[0], flush=True)
