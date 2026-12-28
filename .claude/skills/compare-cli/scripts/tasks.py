#!/usr/bin/env python3
"""tasks.py HAPROXY [NAME...]: `Tasks` and `Run_queue` of `show info`, for one configuration or one sort of
held connections per line. Run it for the reference and for ours and compare the outputs:

    side.py DIR r='tasks.py REF' o='tasks.py OURS'

Needs root for `unshare -n` (each run gets a network of its own, so both can run at once). Takes a minute.
Connections which the server refuses (`ring-srv`, `logbe`) go by time: repeat before believing a difference."""
import fcntl, os, shutil, signal, socket, ssl, struct, subprocess, sys, tempfile, threading, time

if os.environ.get('TASKS_NS') != '1':
    os.environ['TASKS_NS'] = '1'
    os.execvp('unshare', ['unshare', '-n', sys.executable] + sys.argv)
# The new network's loopback is down.
with socket.socket() as s:
    fcntl.ioctl(s, 0x8914, struct.pack('16sH14x', b'lo', 0x49))  # SIOCSIFFLAGS: up, loopback, running

HA = os.path.abspath(sys.argv[1])
REF = os.environ.get('UPSTREAM', '/home/user/upstream/ref') + '/haproxy'
TMP = tempfile.mkdtemp(prefix='/tmp/x.tasks.')


def write(name, text):
    open(os.path.join(TMP, name), 'w').write(text)


subprocess.run('openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=a.test -keyout k.pem -out c.pem '
               '&& cat c.pem k.pem > s.pem', shell=True, cwd=TMP, check=True, capture_output=True)
write('t.lua', 'core.register_task(function() while true do core.sleep(100) end end)\n'
               'core.register_task(function() core.sleep(100) end)\n')
write('sock.lua', 'core.register_task(function() local s = core.tcp() s:connect("127.0.0.1", 18202) core.sleep(100) end)\n')
write('sock-gone.lua', 'core.register_task(function() local s = core.tcp() s:connect("127.0.0.1", 18202) s:close() core.sleep(100) end)\n')
write('hc.lua', 'core.register_task(function() core.httpclient():get{url="http://127.0.0.1:18202/", timeout=20000} end)\n')
write('done.lua', 'core.register_task(function() end)\n')
write('spoe.cfg', '[x]\nspoe-agent a\n messages m\n use-backend agents\n timeout hello 1s\n timeout idle 1s\n'
                  ' timeout processing 1s\nspoe-message m\n args src\n event on-client-session\n')


def cli(path, command):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(3)
    s.connect(path)
    s.sendall((command + '\n').encode())
    out = b''
    while part := s.recv(65536):
        out += part
    return out.decode('latin1')


base='nbthread 1'
C={
 'empty':('',base),
 'empty4':('', 'nbthread 4'),
 'nosock':('',base),
 'fe':('frontend f\n bind 127.0.0.1:18101\n',base),
 'fe3':('frontend f\n bind 127.0.0.1:18101\n bind 127.0.0.1:18102\n bind 127.0.0.1:18103\n',base),
 'listen':('listen l\n bind 127.0.0.1:18101\n server a 127.0.0.1:1\n',base),
 'be':('backend b\n server a 127.0.0.1:1\n',base),
 'be-table':('backend b\n stick-table type ip size 10 expire 1m\n',base),
 'be-check':('backend b\n server a 127.0.0.1:1 check\n server c 127.0.0.1:1 check\n',base),
 'be-agent':('backend b\n server a 127.0.0.1:1 agent-check agent-port 2\n',base),
 'be-both':('backend b\n server a 127.0.0.1:1 check agent-check agent-port 2\n',base),
 'be-disabled':('backend b\n server a 127.0.0.1:1 check disabled\n',base),
 'be-slow':('backend b\n server a 127.0.0.1:1 slowstart 10s\n',base),
 'peers-local':('peers p\n peer P 127.0.0.1:18111\n',base+'\n localpeer P'),
 'peers2':('peers p\n peer P 127.0.0.1:18111\n peer Q 127.0.0.1:18112\nbackend b\n stick-table type ip size 10 peers p\n',base+'\n localpeer P'),
 'resolv':('resolvers r\n nameserver a 127.0.0.1:53\n nameserver b 127.0.0.2:53\n',base),
 'resolv-tcp':('resolvers r\n nameserver a tcp@127.0.0.1:53\n',base),
 'resolv-srv':('resolvers r\n nameserver a 127.0.0.1:53\nbackend b\n server-template s 3 _h._tcp.x.test resolvers r init-addr none\n',base),
 'ring-srv':('ring r\n format rfc5424\n size 4096\n server a 127.0.0.1:1\n server c 127.0.0.1:1\n',base),
 'ring':('ring r\n size 4096\n',base),
 'logfwd':('log-forward lf\n bind 127.0.0.1:18121\n dgram-bind 127.0.0.1:18122\n',base),
 'mailers':('mailers m\n mailer a 127.0.0.1:25\n',base),
 'cache':('cache c\n total-max-size 4\n',base),
 'userlist':('userlist u\n user a insecure-password b\n',base),
 'two-be-fe':('frontend f1\n bind 127.0.0.1:18101\nfrontend f2\n bind 127.0.0.1:18102\nbackend b1\nbackend b2\nbackend b3\n',base),
}
X={
 'disabled-fe':('frontend f\n bind 127.0.0.1:18101\n disabled\n',base),
 'disabled-be':('backend b\n disabled\n server a 127.0.0.1:1 check\n',base),
 'no-resolv':('resolvers default\n',base),
 'lua-task':('',base+'\n lua-load @T@/t.lua'),
 'lua-done':('',base+'\n lua-load @T@/done.lua'),
 'lua-pt':('',base+'\n lua-load-per-thread @T@/t.lua'),
 'lua-pt4':('', 'nbthread 4\n lua-load-per-thread @T@/t.lua'),
 'ssl':('frontend f\n bind 127.0.0.1:18101 ssl crt @T@/s.pem\n',base),
 'quic':('frontend f\n bind quic4@127.0.0.1:18102 ssl crt @T@/s.pem\n',base+'\n tune.listener.default-shards by-thread'),
 'extcheck':('backend b\n option external-check\n external-check command /bin/true\n server a 127.0.0.1:1 check\n',base+'\n external-check\n insecure-fork-wanted'),
 'emailalert':('mailers m\n mailer a 127.0.0.1:25\nbackend b\n email-alert mailers m\n email-alert from a@b\n email-alert to c@d\n server a 127.0.0.1:1 check\n',base),
 'statsfile':('',base+'\n stats-file @D@/sf'),
 'shmstats':('frontend f\n bind 127.0.0.1:18101\n guid x\n',base+'\n expose-experimental-directives\n shm-stats-file @D@/shm'),
 'spoe':('frontend f\n bind 127.0.0.1:18101\n filter spoe engine x config @T@/spoe.cfg\nbackend agents\n mode spop\n server a 127.0.0.1:1\n',base),
 'stats-uri':('listen s\n bind 127.0.0.1:18101\n stats uri /\n',base),
 'track':('backend b\n server a 127.0.0.1:1 check\n server c 127.0.0.1:1 track a\n',base),
 'tables-sc':('backend b\n stick-table type ip size 10 expire 1m store gpc0\n stick on src\n server a 127.0.0.1:1\n',base),
 'many':('frontend f\n bind 127.0.0.1:18101\n'+''.join(f'backend b{i}\n server a 127.0.0.1:1 check\n server c 127.0.0.1:1 check\n' for i in range(20)),base),
 'maxconn':('frontend f\n bind 127.0.0.1:18101\n',base+'\n maxconn 100'),
 'log':('frontend f\n bind 127.0.0.1:18101\n log global\n',base+'\n log 127.0.0.1:514 local0'),
 'acme':('acme x\n directory http://127.0.0.1:1/d\n contact a@b.c\n challenge http-01\ncrt-store\n load crt @T@/s.pem\nfrontend f\n bind 127.0.0.1:18101 ssl crt @T@/s.pem\n',base+'\n expose-experimental-directives'),
 'ocsp':('crt-store\n load crt @T@/s.pem ocsp-update on\nfrontend f\n bind 127.0.0.1:18101 ssl crt @T@/s.pem\n',base),
 'grace':('',base+'\n grace 1s'),
}
C.update(X)

Y={
 'logbe':('backend lb\n mode log\n server a 127.0.0.1:1\n server c 127.0.0.1:1\n',base),
 'log-tcp':('frontend f\n bind 127.0.0.1:18101\n log tcp@127.0.0.1:1 local0\n',base),
 'peers-nolocal':('peers p\n peer Q 127.0.0.1:18112\n',base+'\n localpeer P'),
 'peers-table':('peers p\n peer P 127.0.0.1:18111\n table t type ip size 10\n',base+'\n localpeer P'),
 'peers-two':('peers p\n peer P 127.0.0.1:18111\npeers q\n peer P 127.0.0.1:18113\n',base+'\n localpeer P'),
}
C.update(Y)

C = {k: (b.replace('@T@', TMP), g.replace('@T@', TMP)) for k, (b, g) in C.items()}


def server(port,mode):
    l=socket.socket(); l.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); l.bind(('127.0.0.1',port)); l.listen(50)
    keep=[]
    def serve(c):
        try:
            while True:
                d=c.recv(4096)
                if not d: break
                if mode=='ok': c.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok')
        except Exception: pass
    def acc():
        while True:
            try: c,_=l.accept()
            except Exception: return
            keep.append(c); threading.Thread(target=serve,args=(c,),daemon=True).start()
    threading.Thread(target=acc,daemon=True).start()
    return l,keep
def client(port=18201,data=b'',tls=False,alpn=None):
    c=socket.create_connection(('127.0.0.1',port)); c.settimeout(2)
    if tls:
        x=ssl.create_default_context(); x.check_hostname=False; x.verify_mode=0
        if alpn: x.set_alpn_protocols([alpn])
        c=x.wrap_socket(c)
    if data: c.sendall(data)
    return c
GET=b'GET / HTTP/1.1\r\nHost: a\r\n\r\n'
H2=b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'+b'\0\0\0\4\0\0\0\0\0'
def h2headers(sid,end=True):
    hp=b'\x82\x86\x84\x01\x01a'
    return len(hp).to_bytes(3,'big')+bytes([1,4|(1 if end else 0)])+sid.to_bytes(4,'big')+hp
def scen(name,glob,body,traffic,servers=(),wait=0.5):
    srv=[server(*s) for s in servers]
    d=tempfile.mkdtemp(prefix=TMP + '/r.')
    open(d+'/c','w').write(f"global\n stats socket unix@{d}/s level admin\n nbthread 1\n{glob}\ndefaults\n mode http\n timeout client 30s\n timeout server 30s\n timeout connect 30s\n{body}\n")
    p=subprocess.Popen([HA,'-db','-f',d+'/c'],stdout=subprocess.DEVNULL,stderr=open(d+'/err','w'),cwd=d)
    time.sleep(0.4)
    held=[]
    try:
        held=traffic(d) or []
        time.sleep(wait)
        out=cli(d+'/s','show info')
        if os.environ.get('SESS'): print(cli(d+'/s','show sess')+cli(d+'/s','show fd'))
    except Exception as e: out=repr(e)+open(d+'/err').read()
    p.kill(); p.wait(); shutil.rmtree(d)
    for l,k in srv:
        l.shutdown(socket.SHUT_RDWR); l.close()
        for c in k:
            try: c.close()
            except Exception: pass
    for h in held:
        try: h.close()
        except Exception: pass
    info=dict(l.split(': ',1) for l in out.splitlines() if ': ' in l)
    print(name, info.get('Tasks',out), info.get('Run_queue'), flush=True)
B='listen l\n bind 127.0.0.1:18201\n server a 127.0.0.1:18202\n'
T='frontend f\n mode tcp\n bind 127.0.0.1:18201\n default_backend b\nbackend b\n mode tcp\n server a 127.0.0.1:18202\n'
S='frontend f\n bind 127.0.0.1:18201 ssl crt @T@/s.pem alpn h2,http/1.1\n default_backend b\nbackend b\n server a 127.0.0.1:18202\n'
H='frontend f\n bind 127.0.0.1:18201 proto h2\n default_backend b\nbackend b\n server a 127.0.0.1:18202\n'
def n_clients(n,**kw): return lambda d:[client(**kw) for i in range(n)]
ok=((18202,'ok'),); silent=((18202,'no'),)
def seq(*fs):
    def f(d):
        out=[]
        for x in fs: out+=x(d); time.sleep(0.2)
        return out
    return f
def after_close(f):
    def g(d):
        for c in f(d): c.close()
        return []
    return g
def seqwait(n):
    def f(d):
        out=[]
        for i in range(n):
            c=client(data=GET); c.recv(4096); out.append(c); time.sleep(0.02)
        return out
    return f
def command(*lines):
    def f(d):
        for line in lines: cli(d+'/s', line)
        return []
    return f
def cli_wait(line):
    def f(d):
        s=cli_hold(d,(line+'\n').encode()); return [s]
    return f
# A QUIC client is the reference itself, which soft-stops and so says close.
def quic_client(close):
    def f(d):
        open(d+'/q','w').write("global\n expose-experimental-directives\ndefaults\n mode http\n timeout client 30s\n timeout server 30s\n timeout connect 5s\n"
            "listen c\n bind 127.0.0.1:18201\n server a quic4@127.0.0.1:18102 ssl verify none alpn h3\n")
        c=subprocess.Popen([REF,'-db','-f',d+'/q'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        time.sleep(0.4); h=client(data=GET); h.recv(4096)
        if close:
            h.close(); c.send_signal(signal.SIGUSR1); c.wait(5)
        return [h, type('P',(),{'close':lambda self:(c.kill(),c.wait())})()]
    return f
sc={
 'h1-seq':('',B,seqwait(10),ok),
 'h1-seq-closed':('',B+' http-reuse always\n',after_close(seqwait(10)),ok),
 'fe-service':('',B.replace(' server a',' http-request use-service prometheus-exporter\n server a'),n_clients(3,data=b'GET /'),ok),
 'lua':(' lua-load @T@/t.lua',B,n_clients(3,data=GET),silent),
 'check-hang':('',B.replace('18202\n','18202 check inter 30s\n option httpchk\n'),lambda d:[],silent),
 'check-tcp':('',B.replace('18202\n','18202 check inter 30s\n option tcp-check\n tcp-check expect string x\n'),lambda d:[],silent),
 'check-mysql':('',B.replace('18202\n','18202 check inter 30s\n option mysql-check\n'),lambda d:[],silent),
 'check-spop':('',B.replace('18202\n','18202 check inter 30s\n option spop-check\n mode spop\n').replace('listen l\n','listen l\n mode spop\n'),lambda d:[],silent),
 'check-h2':('',B.replace('18202\n','18202 check inter 30s proto h2\n option httpchk\n'),lambda d:[],silent),
 'check-fcgi':('','backend b\n option httpchk\n use-fcgi-app x\n server a 127.0.0.1:18202 check inter 30s proto fcgi\nfcgi-app x\n docroot /\n',lambda d:[],silent),
 'check-pass':('',B.replace('18202\n','18202 check inter 30s\n option httpchk\n option http-server-close\n http-reuse never\n'),lambda d:[],silent),
 'agent-hang':('',B.replace('18202\n','18202 agent-check agent-port 18202 agent-inter 30s\n'),lambda d:[],silent),
 'check-reuse':('',B.replace('18202\n','18202 check inter 200ms check-reuse-pool\n option httpchk\n'),n_clients(1,data=GET),ok),
 'check-kept':('',B.replace('18202\n','18202 check inter 30s\n option httpchk\n http-check send hdr connection keep-alive\n'),lambda d:[],silent),
 'spoe':('','frontend f\n bind 127.0.0.1:18201\n filter spoe engine x config @T@/spoe.cfg\n default_backend b\nbackend b\n server a 127.0.0.1:18202\nbackend agents\n mode spop\n server a 127.0.0.1:18203\n',n_clients(5,data=GET),((18202,'ok'),(18203,'no'))),
 'fcgi':('','listen l\n bind 127.0.0.1:18201\n use-fcgi-app x\n server a 127.0.0.1:18202 proto fcgi\nfcgi-app x\n docroot /\n',n_clients(5,data=GET),silent),
 'h2be':('','listen l\n bind 127.0.0.1:18201\n server a 127.0.0.1:18202 proto h2\n',n_clients(5,data=GET),silent),
 'cache':('','listen l\n bind 127.0.0.1:18201\n stats uri /st\n server a 127.0.0.1:18202\n',n_clients(5,data=b'GET /st HTTP/1.1\r\nHost: a\r\n\r\n'),ok),
 'logfwd-conn':('','log-forward lf\n bind 127.0.0.1:18201\n',n_clients(5,data=b'<13>abc'),()),
 'peers-conn':(' localpeer P','peers p\n peer P 127.0.0.1:18201\n peer Q 127.0.0.1:18209\n',n_clients(5,data=b'HAProxyS 2.1\n'),()),

 'idle0':('',B,lambda d:[],()),
 'h1-silent':('',B,n_clients(10),ok),
 'h1-partial':('',B,n_clients(10,data=b'GET / HT'),ok),
 'h1-wait-srv':('',B,n_clients(10,data=GET),silent),
 'h1-wait-never':('',B+' http-reuse never\n',n_clients(10,data=GET),silent),
 'h1-kept':('',B,seq(n_clients(10,data=GET)),ok),
 'h1-kept-reuse-never':('',B+' http-reuse never\n',seq(n_clients(10,data=GET)),ok),
 'h1-closed':('',B,after_close(n_clients(10,data=GET)),ok),
 'h1-pool':('',B+' http-reuse always\n',after_close(seq(n_clients(10,data=GET))),ok),
 'tcp-silent':('',T,n_clients(10),silent),
 'tcp-data':('',T,n_clients(10,data=b'x'),silent),
 'tcp-noconnect':('',T,n_clients(10,data=b'x'),()),
 'tls-nohs':('',S,n_clients(10),ok),
 'tls-idle':('',S,n_clients(10,tls=True),ok),
 'tls-kept':('',S,n_clients(10,tls=True,data=GET),ok),
 'h2-preface':('',H,n_clients(10,data=H2),ok),
 'h2-nothing':('',H,n_clients(10),ok),
 'h2-open':('',H,n_clients(10,data=H2+h2headers(1,False)),ok),
 'h2-wait':('',H,n_clients(5,data=H2+h2headers(1)+h2headers(3)+h2headers(5)),silent),
 'h2-done':('',H,n_clients(5,data=H2+h2headers(1)+h2headers(3)),ok),
 'h2-notimeout':('',H.replace('proto h2','proto h2') , n_clients(5,data=H2),ok),
 'cli-idle':('',B,lambda d:[cli_hold(d) for i in range(5)],()),
 'cli-half':('',B,lambda d:[cli_hold(d,b'show') for i in range(5)],()),
 'lua-socket':(' lua-load @T@/sock.lua',B,lambda d:[],silent),
 'lua-socket-closed':(' lua-load @T@/sock-gone.lua',B,lambda d:[],silent),
 'httpclient-lua':(' lua-load @T@/hc.lua',B,lambda d:[],silent),
 'httpclient-cli':(' expose-experimental-directives',B,cli_wait('expert-mode on; httpclient GET http://127.0.0.1:18202/'),silent),
 'add-server':('',B,command('add server l/x 127.0.0.1:18202'),silent),
 'add-server-check':('',B,command('add server l/x 127.0.0.1:18202 check agent-check agent-port 18202'),silent),
 'add-server-slow':('',B,command('add server l/x 127.0.0.1:18202 slowstart 10s'),silent),
 'add-del-server':('',B,command('add server l/x 127.0.0.1:18202 check','del server l/x'),silent),
 'add-backend':('','defaults d\n mode http\n'+B,command('experimental-mode on; add backend nb from d'),silent),
 'add-del-backend':('','defaults d\n mode http\n'+B,command('experimental-mode on; add backend nb from d','experimental-mode on; del backend nb'),silent),
 'quic-open':(' expose-experimental-directives','frontend f\n bind quic4@127.0.0.1:18102 ssl crt @T@/s.pem alpn h3\n http-request return status 200\n',quic_client(False),()),
 'quic-closed':(' expose-experimental-directives','frontend f\n bind quic4@127.0.0.1:18102 ssl crt @T@/s.pem alpn h3\n http-request return status 200\n',quic_client(True),()),
}
def cli_hold(d,data=b''):
    s=socket.socket(socket.AF_UNIX); s.connect(d+'/s'); s.sendall(data); return s
sc = {k: (g.replace('@T@', TMP), b.replace('@T@', TMP), t, s) for k, (g, b, t, s) in sc.items()}


def show(name, out):
    info = dict(line.split(': ', 1) for line in out.splitlines() if ': ' in line)
    print(name, info.get('Tasks', out), info.get('Run_queue'), flush=True)


def static(name):
    body, glob = C[name]
    d = tempfile.mkdtemp(prefix=TMP + '/r.')
    cfg = (f'global\n stats socket unix@{d}/s level admin\n{glob}\ndefaults\n mode http\n timeout client 30s\n'
           f' timeout server 30s\n timeout connect 30s\n{body}\n')
    open(d + '/c', 'w').write(cfg.replace('@D@', d))
    p = subprocess.Popen([HA, '-db', '-f', d + '/c'], stdout=subprocess.DEVNULL, stderr=open(d + '/err', 'w'), cwd=d)
    time.sleep(0.6)
    try:
        out = cli(d + '/s', 'show info')
    except Exception as e:
        out = repr(e) + open(d + '/err').read()
    p.kill()
    p.wait()
    shutil.rmtree(d)
    show(name, out)


try:
    for name in sys.argv[2:] or list(C) + list(sc):
        if name in C:
            static(name)
        else:
            glob, body, traffic, servers = sc[name]
            scen(name, glob, body, traffic, servers)
finally:
    shutil.rmtree(TMP, ignore_errors=True)
