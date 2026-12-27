#!/usr/bin/env python3
"""Runs master-worker scenarios (failing reloads, dying workers, signals, sd_notify, daemon) with two binaries
and diffs what the master CLI answers and what the processes print.

  scenarios.py OLD NEW [NAME...]

Ports 18441 and 18442 must be free. Every process it starts is its own child or that child's daemon.
"""
import difflib
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

SCENARIOS = {
    'bad-proxy-section': '''
cfg(); start()
open('a.cfg','a').write('\\nfrontend bad\\n    bind 127.0.0.1:18442\\n    nonsense\\n')
show('reload'); alive(); show('show proc'); show('@1 show info 1')
cfg(); show('reload'); show('show proc')
''',
    'port-taken': '''
cfg(); start()
blocker=socket.socket(); blocker.bind(('127.0.0.1',18442)); blocker.listen()
cfg(p='\\nfrontend two\\n    bind 127.0.0.1:18442\\n'); show('reload'); alive(); show('show proc')
os.kill(p.pid,signal.SIGUSR2); time.sleep(3.5); show('show proc')
''',
    'worker-killed': '''
cfg(); start(); w=workers()[0]; os.kill(w,signal.SIGKILL); time.sleep(0.7); alive()
''',
    'no-exit-on-failure': '''
cfg('    master-worker no-exit-on-failure'); start(); w=workers()[0]; os.kill(w,signal.SIGKILL); time.sleep(0.7); alive(); show('show proc'); show('reload'); show('show proc')
''',
    'bad-global-section': '''
cfg(); start()
open('a.cfg','w').write('global\\n    nonsense\\n')
show('reload'); time.sleep(0.5); alive(); show('show proc'); show('show env')
cfg(); show('reload'); show('show proc')
''',
    'file-removed': '''
cfg(); start()
os.rename('a.cfg','b.cfg'); show('reload'); time.sleep(0.5); alive(); show('show proc'); show('@1 show info 2')
os.rename('b.cfg','a.cfg'); show('reload'); show('show proc')
''',
    'systemd-notify': '''
notify(); cfg(); start(['-Ws','-S','unix@master.sock']); show('reload')
open('a.cfg','a').write('\\nfrontend bad\\n    nonsense\\n'); show('reload'); os.kill(p.pid,signal.SIGTERM); time.sleep(0.7); alive()
''',
    'max-reloads': '''
cfg('    mworker-max-reloads 1'); start()
c=socket.create_connection(('127.0.0.1',18441)); c.sendall(b'GET / HT')
show('reload'); show('show proc'); show('reload'); show('show proc'); show('reload'); time.sleep(0.5); show('show proc')
''',
    # A command line which is nothing but a payload pattern: the master refuses it at once, the connection still open.
    'master-payload-refused': '''
cfg(); start()
for lines in ['<<\\n', 'prompt i\\n<<\\n']:
    c=socket.socket(socket.AF_UNIX); c.settimeout(2); c.connect('master.sock'); c.sendall(lines.encode()); r=b''
    try:
        while d := c.recv(4096): r+=d
    except OSError as e: r+=repr(e).encode()
    print(r); c.close()
''',
    # What `@@ ` brings to the master's own commands, the prefixes as `help` lists them among it.
    'master-prefix-words': '''
cfg(); start()
for line in ['@@ @master', '@@ @!<pid>']: show(line)
''',
    # Every refusal the master's own reading of a command has, at each level.
    'master-refusals': '''
cfg(); start(['-W','-S','unix@master.sock','-S','unix@user.sock,level,user'])
# The client does not close: whether its end came with the line decides whether a refusal is followed by one.
def ask(line, path='master.sock'):
    s=socket.socket(socket.AF_UNIX); s.settimeout(1); s.connect(path); s.sendall(line.encode()+b'\\n'); r=b''
    try:
        while d := s.recv(4096): r+=d
    except OSError: pass
    print(repr(line), r.decode()); s.close()
# The list a reload passes on, and the socket a worker shares with the master.
show('@1 show cli sockets'); show('reload')
print([e for e in open('/proc/%d/environ'%p.pid,'rb').read().split(b'\\0') if e.startswith(b'HAPROXY_PROCESSES=')])
for line in ['@9 show info', '@@9', '@@!1 help', 'prompt x', 'set severity-output foo', 'set severity-output', '@nothing']: ask(line)
for line in ['operator', 'expert-mode on', 'experimental-mode on', 'mcli-debug-mode on', 'user']: ask(line, 'user.sock')
''',
    # A reload which fails before any worker is made sends the master to go on by itself (recovery mode).
    # Both end there, because the CLI socket cannot be bound again.
    'recovery-no-socket': '''
os.mkdir('d'); cfg(); start(['-W','-S','unix@master.sock','-S','unix@d/s.sock'])
cfg(g='master-worker nonsense'); os.rename('d','e'); show('reload'); time.sleep(0.5); alive()
''',
    'recovery-unreadable': '''
os.chmod('.',0o777); os.mkdir('d'); os.chmod('d',0o777); cfg(); os.chmod('a.cfg',0o644)
H0,H=H,'setpriv'
start(['--reuid=65534','--regid=65534','--clear-groups',H0,'-W','-S','unix@master.sock','-S','unix@d/s.sock'])
os.chmod('a.cfg',0); os.rename('d','e'); show('reload'); time.sleep(0.5); alive()
''',
    'first-start-bad': '''
cfg(p='\\nfrontend bad\\n    nonsense\\n'); start(); alive()
''',
    'first-start-port-taken': '''
blocker=socket.socket(); blocker.bind(('127.0.0.1',18441)); blocker.listen(); cfg(); start(); time.sleep(1.5); alive()
''',
    # What the master runs of a worker's commands. C forwards each command of a line on its own, and
    # puts `set severity-output` before `mcli-debug-mode on`, where the master does not know it yet.
    'mcli-debug-mode': '''
cfg(); start(['-W','-S','unix@master.sock','-S','unix@user.sock,level,user'])
for line in ['help','help show','nothing','show backend','show stat','show map','show table x','add backend x from y','wait 10','set severity-output number','show ssl cert','get var proc.x','_getsocks','debug dev hex 0x1 4','set map x y z']:
    show('mcli-debug-mode on; '+line)
for line in ['help','expert-mode on; mcli-debug-mode on; help debug','experimental-mode on; mcli-debug-mode on; set var proc.x str(a); get var proc.x','set severity-output number; mcli-debug-mode on; nothing','user; mcli-debug-mode on']:
    show(line)
''',
    'sigusr1': '''
cfg(); start(); os.kill(p.pid,signal.SIGUSR1); time.sleep(0.7); alive()
''',
    'stop-with-old-worker': '''
cfg(); start()
c=socket.create_connection(('127.0.0.1',18441)); c.sendall(b'GET / HT')
show('reload'); os.kill(p.pid,signal.SIGUSR1); time.sleep(0.5); alive(); os.kill(p.pid,signal.SIGTERM); time.sleep(0.5); alive()
''',
    'hard-reload-pause-resume': '''
cfg(); start()
show('hard-reload'); show('show proc'); os.kill(p.pid,signal.SIGTTOU); time.sleep(0.3)
try: socket.create_connection(('127.0.0.1',18441),timeout=1); print('connected')
except Exception as e: print(type(e).__name__)
show('show proc'); os.kill(p.pid,signal.SIGTTIN); time.sleep(0.3); socket.create_connection(('127.0.0.1',18441),timeout=1); print('connected'); os.kill(p.pid,signal.SIGQUIT); os.kill(p.pid,signal.SIGHUP); time.sleep(0.3)
''',
    'master-killed': '''
cfg(); start(); w=workers()[0]; p.kill(); time.sleep(0.7); print('worker alive', os.path.exists('/proc/%d/stat'%w) and open('/proc/%d/stat'%w).read().split()[2]!='Z')
''',
    'daemon': '''
cfg(); start(['-D','-W','-S','unix@master.sock']); time.sleep(0.3)
print('launcher',p.poll()); m=int(open('pid').read()); show('show proc'); 
print('master is pidfile', 'master' in cmd('show proc\\n') and str(m) in cmd('show proc\\n'))
def fds(pid): return sorted(os.readlink('/proc/%d/fd/%d'%(pid,f)).split(':')[0] if os.readlink('/proc/%d/fd/%d'%(pid,f)).startswith(('socket','pipe','anon')) else os.readlink('/proc/%d/fd/%d'%(pid,f)) for f in (0,1,2))
print('master',fds(m),'worker',fds(workers()[0]))
show('reload'); time.sleep(0.5); print('master',fds(m),'worker',fds(workers()[0])); print(int(open('pid').read())==m)
os.kill(m,signal.SIGTERM); time.sleep(0.7); print('gone', not os.path.exists('/proc/%d/fd/0'%m))
''',
}

# What differs between any two runs.
NOISE = re.compile(r"Tasks|PoolAlloc|PoolUsed|Start_time|BootTime|_id:|MASTER_ID|^Pid:|Run_queue|Uptime")


def run_one(binary, name):
    """One scenario with `binary`, in a process and directory of its own."""
    env = {"PATH": "/usr/bin:/bin"}
    os.chdir(tempfile.mkdtemp(prefix="mwf"))
    scope = dict(globals(), H=binary, env=env)
    exec(PRELUDE, scope)
    try:
        exec(SCENARIOS[name], scope)
    finally:
        exec(EPILOGUE, scope)
        shutil.rmtree(os.getcwd())


PRELUDE = r"""
BASE='''global
    nbthread 1
    stats socket unix@stats.sock level admin expose-fd listeners
%s
defaults
    mode http
    timeout connect 5s
    timeout client 20s
    timeout server 5s

frontend fe
    bind 127.0.0.1:18441
    http-request return status 200
%s'''
def cfg(g='',p=''):
    open('a.cfg','w').write(BASE%(g,p))
ns=None
def notify():
    global ns
    ns=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM); ns.bind('n.sock'); env['NOTIFY_SOCKET']=os.getcwd()+'/n.sock'
    def rd():
        while True:
            d=ns.recv(4096).decode()
            d=re.sub(r'MAINPID=\d+','MAINPID=N',re.sub(r'MONOTONIC_USEC=\d+','MONOTONIC_USEC=N',d))
            print('NOTIFY %r'%d,flush=True)
    threading.Thread(target=rd,daemon=True).start()
def cmd(c,t=8):
    try:
        s=socket.socket(socket.AF_UNIX); s.settimeout(t); s.connect('master.sock'); s.sendall(c.encode()); s.shutdown(1)
        r=b''
        while True:
            d=s.recv(65536)
            if not d: break
            r+=d
        s.close(); return r.decode()
    except Exception as e: return '<%r>'%e
def workers():
    return [int(l.split()[0]) for l in cmd('show proc\n').split('\n') if ' worker ' in l and l[:1].isdigit()]
def show(c):
    print('=== %r'%c); print(cmd(c+'\n'))
p=None
def start(args=['-W','-S','unix@master.sock']):
    global p
    p=subprocess.Popen([H]+args+['-f','a.cfg','-p','pid'],env=env,stdout=open('out','w'),stderr=open('err','w'))
    time.sleep(0.7)
def alive(): print('master',p.poll())
"""

EPILOGUE = r'''
if p and p.poll() is None:
    p.terminate()
    try:
        p.wait(8)
    except subprocess.TimeoutExpired:
        p.kill()
time.sleep(0.2)
if p:
    print('exit', p.returncode)
for f in ['out', 'err']:
    print('---', f)
    print(open(f).read() if os.path.exists(f) else '')
'''


def normal(binary, text):
    pids = {}
    text = re.sub(r"\[\w+\.main\(\)\]", "[HAPROXY.main()]", text.replace(binary, "HAPROXY"))
    text = text.replace("reload %s." % os.path.basename(binary), "reload HAPROXY.")
    text = re.sub(r"/tmp/mwf\w+", "DIR", text)
    text = re.sub(r"\d+d\d\dh\d\dm\d\ds", "UP", text)
    text = re.sub(r"(sockpair@|;fd=|;cfd=|;pid=|;timestamp=)\d+", r"\1N", text)
    number = lambda m: "P%d" % pids.setdefault(m.group(0), len(pids))
    text = re.sub(r"(?<=\()\d+(?=\))|(?m:^\d+(?= +(master|worker)))", number, text)
    text = re.sub(r"(?m)^(P\d+) +", r"\1 ", text)
    text = re.sub(r"Former worker \(P\d+\)", "Former worker (Px)", text)
    # Worked out from the descriptors each process holds.
    text = re.sub(r"global.maxconn to \d+", "global.maxconn to N", text)
    return by_writer([line for line in text.splitlines() if not NOISE.search(line)])


def by_writer(lines):
    """Master and workers share one output, so each run of messages is told apart by who wrote them: the order of one
    process is kept, and the deaths of two workers are heard of in either order."""
    out, run = [], []

    def flush():
        run.sort(key=lambda m: int(m[1]))
        block = [m.string for m in run]
        for i in range(1, len(block)):
            j = i
            while j and "Former worker" in block[j] and "Former worker" in block[j - 1] and block[j] < block[j - 1]:
                block[j], block[j - 1] = block[j - 1], block[j]
                j -= 1
        out.extend(block)
        run.clear()

    for line in lines:
        message = re.match(r"\[[A-Z]+\] +\(P(\d+)\)", line)
        if message:
            run.append(message)
        else:
            flush()
            out.append(line)
    flush()
    return out


def main():
    if sys.argv[1] == "--one":
        return run_one(sys.argv[2], sys.argv[3])
    old, new = (os.path.abspath(b) for b in sys.argv[1:3])
    differ = []
    for name in sys.argv[3:] or SCENARIOS:
        results = []
        for binary in (old, new):
            run = subprocess.run([sys.executable, __file__, "--one", binary, name], capture_output=True,
                                 text=True, timeout=90)
            results.append(normal(binary, run.stdout + run.stderr))
        diff = list(difflib.unified_diff(*results, "old", "new", lineterm=""))
        print("######## %s: %s" % (name, "DIFFERS" if diff else "same"), flush=True)
        print("\n".join(diff[:60]))
        differ += [name] if diff else []
    print("differ:", differ)


main()
