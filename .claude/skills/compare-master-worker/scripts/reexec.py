#!/usr/bin/env python3
"""Master-worker when a global section takes `HAPROXY_MWORKER_REEXEC` away (`unsetenv`, `resetenv`), with `quiet` and `daemon`
added or dropped on a reload: `show proc`, reloads, failing ones, SIGUSR2, processes left, the standard descriptors and logs.

    reexec.py <reference haproxy> <ours> [CASE...]     # --list: the cases; about three minutes

Sockets are unix ones in a directory per case. Every process left is killed by that directory's name in its command line."""
import difflib, os, re, shutil, signal, socket, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor

H = os.path.abspath(sys.argv[1]) if sys.argv[1] != '--list' else ''
VARS = {'none': '', 'unset': ' unsetenv HAPROXY_MWORKER_REEXEC', 'reset': ' resetenv PATH',
        'quiet': ' quiet\n unsetenv HAPROXY_MWORKER_REEXEC', 'quietkeep': ' quiet'}

def cfg(d, g='', p=''):
    open(f'{d}/a.cfg', 'w').write(f'''global
 log stdout format raw daemon
 stats socket unix@{d}/cli level admin
{g}
defaults
 mode http
 log global
 option httplog
 timeout client 5s
 timeout server 5s
 timeout connect 5s
frontend f
 bind unix@{d}/h
 log-format "REQ %HM"
 http-request return status 200
{p}
''')

def ask(path, line, t=3):
    s = socket.socket(socket.AF_UNIX); s.settimeout(t); out = b''
    try:
        s.connect(path); s.sendall(line.encode() + b"\n")
        if not line.startswith("GET "): s.shutdown(1)
        while x := s.recv(65536): out += x
    except OSError as e:
        out += b'<%s>' % type(e).__name__.encode()
    finally: s.close()
    return out.decode(errors='replace')

def procs(d):
    out = []
    for p in os.listdir('/proc'):
        if not p.isdigit(): continue
        try:
            c = open(f'/proc/{p}/cmdline', 'rb').read()
            st = open(f'/proc/{p}/stat').read().rsplit(')', 1)[1].split()[0]
        except OSError: continue
        if d.encode() in c and b'reexec.py' not in c and st != 'Z': out.append(int(p))
    return sorted(out)

def fds(pid):
    r = []
    for f in (0, 1, 2):
        try: r.append(os.readlink(f'/proc/{pid}/fd/{f}').split(':')[0].replace(D, '@D@'))
        except OSError: r.append('-')
    return ','.join(os.path.basename(x) if x != '/dev/null' else 'null' for x in r)

def run(name):
    global D
    parts = name.split('/')
    var, mode, script = parts[0], parts[1], parts[2]
    D = d = tempfile.mkdtemp(prefix='el-', dir=os.environ.get('TMPDIR'))
    out = []; pids = {}
    def say(*a):
        t = ' '.join(str(x) for x in a)
        t = t.replace(d, '@D@').replace(H, 'HAPROXY')
        t = re.sub(r'\d+d\d\dh\d\dm\d\ds', 'UP', t)
        t = re.sub(r'\d\.\d+[-.][0-9a-zA-Z]+-[0-9a-f]{6}(-\d+)?', 'V', t)
        t = re.sub(r'\[haproxy\.main\(\)\]|\[HAPROXY\.main\(\)\]', '[H.main()]', t)
        num = lambda m: 'P%d' % pids.setdefault(m.group(0), len(pids))
        t = re.sub(r'(?<=\()\d+(?=\))|(?m:^\d+(?= +(master|worker)))|(?<=MAINPID=)\d+|(?<=Process )\d+', num, t)
        t = re.sub(r'(?m)^(P\d+) +', r'\1 ', t)
        t = re.sub(r'global.maxconn to \d+', 'global.maxconn to N', t)
        out.append(t)
    g = VARS[var]
    cfg(d, g)
    env = {'PATH': '/usr/bin:/bin'}
    ns = None
    args = [H, '-f', f'{d}/a.cfg', '-p', f'{d}/pid', '-S', f'unix@{d}/m']
    if mode == 'Ws':
        ns = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM); ns.bind(f'{d}/n'); ns.setblocking(False); env['NOTIFY_SOCKET'] = f'{d}/n'
        args.insert(1, '-Ws')
    else:
        args.insert(1, '-W')
    if mode == 'D': args.insert(1, '-D')
    if mode == 'Wq': args.insert(1, '-q')
    log = open(f'{d}/log', 'wb')
    p = subprocess.Popen(args, env=env, stdout=log, stderr=log, stdin=subprocess.DEVNULL)
    seen_log = [0]
    def master():
        if mode == 'D':
            try: return int(open(f'{d}/pid').read())
            except Exception: return 0
        return p.pid
    def state(tag, proc=True):
        time.sleep(0.5)
        ps = procs(d)
        say(f'-- {tag}: processes {len(ps)} ended={p.poll()}')
        m = master()
        if m in ps:
            say('master fds', fds(m), 'workers', sorted(fds(x) for x in ps if x != m))
        if proc:
            say(ask(f'{d}/m', 'show proc debug').rstrip())
        say('GET', ask(f'{d}/h', 'GET / HTTP/1.0\r\n\r', 2).split('\n')[0].strip())
        time.sleep(0.2)
        text = open(f'{d}/log', errors='replace').read()
        new = text[seen_log[0]:]; seen_log[0] = len(text)
        if new: say(f'-- log after {tag}\n' + new.rstrip())
        if ns:
            while True:
                try: x = ns.recv(4096).decode()
                except OSError: break
                say('NOTIFY ' + repr(re.sub(r'USEC=\d+', 'USEC=N', x)))
    try:
        for _ in range(60):
            if os.path.exists(f'{d}/m') and os.path.exists(f'{d}/cli'): break
            time.sleep(0.05)
        state('start')
        for step in script.split('+'):
            if step in ('reload', 'hard-reload'):
                say(f'== {step}\n' + ask(f'{d}/m', step).rstrip())
            elif step == 'hup':
                if master(): os.kill(master(), signal.SIGUSR2)
                say('== SIGUSR2'); time.sleep(1)
            elif step == 'status':
                say('== prompt', repr(ask(f'{d}/m', 'prompt;show proc').split('\n')[-1]))
            elif step == 'badworker':
                cfg(d, g, 'frontend x\n bind unix@/nonexistent/x\n')
            elif step == 'badsection':
                cfg(d, g, 'frontend x\n  nonsense\n')
            elif step == 'badglobal':
                cfg(d, g + '\n nonsense')
            elif step == 'badkept':
                cfg(d, ' nonsense')
            elif step == 'drop':
                cfg(d, '')
            elif step == 'add':
                cfg(d, ' unsetenv HAPROXY_MWORKER_REEXEC')
            elif step == 'addquiet':
                cfg(d, ' quiet')
            elif step == 'addquietunset':
                cfg(d, ' quiet\n unsetenv HAPROXY_MWORKER_REEXEC')
            elif step == 'adddaemon':
                cfg(d, ' daemon\n' + g)
            elif step == 'maxreloads':
                cfg(d, g + '\n mworker-max-reloads 1')
            elif step == 'hold':
                c = socket.socket(socket.AF_UNIX); c.connect(f'{d}/h'); c.sendall(b'GET / HT'); say('== held'); globals().setdefault('held', []).append(c)
            elif step == 'env':
                say(sorted(l for l in ask(f'{d}/m', '@1 show env').split('\n') if 'MWORKER' in l), sorted(l for l in ask(f'{d}/m', 'show env').split('\n') if 'MWORKER' in l))
            elif step == 'killworker':
                m = master()
                w = [x for x in procs(d) if x != m]
                if w: os.kill(w[-1], signal.SIGKILL)
                say('== killworker')
            elif step == 'show':
                pass
            state(step)
        m = master()
        if m and m in procs(d): os.kill(m, signal.SIGTERM)
        for _ in range(40):
            if not procs(d): break
            time.sleep(0.05)
        if p.poll() is None:
            try: p.wait(1)
            except subprocess.TimeoutExpired: pass
        say('end', p.poll(), 'left', len(procs(d)))
        text = open(f'{d}/log', errors='replace').read()[seen_log[0]:]
        if text: say(text.rstrip())
    finally:
        for x in procs(d):
            try: os.kill(x, signal.SIGKILL)
            except OSError: pass
        if p.poll() is None: p.kill()
        p.wait()
        shutil.rmtree(d, ignore_errors=True)
    return '\n'.join(out)

CASES = []
for var in ('none', 'unset', 'reset'):
    for mode in ('W', 'Ws', 'D'):
        CASES.append(f'{var}/{mode}/env+reload+status+reload+hup+show+env')
    CASES += [f'{var}/W/reload+badworker+reload+show', f'{var}/W/badsection+reload+drop+reload',
              f'{var}/W/reload+badglobal+reload+drop+reload', f'{var}/W/maxreloads+reload+hold+reload+reload+reload',
              f'{var}/W/reload+killworker', f'{var}/D/reload+badworker+reload+show', f'{var}/D/reload+badsection+reload+drop+reload']
CASES += ['none/W/add+reload+reload+drop+reload+reload+hup', 'unset/W/drop+reload+reload+add+reload',
          'unset/W/reload+reload+badkept+reload+drop+reload', 'unset/W/hold+reload+hard-reload+reload',
          'quiet/W/reload+reload', 'quietkeep/W/reload+reload', 'quiet/D/reload+reload', 'quietkeep/D/reload',
          'none/Wq/reload+reload', 'unset/Wq/reload', 'none/W/addquiet+reload+drop+reload', 'none/W/addquietunset+reload+drop+reload',
          'quietkeep/W/drop+reload+reload', 'none/W/adddaemon+reload+reload', 'unset/W/adddaemon+reload+reload',
          'none/D/add+reload+reload+drop+reload', 'unset/D/drop+reload+reload']

def normal(text):
    """Without what differs between two runs of one program: descriptor numbers, whether an old worker's end comes before the
    reply to a reload, and the order in which the processes write to their one log."""
    out, skip, res, run = [], False, [], []
    for line in text.split('\n'):
        if 'ipc_fd' not in line:
            line = re.sub(r'\t\t +(-?\d+) +(-?\d+) *$', lambda m: '\t\t ' + ' '.join('-1' if x == '-1' else 'fd' for x in m.groups()), line)
        if 'All workers exited' in line:
            line = re.sub(r'\(P\d+\)', '(P)', line)
        if line.startswith(('== reload', '== hard-reload')): skip = True
        if line.startswith('-- '): skip = False
        if not (skip and re.search('haproxy version is|path to executable|Former worker', line)):
            out.append(line)
    for line in out + ['']:
        if line.startswith(('[', 'Proxy ', 'REQ')):
            run.append(line)
        else:
            res += sorted(run) + [line]
            run = []
    return res


def main():
    if sys.argv[1] == '--list':
        return print('\n'.join(CASES))
    if sys.argv[2] == '--one':
        return print(run(sys.argv[3]))
    old, new = sys.argv[1:3]
    names = sys.argv[3:] or CASES

    def one(job):
        r = subprocess.run([sys.executable, __file__, job[0], '--one', job[1]], capture_output=True, text=True, timeout=90)
        return normal(r.stdout + r.stderr)

    differ = []
    with ThreadPoolExecutor(2) as pool:
        for name in names:
            a, b = pool.map(one, [(old, name), (new, name)])
            if a != b:
                differ.append(name)
                print('########', name)
                print('\n'.join(list(difflib.unified_diff(a, b, 'old', 'new', lineterm='', n=2))[:40]), flush=True)
    print(len(names), 'cases, differ:', differ)


main()
