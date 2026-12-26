#!/usr/bin/env python3
"""Run scenarios with the reference and ours and print what /proc says of every process.
Usage (as root): privileges.py REF OURS [name-filter...]; SHOW=1 prints the cases which agree.
Everything it writes is in a new directory under /tmp, which other users can reach, and is removed at the end."""
import os, subprocess, sys, time, socket, threading, shutil, signal, re, glob, tempfile
BASE = tempfile.mkdtemp(prefix='privileges-', dir='/tmp')
os.chmod(BASE, 0o755)
NOBODY = ['setpriv', '--reuid=65534', '--regid=65534', '--clear-groups']
seen = []
def backend():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(('0.0.0.0', 18999)); s.listen(64)
    while True:
        c, a = s.accept(); c.recv(4000); seen.append(a[0])
        c.sendall(b'HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok'); c.close()
threading.Thread(target=backend, daemon=True).start()

def procs(tag):
    out = []
    for d in glob.glob('/proc/[0-9]*'):
        try:
            c = open(d + '/cmdline', 'rb').read()
            if tag.encode() in c and b'haproxy' in c.split(b'\0')[0]:
                if 'zombie' not in open(d + '/status').read(200):
                    out.append(int(d[6:]))
        except OSError: pass
    return sorted(out)

def status(pid):
    want = ('Uid', 'Gid', 'Groups', 'CapInh', 'CapPrm', 'CapEff', 'CapBnd', 'CapAmb', 'NoNewPrivs', 'FDSize')
    rows = set()
    for t in glob.glob('/proc/%d/task/*/status' % pid):
        v = dict(l.split(':', 1) for l in open(t).read().splitlines())
        rows.add(' '.join('%s=%s' % (k, ','.join(v[k].split()) or '-') for k in want[:-1]))
    fd = dict(l.split(':', 1) for l in open('/proc/%d/status' % pid).read().splitlines())['FDSize'].strip()
    try: ns = 'init' if os.readlink('/proc/%d/ns/user' % pid) == os.readlink('/proc/self/ns/user') else 'NEW'
    except OSError as e: ns = '?'
    try: root = os.readlink('/proc/%d/root' % pid)
    except OSError: root = '?'
    root = re.sub(r'haproxy\.\w+', 'haproxy.X', root)
    ppid = int(dict(l.split(':', 1) for l in open('/proc/%d/status' % pid).read().splitlines())['PPid'])
    nproc = re.search(r'Max processes\s+(\S+)', open('/proc/%d/limits' % pid).read()).group(1)
    return ppid, fd, ' || '.join(sorted(rows)) + ' userns=%s root=%s nproc0=%s' % (ns, root, nproc == '0')

def request(port):
    try:
        c = socket.create_connection(('127.0.0.1', port), 2); c.settimeout(3)
        c.sendall(b'GET / HTTP/1.1\r\nhost: x\r\n\r\n'); r = c.recv(100); c.close()
        return r.split(b'\r\n')[0].decode() + (' from ' + seen[-1] if r.startswith(b'HTTP/1.1 200') and seen else '')
    except OSError as e: return type(e).__name__

def stripped(binary, side):
    os.makedirs('%s/bin-%s' % (BASE, side), exist_ok=True)
    exe = '%s/bin-%s/haproxy' % (BASE, side)
    if not os.path.exists(exe):
        shutil.copy(binary, exe); subprocess.run(['strip', exe], check=True); os.chmod(exe, 0o755)
    return exe

def run(binary, side, sc):
    name, start, fcaps, glob_, extra, srv, args, opts = sc
    d = '%s/%s-%s' % (BASE, side, name)
    shutil.rmtree(d, True); os.makedirs(d); os.chmod(d, 0o777)
    exe = stripped(binary, side)
    if fcaps:
        exe = d + '/haproxy'; shutil.copy(stripped(binary, side), exe); os.chmod(exe, 0o755)
        subprocess.run(['setcap', fcaps, exe], check=True)
    port = opts.get('port', 18081)
    cfg = d + '/h.cfg'
    open(cfg, 'w').write('''global
  nbthread 2
  %s
defaults
  mode http
  timeout connect 1s
  timeout client 1s
  timeout server 1s
listen l
  bind 127.0.0.1:%d
  %s
  server s 127.0.0.1:18999 %s
''' % (glob_.replace(';', '\n  '), port, extra.replace(';', '\n  '), srv))
    os.chmod(cfg, 0o644)
    log = open(d + '/log', 'wb')
    daemon = '-D' in args
    argv = start + [exe] + (['-p', d + '/pid'] if daemon else []) + args + ['-f', cfg]
    p = subprocess.Popen(argv, stdout=log, stderr=log, cwd=d, start_new_session=True)
    out = []
    def snapshot(label):
        pids = procs(cfg)
        ps = {i: None for i in pids}
        for i in pids:
            try: ps[i] = status(i)
            except OSError: ps[i] = None
        for i in pids:
            if ps[i] is None: continue
            ppid, fd, text = ps[i]
            role = 'worker' if ppid in ps else 'top'
            extra_ = ' FDSize=' + fd if opts.get('fdsize') else ''
            out.append('%s %s: %s%s' % (label, role, text, extra_))
        out.append('%s answer: %s' % (label, request(port)))
    end = time.time() + 5
    while time.time() < end:
        try:
            socket.create_connection(('127.0.0.1', port), 0.2).close(); break
        except OSError:
            if p.poll() is not None and not daemon: break
            time.sleep(0.02)
    time.sleep(0.4)
    if procs(cfg): snapshot('start')
    if opts.get('reload') and procs(cfg):
        master = [i for i in procs(cfg) if int(open('/proc/%d/stat' % i).read().rsplit(')', 1)[1].split()[1]) not in procs(cfg)]
        for m in master: os.kill(m, signal.SIGUSR2)
        time.sleep(1.0)
        snapshot('reloaded')
    for i in procs(cfg):
        try: os.kill(i, signal.SIGTERM)
        except OSError: pass
    try: p.wait(5)
    except subprocess.TimeoutExpired: p.kill(); p.wait()
    end = time.time() + 3
    while procs(cfg) and time.time() < end: time.sleep(0.02)
    for i in procs(cfg): os.kill(i, signal.SIGKILL)
    text = open(d + '/log', 'rb').read().decode('latin1').replace(exe, 'EXE').replace(d, 'DIR')
    text = re.sub(r'\(\d+\)', '(PID)', re.sub(r'\b(pid|Process|worker)\s*[=#]?\s*\d+', r'\1 N', text))
    text = re.sub(r'\[\d{6}/\d{6}\.\d+\]', '[TS]', text)
    lines = [l for l in text.splitlines() if not re.search(r'Loading success|Exiting|exited with code|SIG|Stopping|Server l/s', l)]
    out += ['log: ' + l for l in lines]
    out.append('exit: %s' % p.returncode)
    shutil.rmtree(d, True)
    return out

R, U = [], NOBODY
def sc(name, start=R, fcaps=None, g='', extra='', srv='', args=['-db'], **o):
    return (name, start, fcaps, g, extra, srv, args, o)
USER = 'user nobody;group nogroup'
CAPS = 'setcap cap_net_raw,cap_net_admin,cap_net_bind_service'
TP = 'source 0.0.0.0 usesrc clientip'
amb = lambda c: NOBODY + ['--inh-caps=+' + c.replace(',', ',+'), '--ambient-caps=+' + c.replace(',', ',+')]
SCEN = [
 sc('root'), sc('root-uid0', g='uid 0'), sc('root-user', g=USER),
 sc('root-uid-only', g='uid 65534'), sc('root-gid-only', g='group nogroup'),
 sc('root-user-caps', g=USER+';'+CAPS),
 sc('root-user-caps-priv', g=USER+';'+CAPS, port=81),
 sc('root-user-caps-tp', g=USER+';'+CAPS, srv=TP),
 sc('root-user-caps-if', g=USER+';'+CAPS, srv='source 127.0.0.1 interface lo'),
 sc('root-user-caps-pxtp', g=USER+';'+CAPS, extra=TP),
 sc('root-user-caps-mark', g=USER+';'+CAPS, extra='tcp-request connection set-mark 1;http-request set-mark 2'),
 sc('root-user-bindcap-tp', g=USER+';setcap cap_net_bind_service', srv=TP),
 sc('root-user-sysadm-tp', g=USER+';setcap cap_sys_admin', srv=TP),
 sc('root-user-tp', g=USER, srv=TP), sc('root-user-mark', g=USER, extra='tcp-response content set-mark 3'),
 sc('root-user-if', g=USER, extra='source 0.0.0.0 interface lo'),
 sc('root-user-tpbind', g=USER, extra='bind 1.2.3.4:18082 transparent'),
 sc('root-tp', srv=TP), sc('root-uid0-tp', g='uid 0', srv=TP),
 sc('root-user-caps-twice', g=USER+';setcap cap_net_raw;setcap cap_net_admin', srv=TP),
 sc('root-user-caps-chroot', g=USER+';'+CAPS+';chroot '+BASE, srv=TP),
 sc('root-user-caps-chrootauto', g=USER+';'+CAPS+';chroot auto'),
 sc('root-user-caps-chrootslash', g=USER+';'+CAPS+';chroot /'),
 sc('root-user-caps-dump', g=USER+';'+CAPS+';set-dumpable', srv=TP),
 sc('root-user-caps-insec', g=USER+';'+CAPS+';insecure-setuid-wanted;insecure-fork-wanted'),
 sc('root-caps-nouser', g=CAPS), sc('root-caps-groupo', g=CAPS+';group nogroup'),
 sc('root-user-caps-W', g=USER+';'+CAPS, srv=TP, args=['-db','-W'], reload=True),
 sc('root-user-caps-Ws', g=USER+';'+CAPS, srv=TP, args=['-db','-Ws'], reload=True),
 sc('root-user-caps-WD', g=USER+';'+CAPS, srv=TP, args=['-D','-W'], reload=True),
 sc('root-user-caps-D', g=USER+';'+CAPS, srv=TP, args=['-D']),
 sc('root-user-W', g=USER, args=['-db','-W'], reload=True),
 sc('root-W', args=['-db','-W'], reload=True),
 sc('root-user-tp-W', g=USER, srv=TP, args=['-db','-W']),
 sc('nob', U), sc('nob-priv', U, port=81), sc('nob-tp', U, srv=TP),
 sc('nob-user', U, g=USER, srv=TP), sc('nob-user-caps', U, g=USER+';'+CAPS, srv=TP),
 sc('nob-caps', U, g=CAPS, srv=TP), sc('nob-uid0', U, g='uid 0'),
 sc('nob-group', U, g='group nogroup'), sc('nob-chrootauto', U, g='chroot auto'),
 sc('nob-chrootroot', U, g='chroot '+BASE),
 sc('nob-dump', U, g='set-dumpable'),
 sc('nob-ep', U, 'cap_net_raw,cap_net_admin+ep', srv=TP),
 sc('nob-ep-bind', U, 'cap_net_bind_service+ep', port=81),
 sc('nob-p-bind', U, 'cap_net_bind_service+p', port=81),
 sc('nob-p-bind-setcap', U, 'cap_net_bind_service+p', g='setcap cap_net_bind_service', port=81),
 sc('nob-p-net', U, 'cap_net_raw,cap_net_admin+p', srv=TP),
 sc('nob-p-net-setcap', U, 'cap_net_raw,cap_net_admin+p', g='setcap cap_net_admin,cap_net_raw', srv=TP),
 sc('nob-p-net-setcap-uid0', U, 'cap_net_raw,cap_net_admin+p', g='uid 0;setcap cap_net_admin', srv=TP),
 sc('nob-p-net-setcap-user', U, 'cap_net_raw,cap_net_admin+p', g=USER+';setcap cap_net_admin', srv=TP),
 sc('nob-p-net-setcap-other', U, 'cap_net_raw,cap_net_admin+p', g='setcap cap_net_bind_service', srv=TP),
 sc('nob-ep-sys', U, 'cap_sys_admin+ep', srv=TP),
 sc('nob-p-sys-setcap', U, 'cap_sys_admin+p', g='setcap cap_sys_admin', srv=TP),
 sc('nob-ep-bind-setcap', U, 'cap_net_bind_service+ep', g='setcap cap_net_admin', srv=TP),
 sc('nob-ep-W', U, 'cap_net_raw,cap_net_admin,cap_net_bind_service+ep', srv=TP, args=['-db','-W'], port=81, reload=True),
 sc('nob-p-W', U, 'cap_net_raw,cap_net_admin,cap_net_bind_service+p', g=CAPS, srv=TP, args=['-db','-W'], port=81, reload=True),
 sc('nob-p-D', U, 'cap_net_raw,cap_net_admin,cap_net_bind_service+p', g=CAPS, srv=TP, args=['-D'], port=81),
 sc('nob-amb', amb('net_admin,net_raw'), srv=TP),
 sc('nob-amb-setcap', amb('net_admin,net_raw,net_bind_service'), g=CAPS, srv=TP, port=81, args=['-db','-W']),
 sc('nobnd-raw', ['setpriv','--bounding-set=-net_raw'], g=USER+';'+CAPS, srv=TP),
 sc('nobnd-setuid-caps', ['setpriv','--bounding-set=-setuid'], g=USER+';'+CAPS),
 sc('nobnd-setuid', ['setpriv','--bounding-set=-setuid'], g=USER),
 sc('nobnd-setgid', ['setpriv','--bounding-set=-setgid'], g=USER+';'+CAPS),
 sc('nobnd-setuid-W', ['setpriv','--bounding-set=-setuid'], g=USER, args=['-db','-W']),
 sc('nobnd-raw-W', ['setpriv','--bounding-set=-net_raw'], g=USER+';'+CAPS, args=['-db','-W']),
 sc('nobnd-chroot', ['setpriv','--bounding-set=-sys_chroot']),
 sc('nobnd-chroot-user', ['setpriv','--bounding-set=-sys_chroot'], g=USER+';'+CAPS, srv=TP),
 sc('inh-root', ['setpriv','--inh-caps=+net_raw'], g=USER),
 sc('inh-root-caps', ['setpriv','--inh-caps=+net_raw'], g=USER+';'+CAPS),
 sc('root-rootuser-caps', g='user root;'+CAPS, srv=TP),
 sc('nnp-ep', NOBODY+['--no-new-privs'], 'cap_net_raw,cap_net_admin+ep', srv=TP),
 sc('nob-p-some', U, 'cap_net_raw+p', g=CAPS+',cap_sys_admin', srv=TP),
 sc('nob-ep-unpriv-group', U, 'cap_net_raw,cap_net_admin+ep', g='group nogroup', srv=TP),
 sc('root-user-caps-dD', g=USER+';'+CAPS, args=['-db','-dD'], srv=TP),
 sc('nob-p-sys-dD', U, 'cap_sys_admin+p', args=['-db','-dD'], g='setcap cap_net_admin', srv=TP),
 sc('nob-slash-ep', U, 'cap_net_raw,cap_net_admin+ep', g='chroot /', srv=TP),
 sc('nob-slash-p-setcap', U, 'cap_net_raw,cap_net_admin+p', g='chroot /;'+CAPS, srv=TP),
 sc('nob-slash-p', U, 'cap_net_raw,cap_net_admin+p', g='chroot /', srv=TP),
 sc('nob-slash-p-effsys', U, 'cap_sys_admin,cap_net_bind_service+ep', g='chroot /', srv=TP),
 sc('nob-slash-amb-W', amb('net_admin,net_raw'), g='chroot /', srv=TP, args=['-db','-W'], reload=True),
 sc('nob-slash-p-WD', U, 'cap_net_raw,cap_net_admin+p', g='chroot /;'+CAPS, srv=TP, args=['-D','-W'], reload=True),
 sc('nob-dump-p', U, 'cap_net_raw,cap_net_admin+p', g='set-dumpable;'+CAPS, srv=TP),
 sc('root-prealloc', g='prealloc-fd;maxconn 100', fdsize=True),
 sc('root-noprealloc', g='maxconn 100', fdsize=True),
 sc('root-prealloc-ulimit', g='prealloc-fd;ulimit-n 5000;maxconn 100', fdsize=True),
 sc('root-prealloc-W', g='prealloc-fd;maxconn 100', fdsize=True, args=['-db','-W']),
]
ref, ours = sys.argv[1], sys.argv[2]
flt = sys.argv[3:]
differ = total = 0
import atexit
atexit.register(shutil.rmtree, BASE, True)
for s in SCEN:
    if flt and not any(f in s[0] for f in flt): continue
    total += 1
    a = run(ref, 'ref', s); b = run(ours, 'our', s)
    if a != b:
        differ += 1
        import difflib
        print('=== %s DIFFERS' % s[0])
        for l in difflib.unified_diff(a, b, lineterm='', n=20): print(l[:400])
    elif os.environ.get('SHOW'):
        print('=== %s' % s[0]); print('\n'.join(a))
print('%d of %d differ' % (differ, total))
