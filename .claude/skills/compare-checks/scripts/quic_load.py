#!/usr/bin/env python3
"""Many health checks of `quic4@` servers at once: checks done, memory and descriptors.

    python3 -B quic_load.py [KIND...]      # REF, OURS, N=200, T=15

KIND: ok (answered), reuse (`check-reuse-pool`), hang (answered never, `timeout check` ends
them), reject (`http-request reject`), silent (a UDP port which never answers), closed (no
listener), traffic (ok with reuse and requests going through).
"""
import os, re, socket, subprocess, sys, tempfile, threading, time, shutil, urllib.request
here = os.path.dirname(os.path.abspath(__file__))
exec(open(os.path.join(here, 'quic_checks.py')).read().replace('\nmain()\n', '\n'))

N, T = int(os.environ.get('N', 200)), int(os.environ.get('T', 15))


def status(pid):
    rss = int(re.search(r'VmRSS:\s+(\d+)', open('/proc/%d/status' % pid).read())[1])
    return rss, len(os.listdir('/proc/%d/fd' % pid))


def load(kind, binary):
    work = tempfile.mkdtemp(prefix='quicload')
    app = application()
    quic, fe = free_port(socket.SOCK_DGRAM), free_port()
    silent = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    silent.bind(('127.0.0.1', 0))
    pem = open(work + '/s.pem', 'w')
    pem.write(open(CERT + '.crt').read() + open(CERT + '.key').read())
    pem.close()
    front_cfg = FRONT.replace('log stderr format raw local0\n', '')
    open(work + '/front.cfg', 'w').write(
        front_cfg.format(quic=quic, cert=work + '/s.pem', app=app.getsockname()[1])
        .replace('traces\n    trace quic sink stderr level developer verbosity clean start now\n', ''))
    port = {'silent': silent.getsockname()[1], 'closed': free_port(socket.SOCK_DGRAM)}.get(kind, quic)
    path = {'hang': '/hang', 'reject': '/reject'}.get(kind, '/ok')
    server = ' check-reuse-pool' if kind in ('reuse', 'traffic') else ''
    config = '''global
    expose-experimental-directives
    limited-quic
    maxconn 4000
    stats socket %s/s.sock level admin
defaults
    mode http
    timeout client 5s
    timeout connect 1s
    timeout server 3s
    timeout check 1s
listen fe
    bind 127.0.0.1:%d
    use_backend b
backend b
    option httpchk
    http-check send meth GET uri %s ver HTTP/1.1 hdr host a
''' % (work, fe, path)
    config += ''.join('    server s%d quic4@127.0.0.1:%d ssl verify none alpn h3 check inter 500ms%s\n' % (i, port, server)
                      for i in range(N))
    open(work + '/p.cfg', 'w').write(config)
    front = subprocess.Popen([REF, '-f', work + '/front.cfg', '-db'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.5)
    proxy = subprocess.Popen([binary, '-f', work + '/p.cfg', '-db'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    socks = lambda pid: sum(os.readlink('/proc/%d/fd/%s' % (pid, f)).startswith('socket') for f in os.listdir('/proc/%d/fd' % pid))
    stop = threading.Event()
    answers = [0, 0]

    def traffic():
        while not stop.is_set():
            try:
                urllib.request.urlopen('http://127.0.0.1:%d/ok' % fe, timeout=3).read()
                answers[0] += 1
            except Exception:
                answers[1] += 1

    if kind == 'traffic':
        for _ in range(2):
            threading.Thread(target=traffic, daemon=True).start()
    try:
        time.sleep(5)
        first = status(proxy.pid)
        time.sleep(T - 5)
        last = status(proxy.pid)
        if os.environ.get('SOCKETS'):
            print('sockets', socks(proxy.pid), os.popen('cat /proc/net/udp | grep -c :%04X' % quic).read())
        s = socket.socket(socket.AF_UNIX)
        s.connect(work + '/s.sock')
        s.sendall(b'show stat b 4 -1; show info; show servers conn b\n')
        data = b''
        while True:
            d = s.recv(65536)
            if not d:
                break
            data += d
        rows = [r.split(',') for r in data.decode().splitlines() if r.count(',') > 20]
        names = rows[0]
        rows = [dict(zip(names, r)) for r in rows[1:]]
        idle = sum(int(l.split()[14]) for l in data.decode().splitlines() if l.startswith('b/s'))
        up = sum(r['status'].startswith('UP') for r in rows)
        sess = sum(int(r['ssl_sess'] or 0) for r in rows)
        cpu = sum(map(int, open('/proc/%d/stat' % proxy.pid).read().rsplit(') ', 1)[1].split()[11:13])) / os.sysconf('SC_CLK_TCK')
    finally:
        stop.set()
        proxy.kill()
        front.kill()
        proxy.wait()
        front.wait()
        app.close()
        shutil.rmtree(work)
    print('%-8s %-4s up=%d/%d handshakes=%d idle=%d rss %d->%d kB fds %d->%d cpu %.1fs traffic ok/failed %s' % (
        kind, 'ref' if binary == REF else 'ours', up, N, sess, idle, first[0], last[0], first[1], last[1], cpu, answers),
        flush=True)


for kind in sys.argv[1:] or ['ok', 'reuse', 'hang', 'reject', 'silent', 'closed', 'traffic']:
    for binary in (REF, OURS):
        load(kind, binary)
