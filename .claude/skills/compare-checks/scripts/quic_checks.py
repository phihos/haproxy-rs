#!/usr/bin/env python3
"""Health checks of `quic4@` servers: the reference and ours against one server, which is a
reference haproxy with a QUIC bind line in front of a scripted HTTP/1 application.

    python3 -B quic_checks.py [name-part] [-v] [--only ref|ours]      # REF, OURS

Compared per case: what the proxy logs, `show stat`, what the server logs of every request
(headers, status, termination state), and per connection the frames the server received
(STREAM, STOP_SENDING, RESET_STREAM, CONNECTION_CLOSE with its code and level). A case
takes `seconds`, `proxy` (lines of the backend, {addr} is the server's address), `extra`
(more sections), `defaults`, `requests` (times at which `GET /traffic` goes through), and
`kill` (when the server process dies without a word).
"""
import concurrent.futures, os, re, shutil, signal, socket, subprocess, sys, tempfile, threading, time
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '../../../..'))
REF = os.environ.get('REF', '/home/user/upstream/ref/haproxy')
OURS = os.environ.get('OURS', os.path.join(ROOT, 'target/debug/haproxy'))
CERT = os.path.join(ROOT, 'crates/hap-tls/src/client/testdata/server')


def free_port(kind=socket.SOCK_STREAM):
    while True:
        port = 20000 + int.from_bytes(os.urandom(2), 'big') % 12000
        with socket.socket(socket.AF_INET, kind) as s:
            try:
                s.bind(('127.0.0.1', port))
                return port
            except OSError:
                pass


def application():
    """An HTTP/1 server which behaves as the path asks."""
    listener = socket.socket()
    listener.bind(('127.0.0.1', 0))
    listener.listen(256)

    def serve(c):
        try:
            data = b''
            while b'\r\n\r\n' not in data:
                d = c.recv(65536)
                if not d:
                    return
                data += d
            path = data.split()[1]
            ok = b'HTTP/1.1 200 OK\r\nContent-length: 5\r\n\r\nhello'
            if path == b'/hang':
                time.sleep(10)
            elif path == b'/late':
                time.sleep(0.7)
                c.sendall(ok)
            elif path in (b'/half', b'/cut'):
                c.sendall(b'HTTP/1.1 200 OK\r\nContent-length: 100\r\n\r\nabc')
                time.sleep(10 if path == b'/half' else 0.1)
            elif path == b'/close':
                pass
            elif path == b'/big':
                c.sendall(b'HTTP/1.1 200 OK\r\nContent-length: 100000\r\n\r\n' + b'z' * 99990 + b'NEEDLE1234')
                time.sleep(1)
            elif path == b'/pieces':
                c.sendall(b'HTTP/1.1 200 OK\r\nContent-length: 12\r\n\r\n')
                for piece in (b'hel', b'lo ', b'wor', b'ld!'):
                    time.sleep(0.05)
                    c.sendall(piece)
            elif path == b'/chunk':
                c.sendall(b'HTTP/1.1 200 OK\r\nTransfer-encoding: chunked\r\nX-a: 1\r\n\r\n5\r\nhello\r\n')
                time.sleep(0.1)
                c.sendall(b'0\r\nX-t: 2\r\n\r\n')
            elif path[1:].isdigit():
                c.sendall(b'HTTP/1.1 %s X\r\nContent-length: 2\r\nX-h: v\r\n\r\nno' % path[1:])
            else:
                c.sendall(ok)
        except OSError:
            pass
        finally:
            c.close()

    def accept():
        while True:
            try:
                c, _ = listener.accept()
            except OSError:
                return
            threading.Thread(target=serve, args=(c,), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    return listener


FRONT = '''global
    limited-quic
    expose-experimental-directives
traces
    trace quic sink stderr level developer verbosity clean start now
defaults
    mode http
    timeout client 5s
    timeout connect 3s
    timeout server 3s
    log stderr format raw local0
    log-format "REQ %cp %HM %HU %HV st=%ST ts=%ts hdr=%[var(txn.h)] body=%[var(txn.b)]"
frontend f
    bind quic4@127.0.0.1:{quic} ssl crt {cert} alpn h3
    option http-buffer-request
    http-request set-var(txn.h) req.hdrs,regsub("\\r\\n","|",g)
    http-request set-var(txn.b) req.body
    http-request reject if {{ path /reject }}
    http-request silent-drop if {{ path /drop }}
    default_backend app
backend app
    server a 127.0.0.1:{app}
'''


def frames(log):
    """What the server received, per connection in the order they appeared."""
    conns = {}
    for line in log.splitlines():
        m = re.search(r'RX frm : qc@(0x[0-9a-f]+)\(.*?\) .*?conn@\S+\(.*?\)\s+(.*)$', line)
        start = m and re.match(r'(STREAM|STOP_SENDING|RESET_STREAM|CONNECTION_CLOSE|PING|MAX_)', m[2])
        if not m:
            m = re.search(r'RX frm : qc@(0x[0-9a-f]+).*?flags=0x[0-9a-f]+\s+((?:STREAM|STOP_SENDING|RESET_STREAM|CONNECTION_CLOSE|PING).*)$', line)
            start = m
        if start:
            what = m[2]
            what = re.sub(r'^STREAM_\w', 'STREAM', what)
            what = re.sub(r'last_pn=\S+', '', what)
            conns.setdefault(m[1], []).append(what)
    # An address serves several connections in turn.
    out = []
    for v in conns.values():
        for one in re.split(r'(?<=reason_phrase_len=0) ; | ; (?=STREAM uni=1 fin=0 id=2 off=0)', ' ; '.join(v)):
            if 'CONNECTION_CLOSE' in one:
                out.append(re.sub(r'( ; CONNECTION_CLOSE[^;]*)\1+$', r'\1', one))
    return out


def run(case, binary, verbose):
    work = tempfile.mkdtemp(prefix='quicchk')
    app = application()
    quic = free_port(socket.SOCK_DGRAM)
    front_bind = free_port()
    with open(work + '/s.pem', 'w') as pem:
        pem.write(open(CERT + '.crt').read() + open(CERT + '.key').read())
    with open(work + '/front.cfg', 'w') as f:
        front_cfg = FRONT.format(quic=quic, cert=work + '/s.pem', app=app.getsockname()[1])
        front_cfg = front_cfg.replace('    default_backend app\n', case.get('front', '') + '\n    default_backend app\n')
        front_cfg = front_cfg.replace('traces\n', case.get('global_', '') + '\ntraces\n')
        f.write(front_cfg)
    fill = dict(addr='quic4@127.0.0.1:%d' % quic, port=quic, app=app.getsockname()[1], work=work)
    config = '''global
    stats socket %s/s.sock level admin
    expose-experimental-directives
    limited-quic
defaults
    mode http
    timeout client 5s
    timeout connect 3s
    timeout server 3s
%s
    log stdout format raw local0
    option log-health-checks
''' % (work, case.get('defaults', '    timeout check 1s'))
    if case.get('requests'):
        config += 'listen fe\n    bind 127.0.0.1:%d\n    use_backend b\n' % front_bind
    config += 'backend b\n' + ''.join('    %s\n' % line.format(**fill) for line in case['proxy'])
    open(work + '/p.cfg', 'w').write(config)
    flog = open(work + '/front.log', 'wb')
    front = subprocess.Popen([REF, '-f', work + '/front.cfg', '-db'], stdout=flog, stderr=flog)
    time.sleep(0.5)
    plog = open(work + '/proxy.log', 'wb')
    start = time.monotonic()
    proxy = subprocess.Popen([binary, '-f', work + '/p.cfg', '-db'], stdout=plog, stderr=subprocess.PIPE)
    events = [(at, 'request') for at in case.get('requests', [])]
    if 'kill' in case:
        events.append((case['kill'], 'kill'))
    if 'stop' in case:
        events.append((case['stop'], 'stop'))
    for at, command in case.get('commands', []):
        events.append((at, 'cli ' + command.format(**fill)))
    answers = []
    stat = ''
    try:
        for at, what in sorted(events):
            time.sleep(max(0, start + at - time.monotonic()))
            if what == 'kill':
                front.kill()
                continue
            if what == 'stop':
                front.send_signal(signal.SIGUSR1)
                continue
            if what.startswith('cli '):
                s = socket.socket(socket.AF_UNIX)
                s.settimeout(3)
                s.connect(work + '/s.sock')
                s.sendall(what[4:].encode() + b'\n')
                answers.append(s.recv(4096).decode(errors='replace').strip().replace(work, 'W'))
                s.close()
                continue
            try:
                with urllib.request.urlopen('http://127.0.0.1:%d/traffic' % front_bind, timeout=3) as r:
                    answers.append('%d %r' % (r.status, r.read(100)))
            except Exception as e:
                answers.append(str(e)[:60])
        time.sleep(max(0, start + case.get('seconds', 1.8) - time.monotonic()))
        try:
            s = socket.socket(socket.AF_UNIX)
            s.settimeout(3)
            s.connect(work + '/s.sock')
            s.sendall(case.get('cli', 'show stat b 4 -1').encode() + b'\n')
            data = b''
            while True:
                d = s.recv(65536)
                if not d:
                    break
                data += d
            if 'cli' in case:
                raise OSError(data.decode())
            rows = [r.split(',') for r in data.decode().splitlines() if r]
            names = rows[0]
            row = dict(zip(names, rows[1]))
            wanted = ('status check_status check_code last_chk chkfail chkdown econ eresp ssl_sess '
                      'ssl_reused_sess ssl_failed_handshake conn_tot h3_data_rcvd').split()
            stat = ' '.join('%s=%s' % (k, row.get(k)) for k in wanted)
        except OSError as e:
            stat = 'no cli: %s' % e
    finally:
        proxy.kill()
        err = proxy.communicate()[1].decode()
        time.sleep(0.2)
        front.kill()
        front.wait()
        app.close()
    flog.close()
    front_log = open(work + '/front.log', errors='replace').read()
    log = open(work + '/proxy.log', errors='replace').read() + ''.join(
        l + '\n' for l in err.splitlines() if 'ALERT' in l or 'panic' in l)
    shutil.rmtree(work)
    answers = [re.sub(r' \d{4,5} - ', ' PORT - ', a) for a in answers]
    log = re.sub(r'duration: \d+ms', 'duration: Xms', log)
    log = [re.sub(r'\(\d+\)', '', l) for l in log.splitlines()
           if 'NOTICE' not in l and 'root user' not in l and not l.startswith('[WARNING]')]
    reqs = [re.sub(r'port=\d+', 'port=P', re.sub(r'REQ \d+', 'REQ', l))[:300]
            for l in front_log.splitlines() if l.startswith('REQ')]
    # How many checks fit into the time is left to chance at its end.
    out = {'log': log[:8], 'stat': stat, 'reqs': sorted(set(reqs)), 'frames': sorted(set(frames(front_log))),
           'answers': answers}
    if verbose:
        out['front'] = front_log[-3000:]
    return out


H = ['option httpchk', 'http-check send meth GET uri %s ver HTTP/1.1 hdr host a',
     'server s {addr} ssl verify none alpn h3 check inter 500ms fall 2 rise 1']


def http(path, *rules, server='', before=()):
    lines = [H[0], *before, H[1] % path, *rules, H[2] + server]
    return lines


CASES = {
    'ok': dict(proxy=http('/ok')),
    'no-host': dict(proxy=['option httpchk', H[2]]),
    'head': dict(proxy=['option httpchk HEAD /ok HTTP/1.1', 'http-check send hdr host a', H[2]]),
    'post-body': dict(proxy=['option httpchk', 'http-check send meth POST uri /ok hdr host a body "sent-body"', H[2]]),
    'body-lf': dict(proxy=['option httpchk', 'http-check send meth POST uri /ok hdr host a body-lf "%[str(x)]"', H[2]]),
    'string': dict(proxy=http('/ok', 'http-check expect string hello')),
    'string-no': dict(proxy=http('/ok', 'http-check expect string absent')),
    'pieces': dict(proxy=http('/pieces', 'http-check expect string world')),
    'chunk': dict(proxy=http('/chunk', 'http-check expect string hello')),
    'big': dict(proxy=http('/big', 'http-check expect string NEEDLE')),
    'big-zz': dict(proxy=http('/big', 'http-check expect string zzz')),
    '503': dict(proxy=http('/503')),
    '404-disable': dict(proxy=['option httpchk', 'http-check disable-on-404', H[1] % '/404', H[2]]),
    'hdr': dict(proxy=http('/201', 'http-check expect fhdr name x-h value v')),
    'close': dict(proxy=http('/close')),
    'cut': dict(proxy=http('/cut', 'http-check expect string never'), seconds=2.5),
    'half': dict(proxy=http('/half', 'http-check expect string never'), seconds=2.6),
    'hang': dict(proxy=http('/hang'), seconds=2.8),
    'late': dict(proxy=http('/late')),
    'inter-only': dict(proxy=http('/hang'), defaults='', seconds=1.9),
    'send-state': dict(proxy=['option httpchk', 'http-check send-state', H[1] % '/ok', H[2]]),
    'two-connects': dict(proxy=['option httpchk', 'http-check connect default', H[1] % '/ok', 'http-check expect string hello',
                                'http-check connect default', H[1] % '/201', 'http-check expect status 201', H[2]]),
    'comment': dict(proxy=http('/503', 'http-check expect status 200 comment "want 200"')),
    'connect-default': dict(proxy=['option httpchk', 'http-check connect default', H[1] % '/ok', H[2]]),
    'connect-plain': dict(proxy=['option httpchk', 'http-check connect', H[1] % '/ok', H[2]]),
    'connect-then-tcp': dict(proxy=['option httpchk', 'http-check connect default', H[1] % '/ok', 'http-check expect status 200',
                                    'http-check connect port {app}', H[1] % '/ok', H[2]]),
    'connect-ssl': dict(proxy=['option httpchk', 'http-check connect ssl', H[1] % '/ok', H[2]]),
    'connect-port': dict(proxy=['option httpchk', 'http-check connect default port {app}', H[1] % '/ok', H[2]]),
    'check-port': dict(proxy=http('/ok', server=' port {app}')),
    'sni': dict(proxy=http('/ok', server=' check-sni b.example')),
    'alpn-hq': dict(proxy=http('/ok', server=' check-alpn hq-interop')),
    'alpn-h2': dict(proxy=http('/ok', server=' check-alpn h2')),
    'alpn-h3': dict(proxy=http('/ok', server=' check-alpn h3')),
    'verify': dict(proxy=['option httpchk', H[1] % '/ok', 'server s {addr} ssl verify required ca-file {work}/s.pem verifyhost wrong.example alpn h3 check inter 500ms']),
    'no-alpn': dict(proxy=['option httpchk', H[1] % '/ok', 'server s {addr} ssl verify none check inter 500ms']),
    'l4': dict(proxy=['server s {addr} ssl verify none alpn h3 check inter 500ms']),
    'tcp-check': dict(proxy=['option tcp-check', 'server s {addr} ssl verify none alpn h3 check inter 500ms']),
    'tcp-check-connect': dict(proxy=['option tcp-check', 'tcp-check connect default', 'server s {addr} ssl verify none alpn h3 check inter 500ms']),
    'agent': dict(proxy=['server s {addr} ssl verify none alpn h3 agent-check agent-port {app} agent-inter 500ms agent-send "GET /ok\\r\\n\\r\\n"']),
    'killed': dict(proxy=http('/ok'), kill=1.0, seconds=2.6),
    'killed-under-way': dict(proxy=http('/late'), kill=0.8, seconds=2.6),
    'log-format': dict(proxy=http('/ok', 'http-check expect status 200 ok-status L7OK error-status L7RSP', before=())),
    'observe': dict(proxy=http('/ok', server=' observe layer7 error-limit 2 on-error mark-down'), requests=[0.3, 0.4], seconds=1.2),
    'reuse': dict(proxy=['option httpchk', 'http-reuse always', H[1] % '/ok', H[2] + ' check-reuse-pool'], requests=[0.2, 1.2, 1.7], seconds=2.0),
    'reuse-idle': dict(proxy=['option httpchk', H[1] % '/ok', H[2] + ' check-reuse-pool'], seconds=2.0),
    'reuse-hang': dict(proxy=['option httpchk', H[1] % '/hang', H[2] + ' check-reuse-pool'], seconds=2.8),
    'reuse-max': dict(proxy=['option httpchk', H[1] % '/ok', H[2] + ' check-reuse-pool max-reuse 1'], seconds=2.5),
    'reuse-name': dict(proxy=['option httpchk', H[1] % '/ok', H[2] + ' check-reuse-pool sni str(a.example) check-pool-conn-name a.example'], requests=[0.7], seconds=1.3),
    'reject': dict(proxy=http('/reject')),
    'silent-drop': dict(proxy=http('/drop'), seconds=2.6),
    'quic-reject': dict(proxy=http('/ok'), front='    quic-initial reject'),
    'conn-reject': dict(proxy=http('/ok'), front='    tcp-request connection reject'),
    'session-reject': dict(proxy=http('/ok'), front='    tcp-request session reject'),
    'retry': dict(proxy=http('/ok'), front='    quic-initial send-retry'),
    'no-streams': dict(proxy=http('/ok'), global_='    tune.quic.fe.stream.max-concurrent 0'),
    'stopped-under-way': dict(proxy=http('/late'), stop=0.8, seconds=2.6),
    'stopped': dict(proxy=http('/ok'), stop=0.8, seconds=2.0),
    'added': dict(proxy=['option httpchk', H[1] % '/ok', 'server s {addr} ssl verify none alpn h3 check inter 500ms'],
                  commands=[(0.2, 'add server b/t {addr} ssl verify none alpn h3 check inter 500ms'), (0.3, 'enable server b/t'),
                            (0.4, 'enable health b/t'), (1.5, 'show servers state b'), (1.6, 'disable server b/t'),
                            (1.7, 'del server b/t')], seconds=2.0),
    'added-socks4': dict(proxy=['server s 127.0.0.1:{app}'],
                         commands=[(0.2, 'add server b/t {addr} ssl verify none alpn h3 check socks4 127.0.0.1:1'),
                                   (0.3, 'add server b/u {addr} ssl verify none alpn h3 check socks4 127.0.0.1:1 check-via-socks4'),
                                   (0.4, 'add server b/v 127.0.0.1:{app} check addr quic4@127.0.0.1 socks4 127.0.0.1:1 check-via-socks4 check-ssl verify none')],
                         seconds=0.8),
    'added-refused': dict(proxy=['server s 127.0.0.1:{app}'],
                          commands=[(0.2, 'add server b/t {addr} alpn h3 check'), (0.3, 'add server b/u {addr} ssl verify none check send-proxy'),
                                    (0.4, 'add server b/v {addr} ssl verify none check check-proto h2'),
                                    (0.5, 'add server b/w 127.0.0.1:{app} check check-proto quic')], seconds=0.8),
    'traffic': dict(proxy=http('/ok'), requests=[0.2, 0.9], seconds=1.4),
}


def random_cases(seed, count):
    """Cases made of random paths, rules and settings; `SEED=1 N=40`."""
    import random
    out = {}
    for n in range(count):
        r = random.Random('%s-%d' % (seed, n))
        front = r.choice([''] * 12 + ['    tcp-request session reject', '    quic-initial send-retry', '    quic-initial reject'])
        lines = ['option httpchk']
        if r.random() < 0.2:
            lines.append('http-check disable-on-404')
        if r.random() < 0.15:
            lines.append('http-check send-state')
        steps, connects = r.choice([1, 1, 1, 2]), r.random() < 0.15
        for step in range(steps):
            if step or connects or steps > 1:
                lines.append('http-check connect default')
            path = r.choice(['ok', 'ok', 'ok', '503', '404', '201', 'close', 'cut', 'pieces', 'chunk', 'big', 'reject', 'late', 'hang'])
            method = r.choice(['GET', 'GET', 'HEAD', 'POST', 'OPTIONS'])
            body = r.choice(['', ' body "%s"' % ('b' * r.choice([1, 100, 3000]))]) if method == 'POST' else ''
            lines.append('http-check send meth %s uri /%s ver HTTP/1.1 hdr host a%s' % (method, path, body))
            expect = r.choice(['', 'status 200', 'status 200-399', 'rstatus ^20', 'string hello', 'rstring wor.d',
                               '! string absent', 'fhdr name x-h value v', 'string NEEDLE', 'status 503'])
            if expect or step == 0 and len(lines) < 4:
                lines.append('http-check expect ' + (expect or 'status 200'))
        server = 'server s {addr} ssl verify none%s check inter %dms fall %d rise %d' % (
            r.choice([' alpn h3', ' alpn h3', '']), r.choice([400, 600]), r.randrange(1, 3), r.randrange(1, 3))
        server += r.choice([''] * 4 + [' check-reuse-pool', ' check-alpn h3', ' check-sni a.example'])
        out['r%s-%d' % (seed, n)] = dict(proxy=lines + [server], front=front, seconds=1.7,
                                        defaults=r.choice(['    timeout check 1s', '    timeout check 500ms', '']))
    return out


def main():
    args = [a for a in sys.argv[1:] if not a.startswith('-')]
    verbose = '-v' in sys.argv
    only = sys.argv[sys.argv.index('--only') + 1] if '--only' in sys.argv else None
    if only:
        args = [a for a in args if a != only]
    if args == ['random']:
        CASES.clear()
        CASES.update(random_cases(os.environ.get('SEED', '1'), int(os.environ.get('N', 40))))
        args = []
    names = [n for n in CASES if not args or args[0] in n]

    def one(name):
        sides = [only] if only else ['ref', 'ours']
        return name, {s: run(CASES[name], REF if s == 'ref' else OURS, verbose) for s in sides}

    differ = 0
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        for name, got in pool.map(one, names):
            if verbose or only:
                for side, out in got.items():
                    print('==', name, side)
                    for k, v in out.items():
                        print('  ', k, v)
            elif got['ref'] != got['ours']:
                differ += 1
                print('DIFFERS', name)
                for k in got['ref']:
                    if got['ref'][k] != got['ours'][k]:
                        print('   %s\n      ref  %s\n      ours %s' % (k, got['ref'][k], got['ours'][k]))
            else:
                print('same', name, '|', got['ref']['log'][:1])
            sys.stdout.flush()
    if not only:
        print('%d of %d differ' % (differ, len(names)))


main()
