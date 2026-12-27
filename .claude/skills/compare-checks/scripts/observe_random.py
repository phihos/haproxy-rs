#!/usr/bin/env python3
"""Random `observe` configurations against servers which answer, close, stall and send junk, over
HTTP/1 and HTTP/2, one request after another.

    python3 -B observe_random.py SEED CASES [-v] [--only N] [--proto h1|h2]
    python3 -B observe_random.py --each [--down] [--second] [--proto h1|h2] [RETRIES RETRY-ON]
    BOTH=ref python3 -B observe_random.py ...      # the reference against itself first

`--each` runs every behaviour of a server alone (the list is H1 and H2 below), with `--down` under
`on-error mark-down`, with `--second` on a connection which has served before.

The path of a request says what the server does with each attempt of it, so retries are
deterministic. Compared: what each client gets and how its connection ends, the log lines, what the
server says on standard error, what each server connection was asked and how the proxy ended it (FIN,
reset, left open, RST_STREAM and GOAWAY of HTTP/2), and `show stat` at the end.
"""
import os
import random
import re
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '../../compare-http-exchanges/scripts'))
sys.path.insert(0, HERE)
from h2frames import (PREFACE, frame, settings, field, goaway, rst, data,  # noqa: E402
                      DATA, HEADERS, RST, SETTINGS, PING, GOAWAY, ES, ACK, EH)
from checks import command, mask_answer  # noqa: E402

ROOT = os.path.abspath(os.path.join(HERE, '../../../..'))
REF = os.environ.get('REF', '/home/user/upstream/ref/haproxy')
OURS = os.environ.get('OURS', os.path.join(ROOT, 'target/debug/haproxy'))
if os.environ.get('BOTH') == 'ref':
    OURS = REF
elif os.environ.get('BOTH') == 'ours':
    REF = OURS


def h1(status, headers=(), body=b'ok', length=None):
    head = 'HTTP/1.1 %s X\r\n' % status
    head += ''.join('%s: %s\r\n' % h for h in headers)
    if length != -1:
        head += 'content-length: %d\r\n' % (len(body) if length is None else length)
    return head.encode() + b'\r\n' + body


CHUNKED = b'HTTP/1.1 200 X\r\ntransfer-encoding: chunked\r\n\r\n'
INTERIM = b'HTTP/1.1 100 Continue\r\n\r\n'
# Steps: bytes are sent; a float pauses; 'close', 'reset', 'shut' end; 'hang' reads to the end.
H1 = {
    'ok': [h1(200)],
    'ok-close': [h1(200, [('connection', 'close')]), 'close'],
    'ok-then-close': [h1(200), 0.05, 'close'],
    's500': [h1(500)], 's501': [h1(501)], 's503': [h1(503)], 's505': [h1(505)],
    's503-shut': [h1(503), 0.05, 'shut'],
    's503-long': [h1(503, body=b'ab', length=10), 'hang'],
    's404': [h1(404)], 's401': [h1(401)], 's429': [h1(429)],
    'i100': [INTERIM + h1(200)],
    'i100-split': [INTERIM, 0.05, h1(200)],
    'i100-503': [INTERIM + h1(503)],
    'i100-close': [INTERIM, 0.05, 'close'],
    'i103-close': [b'HTTP/1.1 103 Early\r\n\r\n', 0.05, 'close'],
    'i10-100': [b'HTTP/1.0 100 Continue\r\n\r\n' + h1(200)],
    's101': [b'HTTP/1.1 101 Switching\r\n\r\n', 'hang'],
    'junk': [b'SSH-2.0-nothing\r\n\r\n', 'hang'],
    'junk-close': [b'SSH-2.0-nothing\r\n\r\n', 0.05, 'close'],
    'bad-header': [b'HTTP/1.1 200 X\r\nbad header\r\n\r\n', 'hang'],
    'partial': [b'HTTP/1.1 200 OK\r\nContent-Le', 0.05, 'close'],
    'partial-stall': [b'HTTP/1.1 200 OK\r\nContent-Le', 'hang'],
    'close': ['close'],
    'reset': ['reset'],
    'shut': ['shut'],
    'stall': ['hang'],
    'cut-body-late': [h1(200, body=b'ab', length=10), 0.05, 'close'],
    'cut-body-reset': [h1(200, body=b'ab', length=10), 0.05, 'reset'],
    'stall-body': [h1(200, body=b'ab', length=10), 'hang'],
    'bad-chunk': [CHUNKED + b'zz\r\n', 'hang'],
    'bad-chunk-late': [CHUNKED + b'2\r\nab\r\n', 0.05, b'zz\r\n', 'hang'],
    'cut-chunk': [CHUNKED + b'2\r\nab\r\n', 0.05, 'close'],
    'until-close': [h1(200, length=-1), 0.05, 'close'],
    'until-reset': [h1(200, length=-1), 0.05, 'reset'],
    'deny': [h1(200, [('x-deny', '1')])],
    'deny-503': [h1(503, [('x-deny', '1')])],
    'deny-close': [h1(200, [('x-deny', '1'), ('connection', 'close')]), 'hang'],
    'deny-long': [h1(200, [('x-deny', '1')], b'ab', 10), 'hang'],
    'deny-open': [h1(200, [('x-deny', '1')], length=-1), 'hang'],
    'inv': [h1(200, [('x-inv', '1')])],
    'inv-long': [h1(200, [('x-inv', '1')], b'ab', 10), 'hang'],
    'wfb-ok': [h1(200, [('x-wait', '1')], b'ab', 4), 0.05, b'cd'],
    'wfb-bad': [b'HTTP/1.1 200 X\r\nx-wait: 1\r\ntransfer-encoding: chunked\r\n\r\n2\r\nab\r\n', 0.05,
                b'zz\r\n', 'hang'],
    'wfb-close': [h1(200, [('x-wait', '1')], b'ab', 4), 0.05, 'close'],
    'wfb-stall': [h1(200, [('x-wait', '1')], b'ab', 4), 'hang'],
}


def blk(status, extra=()):
    return (field(':status', str(status)) if status else b'') + b''.join(field(n, v) for n, v in extra)


def head(status, extra=(), es=False):
    return lambda sid: frame(HEADERS, EH | (ES if es else 0), sid, blk(status, extra))


def body(payload=b'ok', es=True):
    return lambda sid: data(sid, payload, es)


OKH2 = [head(200), body()]
H2 = {
    'ok': OKH2,
    's500': [head(500), body()], 's501': [head(501), body()], 's503': [head(503), body()],
    's503-open': [head(503), 'hang'],
    's404': [head(404, es=True)],
    'i100': [head(100), head(200), body()],
    'i103-rst': [head(103), lambda s: rst(s, 8), 'hang'],
    's101': [head(101), 'hang'],
    'close': ['close'],
    'reset': ['reset'],
    'shut': ['shut'],
    'stall': ['hang'],
    'goaway0': [goaway(0, 0), 'hang'],
    'goaway0-close': [goaway(0, 0), 'close'],
    'goaway-err': [goaway(0, 2), 'close'],
    'goaway-last': [lambda s: goaway(s, 0), 'close'],
    'goaway-answer': [lambda s: goaway(s, 0), head(200), body(), 'close'],
    'rst0': [lambda s: rst(s, 0), 'hang'],
    'rst2': [lambda s: rst(s, 2), 'hang'],
    'rst5': [lambda s: rst(s, 5), 'hang'],
    'rst7': [lambda s: rst(s, 7), 'hang'],
    'rst8': [lambda s: rst(s, 8), 'hang'],
    'rst11': [lambda s: rst(s, 11), 'hang'],
    'bad-frame': [frame(SETTINGS, 0, 3, b''), 'hang'],
    'data-first': [body(b'ab'), 'hang'],
    'no-status': [head(0, [('x', 'y')], True), 'hang'],
    'bad-name': [head(200, [('Upper', 'y')], True), 'hang'],
    'bad-hpack': [lambda s: frame(HEADERS, EH | ES, s, b'\xff\xff\xff\xff\xff\x00'), 'hang'],
    'head-close': [head(200), 'close'],
    'head-goaway': [head(200), goaway(0, 0), 'hang'],
    'cut-body': [head(200, [('content-length', '10')]), body(b'ab'), 'hang'],
    'long-body': [head(200, [('content-length', '1')]), body(b'ab'), 'hang'],
    'data-rst': [head(200), body(b'ab', False), 0.05, lambda s: rst(s, 2), 'hang'],
    'data-close': [head(200), body(b'ab', False), 0.05, 'close'],
    'data-stall': [head(200), body(b'ab', False), 'hang'],
    'deny': [head(200, [('x-deny', '1')]), body()],
    'inv': [head(200, [('x-inv', '1')]), body()],
    'wfb-ok': [head(200, [('x-wait', '1')]), body(b'ab', False), 0.05, body(b'cd')],
    'wfb-rst': [head(200, [('x-wait', '1')]), body(b'ab', False), 0.05, lambda s: rst(s, 2), 'hang'],
    'wfb-long': [head(200, [('x-wait', '1'), ('content-length', '3')]), body(b'ab', False), 0.05,
                 body(b'cd'), 'hang'],
}


def frames(buffer):
    """The whole frames at the start of `buffer`, and the rest."""
    out = []
    while len(buffer) >= 9 and len(buffer) >= 9 + int.from_bytes(buffer[:3], 'big'):
        n = int.from_bytes(buffer[:3], 'big')
        out.append((buffer[3], buffer[4], int.from_bytes(buffer[5:9], 'big'), buffer[9:9 + n]))
        buffer = buffer[9 + n:]
    return out, buffer


class Server:
    def __init__(self, proto, attempts):
        self.proto, self.attempts, self.asked = proto, attempts, {}
        self.sock = socket.socket()
        self.sock.bind(('127.0.0.1', 0))
        self.sock.listen(64)
        self.port = self.sock.getsockname()[1]
        self.seen, self.lock, self.live = [], threading.Lock(), []
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            entry = {'got': [], 'end': 'open'}
            with self.lock:
                self.seen.append(entry)
                self.live.append(conn)
            threading.Thread(target=self.serve, args=(conn, entry), daemon=True).start()

    def plan(self, path):
        with self.lock:
            n = self.asked.get(path, 0)
            self.asked[path] = n + 1
        plans = self.attempts.get(path, ['ok'])
        return plans[min(n, len(plans) - 1)]

    def read(self, conn, entry, timeout=8):
        conn.settimeout(timeout)
        try:
            got = conn.recv(65536)
        except socket.timeout:
            return None
        except ConnectionResetError:
            entry['end'] = entry['end'] if entry['end'] != 'open' else 'reset'
            return None
        if not got and entry['end'] == 'open':
            entry['end'] = 'fin'
        return got or None

    def steps(self, conn, entry, plan, sid, sink):
        """Returns False where the connection is over."""
        for step in plan:
            if isinstance(step, float):
                time.sleep(step)
            elif step == 'close':
                entry['end'] = 'we closed'
                conn.shutdown(socket.SHUT_RDWR)
                return False
            elif step == 'reset':
                entry['end'] = 'we reset'
                conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
                conn.close()
                return False
            elif step == 'shut':
                conn.shutdown(socket.SHUT_WR)
                sink()
                return False
            elif step == 'hang':
                sink()
                return False
            else:
                conn.sendall(step(sid) if callable(step) else step)
        return True

    def serve(self, conn, entry):
        try:
            (self.serve_h2 if self.proto == 'h2' else self.serve_h1)(conn, entry)
        except OSError:
            if entry['end'] == 'open':
                entry['end'] = 'broken'

    def serve_h1(self, conn, entry):
        buffer = b''

        def sink():
            while self.read(conn, entry):
                pass

        while True:
            while b'\r\n\r\n' not in buffer:
                got = self.read(conn, entry)
                if got is None:
                    return
                buffer += got
            end = buffer.index(b'\r\n\r\n') + 4
            request, buffer = buffer[:end], buffer[end:]
            length = re.search(rb'(?i)content-length: (\d+)', request)
            while length and len(buffer) < int(length.group(1)):
                got = self.read(conn, entry)
                if got is None:
                    return
                buffer += got
            buffer = buffer[int(length.group(1)) if length else 0:]
            path = request.split(b' ')[1].decode()
            entry['got'].append(path)
            if not self.steps(conn, entry, H1[self.plan(path)], 0, sink):
                return

    def serve_h2(self, conn, entry):
        buffer = b''

        def take():
            nonlocal buffer
            while True:
                got, rest = frames(buffer)
                if got:
                    buffer = rest
                    return got
                more = self.read(conn, entry)
                if more is None:
                    return None
                buffer += more

        def note(ft, flags, sid, payload):
            if ft == RST:
                entry['got'].append('RST %d %d' % (sid, struct.unpack('>I', payload)[0]))
            elif ft == GOAWAY:
                entry['got'].append('GOAWAY %d %d' % struct.unpack('>II', payload[:8]))
            elif ft == SETTINGS and not flags & ACK:
                conn.sendall(settings(ack=True))
            elif ft == PING and not flags & ACK:
                conn.sendall(frame(PING, ACK, 0, payload))

        def sink():
            while (got := take()) is not None:
                for f in got:
                    if f[0] in (RST, GOAWAY):
                        note(*f)

        while len(buffer) < len(PREFACE):
            got = self.read(conn, entry)
            if got is None:
                return
            buffer += got
        buffer = buffer[len(PREFACE):]
        conn.sendall(settings())
        paths = {}
        while (got := take()) is not None:
            for ft, flags, sid, payload in got:
                note(ft, flags, sid, payload)
                if ft == HEADERS:
                    paths[sid] = re.search(rb'/r\d+', payload) or find_path(payload)
                if ft in (HEADERS, DATA) and flags & ES and sid in paths:
                    path = paths.pop(sid)
                    path = path.group(0).decode() if path else '?'
                    entry['got'].append(path)
                    if not self.steps(conn, entry, H2[self.plan(path)], sid, sink):
                        return

    def close(self):
        self.sock.close()
        for conn in self.live:
            try:
                conn.close()
            except OSError:
                pass


def find_path(payload):
    """The request's number in a Huffman coded `:path`."""
    for n in range(1, 16):
        if huffman('/r%d' % n) in payload:
            return re.match(rb'.*', b'/r%d' % n)
    return None


# The codes of HPACK for the few bytes of the paths here.
CODES = {'/': (0x18, 6), 'r': (0x2c, 6), '0': (0x0, 5), '1': (0x1, 5), '2': (0x2, 5), '3': (0x19, 6),
         '4': (0x1a, 6), '5': (0x1b, 6), '6': (0x1c, 6), '7': (0x1d, 6), '8': (0x1e, 6), '9': (0x1f, 6)}


def huffman(text):
    bits = ''.join(format(CODES[c][0], '0%db' % CODES[c][1]) for c in text)
    bits += '1' * (-len(bits) % 8)
    return int(bits, 2).to_bytes(len(bits) // 8, 'big')


def make_case(seed, number, proto=None):
    r = random.Random(seed * 100003 + number)
    proto = proto or r.choice(['h1', 'h1', 'h2'])
    table = H1 if proto == 'h1' else H2
    rules = r.random() < 0.35
    kinds = [k for k in table if rules or not k.startswith(('deny', 'inv', 'wfb'))]
    failing = r.sample(kinds, r.randint(2, 6))
    requests = []
    for n in range(1, r.randint(3, 8) + 1):
        plans = [r.choice(failing) if r.random() < 0.75 else 'ok' for _ in range(4)]
        requests.append(('/r%d' % n, r.choice(['GET', 'GET', 'GET', 'POST']), plans))
    retry = r.choice([None, None, 'conn-failure', 'empty-response', 'response-timeout', 'junk-response',
                      '503', '500 404', 'all-retryable-errors', 'empty-response junk-response',
                      'all-retryable-errors 401', 'none'])
    return {
        'proto': proto, 'rules': rules, 'requests': requests,
        'observe': 'layer4' if r.random() < 0.08 else 'layer7',
        'limit': r.choice([1, 1, 2, 3, 4, 10]),
        'onerror': r.choice(['fastinter', 'fail-check', 'fail-check', 'sudden-death', 'mark-down']),
        'retries': r.choice([0, 1, 2, 3]),
        'retry': retry,
        'reuse': r.choice([None, None, 'never', 'always']),
        'checks': (r.choice([1, 2]), r.choice([1, 3, 5])),
    }


def each(number, proto=None, retries=0, retry=None, second=False, down=False):
    """One behaviour alone, each as a case: `--each`. With `--second` behind a request which leaves
    the connection to be reused."""
    table = [('h1', k) for k in H1] + [('h2', k) for k in H2]
    table = [t for t in table if proto in (None, t[0])]
    if number >= len(table):
        return None
    proto, kind = table[number]
    requests = [('/r1', 'GET', [kind] * 4)]
    if second:
        requests = [('/r1', 'GET', ['ok'] * 4), ('/r2', 'GET', [kind, 'ok', 'ok', 'ok'])]
    return {'proto': proto, 'rules': kind.startswith(('deny', 'inv', 'wfb')), 'requests': requests,
            'observe': 'layer7', 'limit': 1, 'onerror': 'mark-down' if down else 'fail-check', 'retries': retries, 'retry': retry,
            'reuse': 'always' if second else None, 'checks': (1, 5)}


def config(case, port, check, fe, sock):
    server = ('  server s 127.0.0.1:%d check port %d inter 1h rise %d fall %d observe %s '
              'error-limit %d on-error %s%s\n') % (
        port, check, *case['checks'], case['observe'], case['limit'], case['onerror'],
        ' proto h2' if case['proto'] == 'h2' else '')
    text = ('global\n  nbthread 1\n  stats socket %s level admin\n  log stdout format raw daemon\n' % sock)
    if case['rules']:
        text += '  lua-load %s.lua\n' % sock
    text += ('defaults\n  mode http\n  log global\n  option httplog\n  option log-health-checks\n'
             '  timeout connect 1s\n  timeout client 2s\n  timeout server 300ms\n'
             'frontend fe\n  bind 127.0.0.1:%d\n  default_backend b\nbackend b\n  retries %d\n' % (
                 fe, case['retries']))
    if case['retry']:
        text += '  retry-on %s\n' % case['retry']
    if case['reuse']:
        text += '  http-reuse %s\n' % case['reuse']
    if case['rules']:
        text += ('  http-response deny if { res.hdr(x-deny) -m found }\n'
                 '  http-response lua.inv if { res.hdr(x-inv) -m found }\n'
                 '  http-response wait-for-body time 200ms if { res.hdr(x-wait) -m found }\n')
    return text + server


def ask(port, method, path):
    out, end = b'', 'fin'
    try:
        with socket.create_connection(('127.0.0.1', port), 3) as s:
            extra = 'content-length: 3\r\n' if method == 'POST' else ''
            s.sendall(('%s %s HTTP/1.1\r\nhost: a\r\n%sconnection: close\r\n\r\n%s' % (
                method, path, extra, 'abc' if method == 'POST' else '')).encode())
            while True:
                data = s.recv(65536)
                if not data:
                    break
                out += data
    except socket.timeout:
        end = 'open'
    except OSError:
        end = 'reset'
    return out.decode('latin-1'), end


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def run(case, binary):
    with tempfile.TemporaryDirectory(prefix='observe') as tmp:
        attempts = {path: plans for path, _, plans in case['requests']}
        server = Server(case['proto'], attempts)
        check = socket.socket()
        check.bind(('127.0.0.1', 0))
        check.listen(64)
        for _ in range(3):
            fe = free_port()
            with open(tmp + '/c.cfg', 'w') as f:
                f.write(config(case, server.port, check.getsockname()[1], fe, tmp + '/sock'))
            with open(tmp + '/sock.lua', 'w') as f:
                f.write("core.register_action('inv', {'http-res'}, function(t) return act.INVALID end)\n")
            out, err = open(tmp + '/out', 'w+b'), open(tmp + '/err', 'w+b')
            proc = subprocess.Popen([binary, '-f', tmp + '/c.cfg', '-db'], stdout=out, stderr=err)
            for _ in range(300):
                if os.path.exists(tmp + '/sock') or proc.poll() is not None:
                    break
                time.sleep(0.01)
            if os.path.exists(tmp + '/sock'):
                break
        answers, stat, seen, died = [], '', [], None
        try:
            time.sleep(0.1)
            for path, method, _ in case['requests']:
                answers.append((path, ask(fe, method, path)))
                time.sleep(0.08)
            time.sleep(0.2)
            stat = mask_answer('show stat', command(tmp + '/sock', 'show stat'))
            stat += '\n' + command(tmp + '/sock', 'show stat b 4 -1')
            with server.lock:
                seen = [(list(e['got']), e['end']) for e in server.seen]
        except OSError as e:
            stat = 'no answer: %s' % type(e).__name__
        finally:
            if proc.poll() is not None:
                died = proc.returncode
            proc.send_signal(signal.SIGKILL)
            proc.wait()
            server.close()
            check.close()
        texts = []
        for log in (out, err):
            log.seek(0)
            texts.append(clean(log.read().decode('latin-1').replace(tmp, 'TMP'), server.port))
        out.close()
        err.close()
        return {'answers': answers, 'log': texts[0], 'stderr': texts[1], 'servers': seen,
                'stat': columns(stat), 'died': died}


def clean(text, port):
    lines = []
    for line in text.replace(str(port), 'S').splitlines():
        if line.startswith('[NOTICE]') or 'privileges' in line:
            continue
        line = re.sub(r'127\.0\.0\.1:\d+ \[[^]]*\] ', '', line)
        line = re.sub(r'(?<= )[+-]?\d+/[+-]?\d+/[+-]?\d+/[+-]?\d+/\+?\d+(?= )', 'T', line)
        line = re.sub(r'\d+ms', 'Nms', line)
        line = re.sub(r'\(\d+\)', '(PID)', line)
        lines.append(line)
    return lines


def columns(stat):
    """The counters of `show stat b 4 -1` which do not depend on the moment."""
    out, _, full = stat.partition('\n# ')
    out = re.sub(r'(lastchg|downtime)=[^,]*', r'\1=', out)
    if full:
        names, *rows = full.splitlines()
        names = names.split(',')
        for row in rows:
            named = dict(zip(names, row.split(',')))
            if named:
                out += '\n' + ' '.join('%s=%s' % (k, named.get(k, '')) for k in (
                    'scur smax stot bin bout econ eresp wretr wredis srv_abrt cli_abrt dresp '
                    'hrsp_1xx hrsp_2xx hrsp_4xx hrsp_5xx hrsp_other lbtot connect reuse').split())
    return out.splitlines()


def differences(a, b):
    out = []
    for key in ('answers', 'log', 'stderr', 'servers', 'stat', 'died'):
        x, y = a[key], b[key]
        if x != y:
            if not isinstance(x, list) or not isinstance(y, list):
                out.append('--- %s: %r / %r' % (key, x, y))
                continue
            out.append('--- %s' % key)
            import difflib
            out += list(difflib.unified_diff([str(i) for i in x], [str(i) for i in y], 'ref', 'ours',
                                             lineterm='', n=1))[2:]
    return out


def main():
    args = sys.argv[1:]
    verbose = '-v' in args
    args = [a for a in args if a != '-v']
    only, proto = None, None
    matrix, second, down = '--each' in args, '--second' in args, '--down' in args
    args = [a for a in args if a not in ('--each', '--second', '--down')]
    if '--only' in args:
        at = args.index('--only')
        only = int(args[at + 1])
        del args[at:at + 2]
    if '--proto' in args:
        at = args.index('--proto')
        proto = args[at + 1]
        del args[at:at + 2]
    if matrix:
        retries, retry = (int(args[0]), args[1]) if len(args) > 1 else (0, None)
        count = 0
        while each(count, proto):
            count += 1
        seed, numbers = 'each', [only] if only is not None else range(count)
        make = lambda number: each(number, proto, retries, retry, second, down)
    else:
        seed, count = int(args[0]), int(args[1])
        numbers = [only] if only is not None else range(count)
        make = lambda number: make_case(seed, number, proto)

    def one(number):
        case = make(number)
        return number, case, run(case, REF), run(case, OURS)

    differing = []
    with ThreadPoolExecutor(10) as pool:
        for number, case, a, b in pool.map(one, numbers):
            diff = differences(a, b)
            if diff:
                differing.append(number)
            if diff or verbose:
                print('=== case %d %s' % (number, 'differs' if diff else 'same'))
                print('   ', {k: v for k, v in case.items() if k != 'requests'})
                for path, method, plans in case['requests']:
                    print('   ', method, path, plans[:case['retries'] + 1])
                print('\n'.join(diff))
            if verbose:
                for key, value in a.items():
                    print('  ', key, value)
    print('%d of %d cases differ (seed %s): %s' % (len(differing), len(numbers), seed, differing))
    os._exit(1 if differing else 0)


if __name__ == '__main__':
    main()
