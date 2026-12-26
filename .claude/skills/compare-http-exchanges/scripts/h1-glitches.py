#!/usr/bin/env python3
"""tune.h1.{fe,be}.glitches-threshold: the same sequences of requests with glitches in them, on one client
connection and over pooled server connections, against the reference and ours.

usage: h1-glitches.py <ref haproxy> <our haproxy> [seed]

Per request: the response's first line, `connection: close`, which server connection answered. Then the table,
and the log with fc_glitches/bc_glitches.
"""
import itertools, random, re, socket, subprocess, sys, tempfile, threading, time
from concurrent.futures import ThreadPoolExecutor

REF, OURS = sys.argv[1], sys.argv[2]
SEED = int(sys.argv[3]) if len(sys.argv) > 3 else 311
DIR = tempfile.mkdtemp(prefix='h1g-')
OK = b'HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok'
ANSWERS = {
    b'/vio': b'HTTP/1.1 200 OK\r\nx y: 1\r\ncontent-length: 2\r\n\r\nok',
    b'/badhead': b'HTTP/1.1 2x0 OK\r\ncontent-length: 2\r\n\r\nok',
    b'/badchunk': b'HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\nzz\r\n',
    b'/badtrailer': b'HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n0\r\nb ad\r\n\r\n',
    b'/te': b'HTTP/1.1 200 OK\r\ntransfer-encoding: gzip\r\n\r\nxx',
}


def one(c, number):
    try:
        data = b''
        while True:
            more = c.recv(65536)
            if not more:
                return
            data += more
            while b'\r\n\r\n' in data:
                head, data = data.split(b'\r\n\r\n', 1)
                path = head.split(b' ')[1]
                answer = ANSWERS.get(path, OK)
                c.sendall(answer.replace(b'\r\n', b'\r\nx-conn: %d\r\n' % number, 1))
    except (OSError, IndexError):
        pass


def start_server():
    """A server of one run; its connections are numbered."""
    server = socket.create_server(('127.0.0.1', 0))
    numbers = itertools.count(1)

    def serve():
        while True:
            conn = server.accept()[0]
            threading.Thread(target=one, args=(conn, next(numbers)), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    return server.getsockname()[1]


def get(path=b'/', extra=b''):
    return b'GET ' + path + b' HTTP/1.1\r\nhost: a\r\n' + extra + b'\r\n'


POST = b'POST / HTTP/1.1\r\nhost: a\r\ntransfer-encoding: chunked\r\n\r\n'
CLIENT = {
    'ok': get(), 'bad': get(b'/\xe9'), 'ws': get(extra=b'upgrade: websocket\r\nconnection: upgrade\r\n'),
    'refused': get(b'/\x01'), 'chunk': POST + b'zz\r\n', 'trailer': POST + b'0\r\nb ad\r\n\r\n',
    'old': b'GET / HTTP/1.0\r\nconnection: keep-alive\r\ncontent-length: 1\r\n\r\nx',
    'te': get(extra=b'transfer-encoding: gzip\r\n'), 'two': get(b'/\xe9') + get(),
    'h2': b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\4\0\0\0\0\0',
    'vio': get(b'/vio'), 'badhead': get(b'/badhead'), 'badchunk': get(b'/badchunk'),
    'badtrailer': get(b'/badtrailer'), 'rte': get(b'/te'),
}


def sequences(kinds):
    rnd = random.Random(SEED)
    fixed = [[k, 'ok', k, 'ok', k, 'ok'] for k in kinds]
    return fixed + [[rnd.choice(kinds) for _ in range(6)] for _ in range(14)]


def free_port():
    s = socket.create_server(('127.0.0.1', 0))
    port = s.getsockname()[1]
    s.close()
    return port


def answer(sock, data):
    """One exchange; the rest of a burst is taken along."""
    sock.sendall(data)
    got = b''
    sock.settimeout(.5)
    try:
        while True:
            more = sock.recv(4096)
            if not more:
                return got + b'<end>'
            got += more
            sock.settimeout(.05)
    except socket.timeout:
        return got
    except OSError as error:
        return got + type(error).__name__.encode()


def brief(got):
    lines = re.findall(rb'HTTP/1\.\d \d+|x-conn: \d+|connection: close|<end>|Error', got, re.I)
    return b'|'.join(lines) or got[:12]


def run(binary, side, kinds, extra, violations):
    port, server = free_port(), start_server()
    cli, config, output = (f'{DIR}/{port}.{end}' for end in ('s', 'cfg', 'log'))
    with open(config, 'w') as f:
        f.write(f'''global
 log stdout format raw local0
 stats socket {cli} level admin
 {extra}
defaults
 mode http
 log global
 {violations}
 timeout client 2s
 timeout server 2s
 timeout connect 1s
frontend f
 bind 127.0.0.1:{port}
 tcp-request connection track-sc0 src table t
 log-format "%ST %ts %[fc_glitches] %[bc_glitches] %[sc0_glitch_cnt(t)]"
 default_backend b
backend b
 http-reuse always
 server s 127.0.0.1:{server}
backend t
 stick-table type ip size 10 expire 10m store glitch_cnt
''')
    with open(output, 'w') as log:
        process = subprocess.Popen([binary, '-db', '-f', config], stdout=log, stderr=subprocess.STDOUT)
    out = []
    try:
        time.sleep(.5)
        for sequence in sequences(kinds):
            sock = socket.create_connection(('127.0.0.1', port))
            seen = []
            for kind in sequence:
                got = answer(sock, CLIENT[kind])
                seen.append((kind, brief(got)))
                if got.endswith((b'<end>', b'Error')):
                    break
            sock.close()
            out.append(seen)
        cli_sock = socket.socket(socket.AF_UNIX)
        cli_sock.connect(cli)
        cli_sock.sendall(b'show table t\n')
        table = b''
        while more := cli_sock.recv(9999):
            table += more
        out.append(re.findall(rb'glitch_cnt=\d+', table))
    except OSError as error:
        out.append(repr(error))
    finally:
        process.terminate()
        process.wait(10)
    with open(output, errors='replace') as f:
        logs = [re.sub(r'\(\d+\)|\[\d+\]|/tmp/\S+', 'X', line) for line in f.read().splitlines()
                if not line.startswith(('[NOTICE]', '[WARNING]'))]
    return out, logs


UNSAFE = 'option accept-unsafe-violations-in-http-request\n option accept-unsafe-violations-in-http-response'
FE = ['ok', 'bad', 'ws', 'refused', 'chunk', 'trailer', 'old', 'te', 'two', 'h2']
BE = ['ok', 'vio', 'badhead', 'badchunk', 'badtrailer', 'rte']
CASES = [(side, kinds, threshold, violations) for side, kinds in (('fe', FE), ('be', BE))
         for threshold in (0, 1, 2, 4, 8) for violations in (UNSAFE, '')]
differences = 0
def both(pool, case):
    side, kinds, threshold, violations = case
    extra = f'tune.h1.{side}.glitches-threshold {threshold}' if threshold else ''
    return [pool.submit(run, binary, side, kinds, extra, violations) for binary in (REF, OURS)]


with ThreadPoolExecutor(10) as pool:
    futures = [both(pool, case) for case in CASES]
    for (side, _, threshold, violations), (first, second) in zip(CASES, futures):
        a, b = first.result(), second.result()
        wrong = [(x, y) for x, y in zip(a[0], b[0]) if x != y]
        lines = [(x, y) for x, y in zip(a[1], b[1]) if x != y]
        extra_lines = len(a[1]) - len(b[1])
        count = len(wrong) + len(lines) + abs(extra_lines)
        differences += count
        print(side, threshold, 'unsafe' if violations else 'strict', 'same' if not count else
              f'DIFF exchanges={len(wrong)} log={len(lines)} log-length={extra_lines}', f'log-lines={len(a[1])}')
        for x, y in wrong[:2]:
            print('  ref ', x, '\n  ours', y)
        for x, y in lines[:2]:
            print('  ref  log', x, '\n  ours log', y)
print('differences:', differences)
