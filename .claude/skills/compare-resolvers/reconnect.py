#!/usr/bin/env python3
"""reconnect.py BINARY... [--seconds 15] [--only WAY] [--resolve 100ms] [--extra words]

How often a `nameserver tcp@` line, plain and with `ssl`, is connected to when
the name server fails in one WAY: `close` (at once), `reset`, `stall` (reads
nothing, says nothing), `junk` (random bytes, then closes), `hello` (reads what
is sent first, then closes), `answer-close` (answers one query, then closes) and
`mute` (TLS done, queries read, no answer). Prints per binary the connections,
their count in each fifth of the run, and how many are open at once. Run the
reference twice first."""
import atexit, os, random, shutil, socket, ssl, struct, subprocess, sys, tempfile, threading, time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dns
from run import Proxy


def option(name, default):
    if name in sys.argv:
        at = sys.argv.index(name)
        value = sys.argv[at + 1]
        del sys.argv[at:at + 2]
        return value
    return default


SECONDS = float(option('--seconds', 15))
ONLY = option('--only', None)
RESOLVE = option('--resolve', '100ms')
EXTRA = option('--extra', '')
BINARIES = [os.path.abspath(a) for a in sys.argv[1:]]
WORK = tempfile.mkdtemp(prefix='reconnect.')
atexit.register(shutil.rmtree, WORK, True)
subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2',
                '-keyout', f'{WORK}/key', '-out', f'{WORK}/crt', '-subj', '/CN=dns.example'],
               check=True, capture_output=True)


class NameServer:
    def __init__(self, way, tls):
        self.way, self.tls = way, tls
        self.times, self.open, self.most, self.ends = [], 0, 0, {}
        self.lock = threading.Lock()
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(f'{WORK}/crt', f'{WORK}/key')
        self.listen = socket.socket()
        self.listen.bind(('127.0.0.1', 0))
        self.listen.listen(1024)
        self.port = self.listen.getsockname()[1]
        self.held = []
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                connection = self.listen.accept()[0]
            except OSError:
                return
            with self.lock:
                self.times.append(time.time())
                self.open += 1
                self.most = max(self.most, self.open)
            threading.Thread(target=self.serve, args=(connection,), daemon=True).start()

    def ended(self, how):
        with self.lock:
            self.open -= 1
            self.ends[how] = self.ends.get(how, 0) + 1

    def serve(self, plain):
        way, how = self.way, 'we closed'
        try:
            if way == 'late-close':
                time.sleep(2)
            elif way == 'reset':
                plain.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
            elif way == 'stall':
                # Only the end of the connection is waited for.
                plain.setblocking(True)
                while True:
                    if not plain.recv(65536):
                        how = 'closed'
                        break
            elif way == 'junk':
                plain.sendall(os.urandom(random.randrange(1, 2000)))
            elif way == 'hello':
                plain.recv(4096)
            elif way in ('answer-close', 'mute'):
                s = self.context.wrap_socket(plain, server_side=True) if self.tls else plain
                plain = s
                held = b''
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        how = 'closed'
                        break
                    held += chunk
                    if way == 'answer-close' and len(held) >= 2 + struct.unpack('>H', held[:2])[0]:
                        query = dns.Query(held[2:2 + struct.unpack('>H', held[:2])[0]])
                        out = dns.reply(query, [dns.a(query.name, '10.1.2.3')])
                        s.sendall(struct.pack('>H', len(out)) + out)
                        break
        except ConnectionResetError:
            how = 'reset'
        except (OSError, ssl.SSLError):
            how = 'error'
        plain.close()
        self.ended(how)


def run(job):
    binary, way, tls, number = job
    ns = NameServer(way, tls)
    words = f'ssl verify none {EXTRA}' if tls else EXTRA
    config = ('global\n stats socket @cli@ level admin\ndefaults\n timeout connect 1s\n timeout client 1s\n'
              ' timeout server 1s\nresolvers r\n'
              f' nameserver n tcp@127.0.0.1:{ns.port} {words}\n'
              f' timeout resolve {RESOLVE}\n timeout retry {RESOLVE}\n hold valid 100ms\n'
              'backend b\n server s x.example:80 resolvers r init-addr none resolve-prefer ipv4\n')
    proxy = Proxy(binary, f'{WORK}/{number}', config)
    start = time.time()
    time.sleep(SECONDS)
    fds = len(os.listdir(f'/proc/{proxy.process.pid}/fd'))
    counts = ' '.join(proxy.cli('show resolvers r').split()[3:])
    times, most, ends = list(ns.times), ns.most, dict(ns.ends)
    open_now = ns.open
    proxy.stop()
    ns.listen.close()
    fifths = [sum(1 for t in times if i * SECONDS / 5 <= t - start < (i + 1) * SECONDS / 5) for i in range(5)]
    import re
    numbers = ' '.join(f'{k}={v}' for k, v in re.findall(r'(sent|snd_error|valid|cname|nx|timeout|other|invalid|truncated|outdated): (\d+)', counts)
                       if k in ('sent', 'snd_error', 'valid', 'timeout', 'other'))
    return (f'{way:12} {"tls" if tls else "plain":5} connections {len(times):4} fifths {fifths} most-open {most} '
            f'open {open_now} fds {fds} ends {ends} {numbers}')


WAYS = ['close', 'reset', 'stall', 'junk', 'hello', 'answer-close', 'mute', 'late-close']
jobs = [(way, tls) for way in WAYS if ONLY in (None, way) for tls in (False, True)]
with ThreadPoolExecutor(6) as pool:
    results = list(pool.map(run, [(b, w, t, i * 100 + j) for i, (w, t) in enumerate(jobs)
                                  for j, b in enumerate(BINARIES)]))
for i in range(len(jobs)):
    for j, b in enumerate(BINARIES):
        print(f'{os.path.basename(os.path.dirname(b)) or b:10.10} {results[i * len(BINARIES) + j]}')
