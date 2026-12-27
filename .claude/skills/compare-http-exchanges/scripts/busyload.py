"""How long newcomers wait on a thread which has work: a new HTTP/1 and HTTP/2 connection, a new TLS one, a command on
the stats socket and a health check, while other clients keep the proxy at work.

    busyload.py BINARY ORIGIN [--kind h2,h1,pipe,down,up,tcp,tls] [--conns 20] [--batch 10] [--threads 1] [--seconds 10]

ORIGIN is a haproxy (the reference) which serves as the server of the transfers (`mode haterm`). One proxy per kind, so
kinds do not disturb each other. Prints median and longest waiting time in ms per newcomer, the processor time of the
proxy and what the busy clients got done. Times depend on the machine: run builds in turns, never side by side. The
clients need processor time too: they run in processes of their own, and their work is printed beside the proxy's.
"""
import argparse, multiprocessing, os, select, shutil, socket, ssl, struct, subprocess, sys, tempfile, threading, time

def listening(port, process):
    """Waits until `process` takes connections on `port`."""
    for _ in range(200):
        if process.poll() is not None:
            sys.exit('a proxy ended early')
        try:
            socket.create_connection(('127.0.0.1', port), 1).close()
            return
        except OSError:
            time.sleep(.05)
    sys.exit('a proxy does not listen')

def port_of():
    s = socket.socket(); s.bind(('127.0.0.1', 0)); p = s.getsockname()[1]; s.close(); return p

def frame(t, f, s, b=b''):
    return struct.pack('>I', len(b))[1:] + bytes([t, f]) + struct.pack('>I', s) + b

HEAD = b'\x82\x84\x86\x41\x01a'
PREFACE = b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n' + frame(4, 0, 0)

def busy(kind, port, conns, batch, stop, done):
    """One process of busy clients. A request is only replaced by the next once all of it has left."""
    if kind == 'tls':
        ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
        def one():
            while not stop.value:
                try:
                    with ctx.wrap_socket(socket.create_connection(('127.0.0.1', port), 10)) as s:
                        with done.get_lock(): done.value += 1
                except OSError:
                    time.sleep(.01)
        ts = [threading.Thread(target=one, daemon=True) for _ in range(conns)]
        [t.start() for t in ts]; [t.join(20) for t in ts]
        return
    ep = select.epoll(); state = {}
    for _ in range(conns):
        s = socket.create_connection(('127.0.0.1', port)); s.setblocking(False)
        first = PREFACE if kind == 'h2' else b''
        state[s.fileno()] = c = {'s': s, 'out': memoryview(first), 'sid': 1, 'owed': 0, 'left': 0}
        ep.register(s.fileno(), select.EPOLLIN | select.EPOLLOUT)
    get = b'GET / HTTP/1.1\r\nHost: a\r\n\r\n'
    chunk = bytes(65536); total = 1 << 30; got = 0
    while not stop.value:
        for fd, ev in ep.poll(.2):
            c = state[fd]
            try:
                if ev & select.EPOLLIN:
                    data = c['s'].recv(262144)
                    if not data: ep.unregister(fd); continue
                    if kind not in ('h1', 'pipe'):
                        got += len(data)
                    else:
                        # Answers instead of bytes.
                        got += data.count(b'HTTP/1.1 200')
                        c['owed'] -= data.count(b'HTTP/1.1 200')
                        if c['owed'] <= 0 and not len(c['out']): ep.modify(fd, select.EPOLLIN | select.EPOLLOUT)
                if ev & select.EPOLLOUT:
                    if not len(c['out']):
                        if kind == 'h2':
                            b = b''.join(frame(1, 5, c['sid'] + 2 * k, HEAD) for k in range(batch)); c['sid'] += 2 * batch
                            c['out'] = memoryview(b + frame(8, 0, 0, struct.pack('>I', 1000 * batch)))
                        elif kind in ('h1', 'pipe'):
                            if c['owed'] > 0: ep.modify(fd, select.EPOLLIN); continue
                            n = batch if kind == 'pipe' else 1
                            c['out'] = memoryview(get * n); c['owed'] = n
                        elif kind in ('down', 'tcp'):
                            if c['owed']: ep.modify(fd, select.EPOLLIN); continue
                            c['owed'] = 1
                            c['out'] = memoryview(b'GET /?s=%d HTTP/1.1\r\nHost: a\r\n\r\n' % (1 << 40))
                        elif kind == 'up':
                            if not c['left']:
                                c['left'] = total
                                c['out'] = memoryview(b'POST / HTTP/1.1\r\nHost: a\r\nContent-Length: %d\r\n\r\n' % total)
                            else:
                                c['out'] = memoryview(chunk)[:min(len(chunk), c['left'])]; c['left'] -= len(c['out'])
                    sent = c['s'].send(c['out']); c['out'] = c['out'][sent:]
                    if kind == 'up': got += sent
            except BlockingIOError: pass
            except OSError: ep.unregister(fd)
        with done.get_lock(): done.value += got
        got = 0

def checks(listener, times):
    """The server of the health check: how long from its accept until the proxy has closed."""
    while True:
        try:
            s, _ = listener.accept()
        except OSError:
            return
        t = time.time(); s.settimeout(20)
        try:
            if s.recv(4096):
                s.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
                while s.recv(4096): pass
        except OSError:
            pass
        times.append((t, (time.time() - t) * 1000))
        s.close()

def answered(s, h2):
    """Reads until the answer begins: over HTTP/2 its HEADERS, not the SETTINGS which come at once."""
    data = b''
    while True:
        more = s.recv(65536)
        if not more:
            raise OSError('closed')
        data += more
        if not h2:
            return
        while len(data) >= 9:
            end = 9 + int.from_bytes(data[:3], 'big')
            if data[3] == 1:
                return
            if len(data) < end:
                break
            data = data[end:]

def waited(address, send, ctx=None):
    t = time.time()
    try:
        s = socket.socket(socket.AF_UNIX) if isinstance(address, str) else socket.socket()
        s.settimeout(20); s.connect(address)
        if ctx: s = ctx.wrap_socket(s)
        s.sendall(send); answered(s, send.startswith(PREFACE))
        s.close()
    except (TimeoutError, OSError):
        return 20000.0
    return (time.time() - t) * 1000

def cpu_ms(pid):
    f = open(f'/proc/{pid}/stat').read().rsplit(')', 1)[1].split()
    return (int(f[11]) + int(f[12])) * 1000 / os.sysconf('SC_CLK_TCK')

def pem(directory):
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', '/CN=a',
                    '-keyout', directory + '/k', '-out', directory + '/c'], check=True, capture_output=True)
    open(directory + '/pem', 'w').write(open(directory + '/c').read() + open(directory + '/k').read())
    return directory + '/pem'

def run(a, kind, origin_port, crt, directory):
    ports = [port_of() for _ in range(4)]
    listener = socket.socket(); listener.bind(('127.0.0.1', 0)); listener.listen(128)
    stats = directory + '/sock'
    config = f'''global
  nbthread {a.threads}
  stats socket {stats}
defaults
  mode http
  timeout client 60s
  timeout server 60s
  timeout connect 5s
frontend h1
  bind 127.0.0.1:{ports[0]}
  {'http-request return status 200' if kind not in ('down', 'up') else 'default_backend origin'}
frontend h2
  bind 127.0.0.1:{ports[1]} proto h2
  http-request return status 200
frontend tls
  bind 127.0.0.1:{ports[2]} ssl crt {crt}
  http-request return status 200
backend origin
  server o 127.0.0.1:{origin_port}
listen t
  mode tcp
  bind 127.0.0.1:{ports[3]}
  server o 127.0.0.1:{origin_port}
backend checked
  option httpchk
  server c 127.0.0.1:{listener.getsockname()[1]} check inter 200
'''
    open(directory + '/conf', 'w').write(config)
    times = []
    threading.Thread(target=checks, args=(listener, times), daemon=True).start()
    proxy = subprocess.Popen([a.binary, '-db', '-f', directory + '/conf'], stdout=subprocess.DEVNULL,
                             stderr=open(directory + '/err', 'w'))
    workers = []
    try:
        listening(ports[2], proxy)
        time.sleep(.3)
        stop = multiprocessing.Value('b', 0, lock=False); done = multiprocessing.Value('q', 0)
        port = ports[1] if kind == 'h2' else ports[2] if kind == 'tls' else ports[3] if kind == 'tcp' else ports[0]
        if kind != 'idle' and a.conns:
            n = min(2, a.conns)
            workers = [multiprocessing.Process(target=busy, args=(kind, port, a.conns // n, a.batch, stop, done),
                                               daemon=True) for _ in range(n)]
            [w.start() for w in workers]
            time.sleep(2)
        context = ssl.create_default_context(); context.check_hostname = False; context.verify_mode = ssl.CERT_NONE
        newcomers = {'h1': (('127.0.0.1', ports[0]), b'GET /?s=0 HTTP/1.1\r\nHost: a\r\n\r\n', None),
                     'h2': (('127.0.0.1', ports[1]), PREFACE + frame(1, 5, 1, HEAD), None),
                     'tls': (('127.0.0.1', ports[2]), b'GET / HTTP/1.1\r\nHost: a\r\n\r\n', context),
                     'cli': (stats, b'show info\n', None)}
        results = {name: [] for name in newcomers}
        del times[:]
        start, c0, mine, d0 = time.time(), cpu_ms(proxy.pid), os.times(), done.value
        while time.time() - start < a.seconds:
            for name, (address, send, ctx) in newcomers.items():
                results[name].append(waited(address, send, ctx))
            time.sleep(.05)
        took = time.time() - start
        cpu = (cpu_ms(proxy.pid) - c0) / took / 10
        rate = (done.value - d0) / took
        results['check'] = [t for _, t in times]
        stop.value = 1
        now = os.times()
        line = f'{kind:5} conns {a.conns} batch {a.batch} threads {a.threads}: cpu {cpu:3.0f}%'
        for name, r in results.items():
            r.sort()
            line += f' | {name} {r[len(r) // 2]:.0f}/{r[-1]:.0f} n={len(r)}' if r else f' | {name} none'
        if kind in ('h1', 'pipe'):
            line += f' | {rate:.0f} requests/s'
        elif kind in ('down', 'up', 'tcp', 'h2'):
            line += f' | {rate / 1e6:.0f} MB/s'
        elif kind == 'tls':
            line += f' | {rate:.0f} handshakes/s'
        print(line, flush=True)
    finally:
        for w in workers:
            w.join(3)
            if w.is_alive(): w.kill()
        proxy.kill(); proxy.wait(); listener.close()

def main():
    p = argparse.ArgumentParser()
    p.add_argument('binary'); p.add_argument('origin')
    p.add_argument('--kind', default='idle,h2,h1,pipe,down,up,tcp,tls')
    p.add_argument('--conns', type=int, default=20)
    p.add_argument('--batch', type=int, default=10, help='requests per write of an HTTP/2 or pipelining client')
    p.add_argument('--threads', type=int, default=1)
    p.add_argument('--seconds', type=float, default=10)
    a = p.parse_args()
    directory = tempfile.mkdtemp(prefix='busyload-')
    crt = pem(directory)
    origin_port = port_of()
    open(directory + '/origin', 'w').write(f'''global
  nbthread 1
defaults
  mode haterm
  timeout client 120s
frontend o
  bind 127.0.0.1:{origin_port}
''')
    origin = subprocess.Popen([a.origin, '-db', '-f', directory + '/origin'], stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL)
    try:
        listening(origin_port, origin)
        for kind in a.kind.split(','):
            run(a, kind, origin_port, crt, directory)
    finally:
        origin.kill(); origin.wait()
        shutil.rmtree(directory, ignore_errors=True)

if __name__ == '__main__':
    main()
