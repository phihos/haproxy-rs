#!/usr/bin/env python3
"""Many health checks with `check-reuse-pool` over TLS or FastCGI at once, and TLS peers
which stall: checks done, memory and descriptors.

    python3 -B reuse_load.py [KIND...]      # REF, OURS, N=200, T=12

KIND: tls, tls-h2 (the server is the reference with `bind ssl`), stall-hello (no TLS
answer), stall-request (TLS, then silence), stall-half (the answer cut off and the
writing side shut), fcgi, fcgi-hang, fcgi-close (a FastCGI application of the script).
"""
import asyncio, os, re, shutil, socket, ssl, struct, subprocess, sys, tempfile, threading, time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '../../../..'))
REF = os.environ.get('REF', '/home/user/upstream/ref/haproxy')
OURS = os.environ.get('OURS', os.path.join(ROOT, 'target/debug/haproxy'))
N, T = int(os.environ.get('N', 200)), int(os.environ.get('T', 12))


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def record(kind, ident, data):
    return struct.pack('>BBHHBB', 1, kind, ident, len(data), 0, 0) + data


def serve(kind, context, seen):
    """A server in a thread of its own; `seen` counts its connections now and ever."""
    port = free_port()

    async def handle(reader, writer):
        seen[0] += 1
        seen[1] += 1
        try:
            if kind == 'stall-hello':
                while await reader.read(65536):
                    pass
            elif kind.startswith('stall'):
                await reader.read(65536)
                if kind == 'stall-half':
                    writer.write(b'HTTP/1.1 200 OK\r\nContent-Le')
                    writer.transport.write_eof() if writer.can_write_eof() else None
                while await reader.read(65536):
                    pass
            else:
                while True:
                    head = await reader.readexactly(8)
                    _, what, ident, length, padding, _ = struct.unpack('>BBHHBB', head)
                    await reader.readexactly(length + padding)
                    if what == 9:
                        writer.write(record(10, 0, b'\x0f\x01FCGI_MPXS_CONNS0'))
                    elif what == 5 and not length:
                        if kind == 'fcgi-hang':
                            continue
                        writer.write(record(6, ident, b'Content-Type: text/plain\r\n\r\nok')
                                     + record(6, ident, b'') + record(3, ident, bytes(8)))
                        if kind == 'fcgi-close':
                            break
        except (OSError, asyncio.IncompleteReadError, ssl.SSLError):
            pass
        finally:
            seen[0] -= 1
            writer.close()

    started = threading.Event()

    def run():
        async def main():
            await asyncio.start_server(handle, '127.0.0.1', port, ssl=context, backlog=4096)
            started.set()
            await asyncio.Event().wait()
        asyncio.run(main())

    threading.Thread(target=run, daemon=True).start()
    started.wait()
    return port


def status(pid):
    rss = int(re.search(r'VmRSS:\s+(\d+)', open('/proc/%d/status' % pid).read())[1])
    return rss, len(os.listdir('/proc/%d/fd' % pid))


def load(kind, binary):
    work = tempfile.mkdtemp(prefix='reuseload')
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', '/CN=a',
                    '-keyout', work + '/k.pem', '-out', work + '/c.pem'], check=True, capture_output=True)
    open(work + '/s.pem', 'w').write(open(work + '/c.pem').read() + open(work + '/k.pem').read())
    seen, front = [0, 0], None
    line = 'ssl verify none'
    app = ''
    if kind in ('tls', 'tls-h2'):
        port = free_port()
        open(work + '/front.cfg', 'w').write(
            'defaults\n  mode http\n  timeout client 5s\nfrontend f\n  bind 127.0.0.1:%d ssl crt %s/s.pem alpn h2,http/1.1\n'
            '  http-request return status 200 content-type text/plain string ok\n' % (port, work))
        front = subprocess.Popen([REF, '-f', work + '/front.cfg', '-db'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        line += ' alpn h2' if kind == 'tls-h2' else ''
        time.sleep(0.4)
    elif kind.startswith('fcgi'):
        port = serve(kind, None, seen)
        line = 'proto fcgi'
        app = '  use-fcgi-app a\nfcgi-app a\n  docroot /\n'
    else:
        context = None
        if kind != 'stall-hello':
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(work + '/c.pem', work + '/k.pem')
        port = serve(kind, context, seen)
    reuse = '' if kind.startswith('stall') else ' check-reuse-pool'
    config = ('global\n  maxconn 4000\n  nbthread 4\n  stats socket %s/s.sock level admin\ndefaults\n  mode http\n'
              '  timeout connect 1s\n  timeout client 3s\n  timeout server 3s\n  timeout check 700ms\n'
              'backend b\n  option httpchk\n  http-check send meth GET uri / ver HTTP/1.1 hdr host a\n' % work)
    config += ''.join('  server s%d 127.0.0.1:%d %s check inter 400ms%s\n' % (i, port, line, reuse) for i in range(N))
    open(work + '/p.cfg', 'w').write(config + app)
    proxy = subprocess.Popen([binary, '-f', work + '/p.cfg', '-db'], stdout=subprocess.DEVNULL,
                             stderr=open(work + '/err', 'w'))
    try:
        time.sleep(4)
        if proxy.poll() is not None:
            print(kind, open(work + '/err').read()[:600])
            return
        first = status(proxy.pid)
        time.sleep(T - 4)
        last = status(proxy.pid)
        s = socket.socket(socket.AF_UNIX)
        s.connect(work + '/s.sock')
        s.sendall(b'show stat b 4 -1; show servers conn b\n')
        data = b''
        while True:
            d = s.recv(65536)
            if not d:
                break
            data += d
        lines = data.decode().splitlines()
        rows = [r.split(',') for r in lines if r.count(',') > 20]
        rows = [dict(zip(rows[0], r)) for r in rows[1:]]
        idle = sum(int(l.split()[14]) for l in lines if l.startswith('b/s'))
        total = lambda key: sum(int(r[key] or 0) for r in rows)
        states = {}
        for r in rows:
            key = r['status'].split()[0] + ' ' + r['check_status'].lstrip('* ')
            states[key] = states.get(key, 0) + 1
        cpu = sum(map(int, open('/proc/%d/stat' % proxy.pid).read().rsplit(') ', 1)[1].split()[11:13])) / os.sysconf('SC_CLK_TCK')
        print('%-13s %-4s %s handshakes=%d failed=%d idle=%d conns now/ever %d/%d rss %d->%d kB fds %d->%d cpu %.1fs' % (
            kind, 'ref' if binary == REF else 'ours', states, total('ssl_sess'), total('ssl_failed_handshake'), idle,
            seen[0], seen[1], first[0], last[0], first[1], last[1], cpu), flush=True)
    finally:
        proxy.kill()
        proxy.wait()
        if front:
            front.kill()
            front.wait()
        shutil.rmtree(work)


for kind in sys.argv[1:] or ['tls', 'tls-h2', 'stall-hello', 'stall-request', 'stall-half', 'fcgi', 'fcgi-hang', 'fcgi-close']:
    for binary in (REF, OURS):
        load(kind, binary)
