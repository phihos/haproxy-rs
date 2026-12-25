#!/usr/bin/env python3
"""Many checked servers on several threads: CPU, descriptors, the spread of checks, and
connections left behind by peers which stall, drip or never stop.

    python3 -B load.py BINARY [servers] [seconds] [kind] [threads]

kind: ok (default), hang, flood, drip, close, mixed
"""
import os, selectors, signal, socket, struct, subprocess, sys, tempfile, time, random

binary = sys.argv[1]
count = int(sys.argv[2]) if len(sys.argv) > 2 else 1000
seconds = float(sys.argv[3]) if len(sys.argv) > 3 else 8
kind = sys.argv[4] if len(sys.argv) > 4 else 'ok'
threads = int(sys.argv[5]) if len(sys.argv) > 5 else 4
OK = b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n'

sel = selectors.DefaultSelector()
listener = socket.socket()
listener.bind(('127.0.0.1', 0))
listener.listen(4096)
listener.setblocking(False)
port = listener.getsockname()[1]
sel.register(listener, selectors.EVENT_READ, None)
accepts = []
alive = {}
most = 0

with tempfile.TemporaryDirectory() as tmp:
    servers = ''.join('  server s%d 127.0.0.1:%d\n' % (i, port) for i in range(count))
    with open(tmp + '/c.cfg', 'w') as f:
        f.write('global\n  nbthread %d\n  stats socket %s/sock level admin\ndefaults\n  mode http\n'
                '  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n  timeout check 500ms\n'
                'backend b\n  option httpchk\n  http-check expect string nothing-says-this\n'
                '  default-server check inter 1s\n%s' % (threads, tmp, servers)
                if kind in ('flood', 'drip') else
                'global\n  nbthread %d\n  stats socket %s/sock level admin\ndefaults\n  mode http\n'
                '  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n  timeout check 500ms\n'
                'backend b\n  option httpchk\n  default-server check inter 1s\n%s' % (threads, tmp, servers))
    start = time.monotonic()
    proc = subprocess.Popen([binary, '-f', tmp + '/c.cfg', '-db'], stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)

    def gone(conn):
        sel.unregister(conn)
        alive.pop(conn, None)
        conn.close()

    fds = []
    next_look = start + 1
    while time.monotonic() < start + seconds:
        for key, events in sel.select(0.01):
            conn = key.fileobj
            if conn is listener:
                try:
                    while True:
                        c, _ = listener.accept()
                        c.setblocking(False)
                        k = kind if kind != 'mixed' else random.choice(['ok', 'hang', 'flood', 'drip', 'close'])
                        alive[c] = [k, 0, time.monotonic()]
                        sel.register(c, selectors.EVENT_READ, None)
                        accepts.append(time.monotonic() - start)
                except BlockingIOError:
                    pass
                continue
            state = alive.get(conn)
            if state is None:
                continue
            try:
                if events & selectors.EVENT_READ:
                    data = conn.recv(65536)
                    if not data:
                        gone(conn)
                        continue
                    k = state[0]
                    if k == 'ok':
                        conn.send(OK)
                    elif k == 'close':
                        gone(conn)
                    elif k == 'flood':
                        conn.send(b'HTTP/1.1 200 OK\r\nContent-Length: 99999999\r\n\r\n')
                        sel.modify(conn, selectors.EVENT_READ | selectors.EVENT_WRITE, None)
                    elif k == 'drip':
                        sel.modify(conn, selectors.EVENT_READ | selectors.EVENT_WRITE, None)
                elif events & selectors.EVENT_WRITE:
                    if state[0] == 'flood':
                        conn.send(b'y' * 8192)
                    elif time.monotonic() - state[2] > 0.05:
                        state[2] = time.monotonic()
                        if state[1] < len(OK) - 1:
                            conn.send(OK[state[1]:state[1] + 1])
                            state[1] += 1
            except (ConnectionResetError, BrokenPipeError):
                gone(conn)
            except BlockingIOError:
                pass
        most = max(most, len(alive))
        if time.monotonic() > next_look:
            next_look += 1
            fds.append(len(os.listdir('/proc/%d/fd' % proc.pid)))
    stat = open('/proc/%d/stat' % proc.pid).read().rsplit(')', 1)[1].split()
    cpu = (int(stat[11]) + int(stat[12])) / os.sysconf('SC_CLK_TCK')
    rss = [l for l in open('/proc/%d/status' % proc.pid) if l.startswith('VmRSS')][0].split()[1]
    with socket.socket(socket.AF_UNIX) as s:
        s.connect(tmp + '/sock')
        s.sendall(b'show stat b 4 -1\n')
        out = b''
        while True:
            d = s.recv(65536)
            if not d:
                break
            out += d
    rows = out.decode().splitlines()
    names = rows[0][2:].split(',')
    seen = {}
    for row in rows[1:]:
        v = dict(zip(names, row.split(',')))
        if v.get('svname', '').startswith('s'):
            key = (v['status'].split(' ')[0], v['check_status'].lstrip('* '))
            seen[key] = seen.get(key, 0) + 1
    began = time.monotonic()
    proc.send_signal(signal.SIGUSR1)
    try:
        proc.wait(5)
        stopped = '%.2fs' % (time.monotonic() - began)
    except subprocess.TimeoutExpired:
        proc.kill()
        stopped = 'no'
    # Checks a second, and how evenly the second half of the run spreads over tenths.
    late = [a for a in accepts if a > seconds / 2]
    tenths = [0] * 10
    for a in late:
        tenths[int(a * 10) % 10] += 1
    print('checks %d, %.0f/s; open at once at most %d; fds %s; cpu %.2fs of %.0fs; rss %sk'
          % (len(accepts), len(late) / (seconds / 2), most, fds, cpu, seconds, rss))
    print('by tenth of a second', tenths)
    print('states', seen)
    print('soft stop', stopped)
