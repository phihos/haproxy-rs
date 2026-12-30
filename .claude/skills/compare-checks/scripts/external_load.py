#!/usr/bin/env python3
"""Many external checks at once: runs a second, CPU of the proxy and of the scripts, the longest
waits of requests beside them, and what was recorded. Once per proxy, under `nice`, 10 s is enough.

    external_load.py BINARY [servers] [seconds] [kind] [threads]

kind: hang (ignores TERM and sleeps 2s: every result must be a timeout), quick (exit 0), exit3,
slow (sleeps 0.3s). `inter 1s`, so 600 servers with `quick` or `exit3` ask for 600 runs a second.
"""
import os, socket, subprocess, sys, tempfile, time, collections, signal
binary = sys.argv[1]; count = int(sys.argv[2]); seconds = float(sys.argv[3]); kind = sys.argv[4]
threads = int(sys.argv[5]) if len(sys.argv) > 5 else 4
body = {'hang': "trap '' TERM\n/bin/sleep 2\n", 'quick': 'exit 0\n', 'exit3': 'exit 3\n',
        'slow': '/bin/sleep 0.3\n'}[kind]
def port():
    s = socket.socket(); s.bind(('127.0.0.1', 0)); p = s.getsockname()[1]; s.close(); return p
with tempfile.TemporaryDirectory(prefix='ecl-') as tmp:
    with open(tmp + '/s', 'w') as f:
        f.write('#!/bin/sh\necho x >>%s/runs\n%s' % (tmp, body))
    os.chmod(tmp + '/s', 0o755)
    open(tmp + '/runs', 'w').close()
    p = port()
    cfg = ('global\n  external-check\n  insecure-fork-wanted\n  chroot /\n  nbthread %d\n'
           '  stats socket %s/sock level admin\n'
           'defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n'
           'frontend f\n  bind 127.0.0.1:%d\n  http-request return status 200\n'
           'backend b\n  option external-check\n  option log-health-checks\n  external-check command %s/s\n'
           '  default-server check inter 1s\n' % (threads, tmp, p, tmp))
    cfg += ''.join('  server s%d 127.0.0.1:%d\n' % (i, p) for i in range(count))
    open(tmp + '/c.cfg', 'w').write(cfg)
    err = open(tmp + '/err', 'w')
    proc = subprocess.Popen([binary, '-f', tmp + '/c.cfg', '-db'], stdout=err, stderr=err)
    start = time.monotonic()
    lat = []
    def cpu():
        f = open('/proc/%d/stat' % proc.pid).read().rsplit(')', 1)[1].split()
        hz = os.sysconf('SC_CLK_TCK')
        return (int(f[11]) + int(f[12])) / hz, (int(f[13]) + int(f[14])) / hz, int(f[7])
    time.sleep(0.3)
    while time.monotonic() - start < seconds:
        t = time.monotonic()
        try:
            c = socket.create_connection(('127.0.0.1', p), 10)
            c.sendall(b'GET / HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\r\n')
            c.recv(100); c.close()
            lat.append(time.monotonic() - t)
        except OSError:
            lat.append(99.0)
        time.sleep(0.02)
    own, children, faults = cpu()
    s = socket.socket(socket.AF_UNIX); s.connect(tmp + '/sock'); s.sendall(b'show stat\n')
    out = b''
    while True:
        d = s.recv(65536)
        if not d: break
        out += d
    s.close()
    rows = [l.split(',') for l in out.decode().splitlines() if l.startswith('b,s')]
    head = out.decode().splitlines()[0].lstrip('# ').split(',')
    st = collections.Counter((r[head.index('check_status')], r[head.index('check_code')]) for r in rows)
    ran = sum(1 for _ in open(tmp + '/runs'))
    proc.send_signal(signal.SIGTERM); proc.wait()
    time.sleep(2.2)
    log = open(tmp + '/err').read()
    n = collections.Counter()
    for l in log.splitlines():
        if 'Health check for server' in l:
            n[l.split('reason: ')[1].split(',')[0]] += 1
        elif l.startswith('[ALERT]'):
            n['ALERT'] += 1
    lat.sort()
    print('runs/s %.0f cpu %.2f faults %d children %.2f requests %d p50 %.1fms p99 %.1fms max %.0fms' % (
        ran / seconds, own, faults, children, len(lat), 1000 * lat[len(lat) // 2], 1000 * lat[len(lat) * 99 // 100], 1000 * lat[-1]))
    print(' log', dict(n))
    print(' stat', dict(st.most_common(8)))
