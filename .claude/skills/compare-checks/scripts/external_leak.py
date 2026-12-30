#!/usr/bin/env python3
"""What many runs of external checks leave behind: memory, descriptors, threads and processes of
the proxy, sampled while it runs, and what is left of the scripts after it has ended.

    external_leak.py BINARY [seconds] [kind] [threads]

kind: quick (exit 0), missing (no such program), hang (killed at the time limit), script (no
interpreter line). 300 servers at `inter 200ms` ask for 1500 runs a second: 30 s are some ten
thousand checks. Once per proxy; `missing` and `quick` are where they differ in cost.
"""
import os, subprocess, sys, tempfile, time, signal
binary = sys.argv[1]; seconds = float(sys.argv[2]); kind = sys.argv[3]
threads = int(sys.argv[4]) if len(sys.argv) > 4 else 4
body = {'quick': '#!/bin/sh\nexit 0\n', 'script': 'exit 0\n', 'hang': '#!/bin/sh\nexec /bin/sleep 30\n',
        'missing': None}[kind]
with tempfile.TemporaryDirectory(prefix='ecx-') as tmp:
    if body is not None:
        with open(tmp + '/s', 'w') as f:
            f.write(body)
        os.chmod(tmp + '/s', 0o755)
    cfg = ('global\n  external-check\n  insecure-fork-wanted\n  chroot /\n  nbthread %d\n'
           'defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n'
           'frontend f\n  bind unix@%s/fe\nbackend b\n  option external-check\n  external-check command %s/s\n'
           '  default-server check inter 200ms\n' % (threads, tmp, tmp))
    cfg += ''.join('  server s%d 127.0.0.1:1\n' % i for i in range(300))
    open(tmp + '/c.cfg', 'w').write(cfg)
    err = open(tmp + '/err', 'w')
    proc = subprocess.Popen([binary, '-f', tmp + '/c.cfg', '-db'], stdout=err, stderr=err)

    def sample():
        status = dict(l.split(':', 1) for l in open('/proc/%d/status' % proc.pid).read().splitlines())
        children = zombies = 0
        for name in os.listdir('/proc'):
            if not name.isdigit():
                continue
            try:
                f = open('/proc/%s/stat' % name).read().rsplit(')', 1)[1].split()
            except OSError:
                continue
            if int(f[1]) == proc.pid:
                children += 1
                zombies += f[0] == 'Z'
        return 'rss %s fds %d threads %s children %d zombies %d' % (
            status['VmRSS'].strip(), len(os.listdir('/proc/%d/fd' % proc.pid)),
            status['Threads'].strip(), children, zombies)
    time.sleep(0.5)
    if proc.poll() is not None:
        sys.exit(open(tmp + '/err').read()[:2000])
    start = time.monotonic()
    for at in (2, seconds / 3, seconds * 2 / 3, seconds):
        time.sleep(max(0, start + at - time.monotonic()))
        print('at %4.0fs %s' % (at, sample()))
    f = open('/proc/%d/stat' % proc.pid).read().rsplit(')', 1)[1].split()
    hz = os.sysconf('SC_CLK_TCK')
    print('cpu %.2f faults %s alerts %d' % ((int(f[11]) + int(f[12])) / hz, f[7],
          sum(l.startswith('[ALERT]') and 'exec' in l for l in open(tmp + '/err'))))
    proc.send_signal(signal.SIGTERM); proc.wait()
    # Those which were left running are the script's to end.
    left = subprocess.run(['pgrep', '-f', tmp], capture_output=True, text=True).stdout.split()
    for pid in left:
        os.kill(int(pid), signal.SIGKILL)
