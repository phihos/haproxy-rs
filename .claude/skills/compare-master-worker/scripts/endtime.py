#!/usr/bin/env python3
"""How long an old worker lives after the signal, and when the master says so.

    endtime.py HAPROXY [LABEL] [-n RUNS] [--modes reload,usr1] [--conns 0,1,100]
               [--threads 1,8] [--extra none,lua+stats] [--strace]

`reload`: SIGUSR2 to the master; `cli`: `reload` on the master CLI, with how often
its answer already holds the `Former worker` line; `usr1`: SIGUSR1 to the worker itself. The idle
connections have made one request and wait. Times in ms from the signal, p50 and
p90, to the worker's exit (pidfd) and to the master's line about it. Run it
alone (quiet.sh), in a network namespace (it brings `lo` up itself). `--strace`
does one run of the first cell and leaves `strace -f -tt` of the old worker in
the directory it names."""
import argparse, fcntl, os, select, shutil, signal, socket, struct, subprocess, sys, tempfile, time

PORT = 18451


def lo_up():
    s = socket.socket()
    flags = struct.unpack('16sH14s', fcntl.ioctl(s, 0x8913, struct.pack('16sH14s', b'lo', 0, b'')))[1]
    fcntl.ioctl(s, 0x8914, struct.pack('16sH14s', b'lo', flags | 1, b''))
    s.close()


class Run:
    def __init__(self, binary, threads, extra, directory):
        g = 'global\n    nbthread %d\n' % threads
        if 'stats' in extra:
            g += '    stats socket unix@stats.sock level admin\n'
        if 'lua' in extra:
            open(directory + '/x.lua', 'w').write('core.register_init(function() end)\n')
            g += '    lua-load x.lua\n'
        open(directory + '/x.cfg', 'w').write(g + 'defaults\n    mode http\n    timeout client 60s\n'
            '    timeout server 60s\n    timeout connect 5s\n    timeout http-keep-alive 60s\n'
            'frontend f\n    bind 127.0.0.1:%d\n    http-request return status 200\n' % PORT)
        self.directory = directory
        self.p = subprocess.Popen([binary, '-W', '-S', 'unix@master.sock', '-f', 'x.cfg'], cwd=directory,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  env={'PATH': '/usr/bin:/bin'})
        self.fd = self.p.stdout.fileno()
        os.set_blocking(self.fd, False)
        self.buf = b''
        self.lines = []  # (time, line)
        self.worker = None
        self.ready()

    def read(self, timeout, also=()):
        r, _, _ = select.select([self.fd, *also], [], [], timeout)
        now = time.monotonic()
        if self.fd in r:
            data = os.read(self.fd, 65536)
            if not data:
                sys.exit('the master ended: %r' % self.lines[-5:])
            self.buf += data
            while b'\n' in self.buf:
                line, self.buf = self.buf.split(b'\n', 1)
                if b'Initializing new worker (' in line:
                    self.worker = int(line.split(b'Initializing new worker (')[1].split(b')')[0])
                self.lines.append((now, line))
        return r, now

    def ready(self):
        end = time.monotonic() + 10
        while not any(b'Loading success' in l for _, l in self.lines):
            if time.monotonic() > end:
                sys.exit('no Loading success: %r' % self.lines)
            self.read(1)

    def end(self):
        if self.p.poll() is None:
            self.p.send_signal(signal.SIGTERM)
        try:
            self.p.wait(10)
        except subprocess.TimeoutExpired:
            self.p.kill()
        self.p.stdout.close()


def idle(n):
    conns = []
    for _ in range(n):
        c = socket.create_connection(('127.0.0.1', PORT), 5)
        c.sendall(b'GET / HTTP/1.1\r\nHost: x\r\n\r\n')
        conns.append(c)
    for c in conns:
        got = b''
        while b'\r\n\r\n' not in got:
            got += c.recv(4096) or sys.exit('closed')
    return conns


def one(run, mode, n, strace=None):
    conns = idle(n)
    old = run.worker
    pidfd = os.pidfd_open(old)
    tracer = None
    if strace:
        tracer = subprocess.Popen(['strace', '-f', '-tt', '-p', str(old), '-o', strace])
        time.sleep(0.5)
    time.sleep(0.005)
    run.lines.clear()
    start = time.monotonic()
    cli = None
    if mode == 'reload':
        run.p.send_signal(signal.SIGUSR2)
    elif mode == 'cli':
        cli = socket.socket(socket.AF_UNIX)
        cli.connect(run.directory + '/master.sock')
        cli.sendall(b'reload\n')
    else:
        os.kill(old, signal.SIGUSR1)
    word = b'Current worker (%d)' % old if mode == 'usr1' else b'Former worker (%d)' % old
    gone = said = ready = answered = None
    reply = b''
    while gone is None or said is None or (cli and answered is None):
        if time.monotonic() - start > 10:
            sys.exit('not ended: gone %s said %s %r' % (gone, said, run.lines))
        also = ([pidfd] if gone is None else []) + ([cli] if cli and answered is None else [])
        r, now = run.read(1, also)
        if cli and cli in r:
            data = cli.recv(65536)
            reply += data
            answered = answered if data else now - start
        ready = ready or next((t - start for t, l in run.lines if b'Loading success' in l), None)
        if pidfd in r:
            gone = now - start
        said = said or next((t - start for t, l in run.lines if word in l), None)
    if mode != 'usr1':
        run.ready()
    os.close(pidfd)
    for c in conns:
        c.close()
    if tracer:
        tracer.wait(10)
    # What the master's `Loading success` leaves the old worker, and whether the answer to `reload` holds the line.
    after = (gone - ready) * 1000 if ready is not None else 0
    left = (answered - ready) * 1000 if answered is not None and ready is not None else 0
    return gone * 1000, said * 1000, after, (answered or 0) * 1000, word in reply, left


def main():
    a = argparse.ArgumentParser()
    a.add_argument('binary')
    a.add_argument('label', nargs='?')
    a.add_argument('-n', type=int, default=200)
    a.add_argument('--modes', default='reload,usr1')
    a.add_argument('--conns', default='0,1,100')
    a.add_argument('--threads', default='1,8')
    a.add_argument('--extra', default='none,lua+stats')
    a.add_argument('--strace', action='store_true')
    o = a.parse_args()
    try:
        lo_up()
    except OSError:
        pass
    binary = os.path.abspath(o.binary)
    directory = tempfile.mkdtemp(prefix='endtime-')
    try:
        for extra in o.extra.split(','):
            for threads in map(int, o.threads.split(',')):
                for mode in o.modes.split(','):
                    for n in map(int, o.conns.split(',')):
                        run, times = None, []
                        for _ in range(1 if o.strace else o.n):
                            run = run or Run(binary, threads, extra, directory)
                            times.append(one(run, mode, n, o.strace and directory + '/strace'))
                            if mode == 'usr1':
                                run.p.wait(10)
                                run.end()
                                run = None
                        if run:
                            run.end()
                        if o.strace:
                            print('strace in', directory + '/strace', times)
                            return
                        q = lambda i, p: sorted(t[i] for t in times)[int(p * (len(times) - 1))]
                        held = sum(t[4] for t in times)
                        more = {'reload': '  after ready %6.2f/%6.2f' % (q(2, .5), q(2, .9)),
                                'cli': '  after ready %6.2f/%6.2f  answer %6.2f/%6.2f, after ready p10 %.2f p50 %.2f  holds the line %d/%d' % (
                                    q(2, .5), q(2, .9), q(3, .5), q(3, .9), q(5, .1), q(5, .5), held, len(times))}.get(mode, '')
                        print('%-6s %-6s t=%d conns=%-3d %-9s exit %6.2f/%6.2f  line %6.2f/%6.2f%s' % (
                            o.label or '', mode, threads, n, extra, q(0, .5), q(0, .9), q(1, .5), q(1, .9), more),
                            flush=True)
    finally:
        if not o.strace:
            shutil.rmtree(directory, ignore_errors=True)


main()
