#!/usr/bin/env python3
"""Lists of expressions (`path -m reg -f`): CPU a look-up costs above a plain
request, and what a list ten times as long does under changes.

  regex_lists.py LABEL=BINARY...   all binaries run at once and are asked in
      turns, ROUNDS (15) times; the least CPU of a round counts. ROWS= picks
      lists (anchored1000 owasp1000 bots1000 nolit100 match1000 one two five
      eight fifty captures). Reference first; about a minute for five rows.
  regex_lists.py big BINARY        10,000 and 1,000 expressions: first look-up,
      subjects of 60 kB which repeat a literal, add-acl and del-acl between
      look-ups for 15 s, memory. Run once per binary.

Ports 21800 to 21900. Method: one process per binary stays up, so that a busy
moment of the machine hits all of them; single runs in turn had plain requests
between 2 and 18 us, and look-ups of -8 us."""
import os, random, socket, subprocess, sys, tempfile, time

D = tempfile.mkdtemp(prefix='regex-lists-')
ROUNDS = int(os.environ.get('ROUNDS', '15'))
SHORT = ('one', 'two', 'five', 'eight', 'fifty', 'captures')


def load():
    return open('/proc/loadavg').read().split()[0]


def cpu(pid):
    """Microseconds of CPU of all threads."""
    total = 0
    for task in os.listdir(f'/proc/{pid}/task'):
        total += int(open(f'/proc/{pid}/task/{task}/schedstat').read().split()[0])
    return total / 1e3


def memory(pid):
    for line in open(f'/proc/{pid}/status'):
        if line.startswith('VmRSS:'):
            return int(line.split()[1]) / 1024


def words(r, n):
    syl = ['ba', 'ko', 'mi', 'zu', 'te', 'ra', 'no', 'shi', 'pa', 'lu', 've', 'dro', 'gan', 'fix', 'qu', 'ex', 'or', 'im']
    return [''.join(r.choice(syl) for _ in range(r.randint(2, 4))) for _ in range(n)]


def lists():
    r = random.Random(5)
    w = words(r, 4000)
    anchored = [f'^/r{i}/[a-z]+[0-9]{{2}}$' for i in range(1000)]
    # the shapes of lists of attack patterns and of bad bots
    shapes = [lambda a, b: f'(?:{a}|{b})\\s*\\(', lambda a, b: f'\\b{a}\\b\\s+\\d+=', lambda a, b: f'{a}[^a-z]*=',
              lambda a, b: f'\\.{a[:4]}(\\?|$)', lambda a, b: f'<\\s*{a}[^>]*>', lambda a, b: f'{a}\\s+{b}']
    owasp = [shapes[i % 6](w[2 * i], w[2 * i + 1]) for i in range(1000)]
    bots = [w[2000 + i] + ('bot' if i % 3 == 0 else '[- ]?crawler' if i % 3 == 1 else '/[0-9.]+') for i in range(1000)]
    unlit = [f'^/[a-z]+[0-9]{{{3 + i % 7}}}x?[{chr(97 + i % 26)}-z]$' for i in range(100)]
    two = ['\\.(php|asp)$', '^/admin/.*\\.cgi']
    five = two + ['union.+select', '<script', 'etc/passwd']
    return {'anchored1000': (anchored, ''), 'owasp1000': (owasp, '-i'), 'bots1000': (bots, '-i'), 'nolit100': (unlit, ''),
            'match1000': ([f'^/q[0-9]*/r{i}/' for i in range(1000)], ''), 'one': (['^/api/v[0-9]+/'], ''), 'two': (two, '-i'),
            'five': (five, '-i'), 'eight': (five + ['\\.git/', 'xmlrpc', 'wp-login'], '-i'), 'fifty': (owasp[:50], '-i')}


GLOBAL = 'global\n maxconn 200\n{g}defaults\n mode http\n timeout connect 5s\n timeout client 30s\n timeout server 30s\n'


def start(binary, cfg, port):
    err = open(f'{D}/stderr', 'w')
    p = subprocess.Popen([binary, '-db', '-f', cfg], stdout=subprocess.DEVNULL, stderr=err)
    for _ in range(600):
        try:
            socket.create_connection(('127.0.0.1', port), 1).close()
            return p
        except OSError:
            if p.poll() is not None:
                break
            time.sleep(.05)
    p.kill()
    sys.exit(f'{binary} did not start: {open(D + "/stderr").read()[-800:]}')


def heads(s, data, count):
    s.sendall(data)
    got = b''
    while got.count(b'\r\n\r\n') < count:
        part = s.recv(65536)
        assert part, 'closed'
        got += part
    return got


def costs(binaries):
    every = lists()
    for name in os.environ.get('ROWS', ' '.join([*every, 'captures'])).split():
        if name == 'captures':
            rules = (' http-request replace-path ^/q([0-9]+)/(.*)$ /\\2/\\1\n'
                     ' http-request set-var(txn.x) "path,regsub(\'([a-z]+)/\',\'\\1-\',g)"\n')
        else:
            patterns, flag = every[name]
            path = f'{D}/{name}.lst'
            open(path, 'w').write(''.join(p + '\n' for p in patterns))
            rules = f' http-request set-var(txn.x) str(1) if {{ path -m reg {flag} -f {path} }}\n'
        procs = []
        try:
            for n, (label, binary) in enumerate(binaries):
                port = 21800 + 10 * n
                cfg = f'{D}/{label}-{name}.cfg'
                open(cfg, 'w').write(GLOBAL.format(g=' nbthread 1\n')
                    + f'frontend p\n bind 127.0.0.1:{port}\n http-request return status 200\n'
                    + f'frontend m\n bind 127.0.0.1:{port + 1}\n{rules} http-request return status 200\n')
                procs.append((label, start(binary, cfg, port + 1), port))
            for _, p, _ in procs:
                for task in os.listdir(f'/proc/{p.pid}/task'):
                    os.sched_setaffinity(int(task), {os.cpu_count() - 1})
            for size in (20, 2000):
                socks = {label: [socket.create_connection(('127.0.0.1', port + w), 30) for w in (0, 1)] for label, _, port in procs}
                least = {label: [1e9, 1e9] for label, _, _ in procs}
                batch = 40 if size == 20 else 8
                count = 10 if name in SHORT else 2
                r = random.Random(3)
                body = ''.join(r.choice('abcdefghijklmnopqrstuvwxyz/-_=&?.') for _ in range(size))
                k = 0
                for _ in range(ROUNDS):
                    for label, p, _ in procs:
                        for which in (0, 1):
                            sent = []
                            for _ in range(count):
                                reqs = ''
                                for _ in range(batch):
                                    k += 1
                                    at = f'/q{k}/r500/' if name == 'match1000' else f'/q{k}/'
                                    reqs += f'GET {(at + body)[:size]} HTTP/1.1\r\nhost: x\r\n\r\n'
                                sent.append(reqs.encode())
                            before = cpu(p.pid)
                            for reqs in sent:
                                got = heads(socks[label][which], reqs, batch)
                                assert got.count(b'HTTP/1.1 200') == batch, got[:40]
                            least[label][which] = min(least[label][which], (cpu(p.pid) - before) / (count * batch))
                print(f'{name} path {size}: ' + '; '.join(
                    f'{label} {b - a:.2f} (plain {a:.2f}, {memory(p.pid):.0f} MB)'
                    for (label, (a, b)), (_, p, _) in zip(least.items(), procs)), f'load {load()}', flush=True)
                for pair in socks.values():
                    for s in pair:
                        s.close()
        finally:
            for _, p, _ in procs:
                p.kill()
                p.wait()


def big(binary):
    port = 21900
    w = words(random.Random(9), 20000)

    def status(s, path, extra=''):
        return heads(s, f'GET {path} HTTP/1.1\r\nhost: x\r\n{extra}\r\n'.encode(), 1).split(b' ')[1]

    for name, patterns in (('lit10k', [f'(?:{w[2 * i]}|{w[2 * i + 1]})\\s*\\(' for i in range(10000)]),
                           ('same1k', [f'aaaa{i}x' for i in range(1000)] + ['a' * k + 'b' for k in range(2, 18)])):
        lst = f'{D}/{name}.lst'
        open(lst, 'w').write(''.join(p + '\n' for p in patterns))
        cfg = f'{D}/{name}.cfg'
        open(cfg, 'w').write(GLOBAL.format(g=f' nbthread 2\n tune.bufsize 65536\n stats socket {D}/sock level admin\n')
            + f'frontend f\n bind 127.0.0.1:{port}\n'
            + f' http-request add-acl({lst}) %[req.hdr(x-add)] if {{ req.hdr(x-add) -m found }}\n'
            + f' http-request del-acl({lst}) %[req.hdr(x-del)] if {{ req.hdr(x-del) -m found }}\n'
            + f' http-request return status 403 if {{ path -m reg -i -f {lst} }}\n http-request return status 200\n')
        began = time.time()
        p = start(binary, cfg, port)
        try:
            ready, at_start = time.time() - began, memory(p.pid)
            s = socket.create_connection(('127.0.0.1', port), 30)
            began = time.time()
            assert status(s, '/first') == b'200'
            first = time.time() - began
            before = cpu(p.pid)
            for i in range(50):
                got = status(s, '/' + 'a' * 60000 + str(i))
            long, loaded = (cpu(p.pid) - before) / 50 / 1000, memory(p.pid)
            before, n, began, alive = cpu(p.pid), 0, time.time(), []
            while time.time() - began < 15:
                n += 1
                head = f'x-add: zzq{n}q\r\n'
                if len(alive) > 3:
                    head += f'x-del: zzq{alive.pop(0)}q\r\n'
                status(s, f'/zzq{n - 1}q/{n}', head)
                assert status(s, f'/zzq{n}q/') == b'403', f'entry {n} is not found'
                alive.append(n)
            churn = (cpu(p.pid) - before) / n
            assert status(s, '/zzq1q/') == b'200'
            c = socket.socket(socket.AF_UNIX)
            c.connect(f'{D}/sock')
            c.sendall(f'clear acl {lst}\n'.encode())
            while c.recv(65536):
                pass
            assert status(s, f'/zzq{n}q/') == b'200' and status(s, '/aaaa1x') == b'200'
            print(f'{name}: ready {ready:.2f} s, {at_start:.0f} MB, first look-up {first * 1000:.0f} ms, 60 kB path {long:.2f} ms '
                  f'({got.decode()}), {loaded:.0f} MB, add+del+two look-ups {churn:.0f} us, {n} rounds, {memory(p.pid):.0f} MB after', flush=True)
        finally:
            p.kill()
            p.wait()


if __name__ == '__main__':
    try:
        if sys.argv[1] == 'big':
            assert os.path.exists(sys.argv[2]), sys.argv[2]
            big(sys.argv[2])
        else:
            binaries = [a.split('=', 1) for a in sys.argv[1:]]
            for _, b in binaries:
                assert os.path.exists(b), b
            costs(binaries)
    finally:
        import shutil
        shutil.rmtree(D, ignore_errors=True)
