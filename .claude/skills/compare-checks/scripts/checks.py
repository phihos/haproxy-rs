#!/usr/bin/env python3
"""Run health checks of the reference and ours against scripted servers and diff them.

    python3 -B checks.py CASES.py [name-part] [-v] [--only ref|ours]

A case file defines CASES, a list of dicts:

    name     str
    config   str, appended after `defaults`; {s1}, {s2}... are server addresses, {s1port}... their
             ports
    servers  {'s1': plan}; a plan is a list of steps used for every connection, or a
             function (number, seconds since start) -> list of steps
    seconds  how long the proxy runs
    cli      [(seconds, command)], answers are compared
    after    (server, n, delay): instead of at their times, ask the `cli` commands, then kill the proxy, `delay` seconds
             after the n-th connection of that server has ended. For what must not meet a check under way: the time of
             a check moves by the durations of the ones before it.
    requests [(seconds, path)], or with a body to POST a third item, sent to {fe}, the address of a frontend the config binds; what
             the client gets is compared
    options  extra lines of `defaults` (default: log-health-checks)
    args     more arguments of the proxy
    before   called before each run
    global   extra lines of `global`

Steps: ('recv',)            until a quiet moment (0.05s) or a blank line
       ('recv', n)          n bytes
       ('send', bytes), ('sleep', seconds), ('close',), ('reset',), ('shut',)
       ('hang',)            read on until the peer ends the connection
       ('drip', bytes, gap) one byte every gap seconds
       ('flood',)           send 'x' until the peer is gone

Compared: what the proxy says on standard error, the CLI answers, and for every server
what each connection received and how the proxy ended it. Times are compared as the
gaps between connections, with a tolerance.
"""
import csv, json, os, re, signal, socket, struct, subprocess, sys, tempfile, threading, time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '../../../..'))
REF = os.environ.get('REF', '/home/user/upstream/ref/haproxy')
OURS = os.environ.get('OURS', os.path.join(ROOT, 'target/debug/haproxy'))


class Server:
    def __init__(self, plan, start):
        self.plan, self.start = plan, start
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(('127.0.0.1', 0))
        self.sock.listen(1024)
        self.port = self.sock.getsockname()[1]
        self.seen = []
        self.open = 0
        self.lock = threading.Lock()
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        number = 0
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            entry = {'at': time.monotonic() - self.start, 'got': b'', 'end': 'open'}
            with self.lock:
                self.seen.append(entry)
                self.open += 1
            threading.Thread(target=self.serve, args=(conn, number, entry), daemon=True).start()
            number += 1

    def serve(self, conn, number, entry):
        plan = self.plan(number, entry['at']) if callable(self.plan) else self.plan
        conn.settimeout(5)

        def read(timeout):
            conn.settimeout(timeout)
            try:
                data = conn.recv(65536)
            except socket.timeout:
                return None
            except ConnectionResetError:
                entry['end'] = 'reset'
                raise
            if not data:
                entry['end'] = 'closed'
                return b''
            if len(entry['got']) < 4096:
                entry['got'] += data
            return data

        try:
            for step in plan:
                what = step[0]
                if what == 'recv':
                    got, want = 0, step[1] if len(step) > 1 else None
                    while True:
                        data = read(0.05 if got and want is None else 5)
                        if not data:
                            break
                        got += len(data)
                        if want is not None and got >= want:
                            break
                        if want is None and b'\r\n\r\n' in entry['got']:
                            break
                elif what == 'answer':
                    # The status a request's path names, 200 otherwise.
                    asked = re.match(rb'GET /(\d{3})', entry['got'])
                    status = asked.group(1) if asked else b'200'
                    conn.sendall(b'HTTP/1.1 ' + status +
                                 b' X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
                elif what == 'send':
                    conn.sendall(step[1])
                elif what == 'sleep':
                    time.sleep(step[1])
                elif what == 'shut':
                    conn.shutdown(socket.SHUT_WR)
                elif what == 'close':
                    break
                elif what == 'reset':
                    conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
                    entry['end'] = 'we reset'
                    break
                elif what == 'hang':
                    while read(20):
                        pass
                elif what == 'drip':
                    for byte in step[1]:
                        conn.sendall(bytes([byte]))
                        time.sleep(step[2])
                elif what == 'flood':
                    conn.settimeout(10)
                    while True:
                        conn.sendall(b'x' * 4096)
            else:
                # Whatever the plan did not say: look how the proxy ends it.
                while read(3):
                    pass
        except ConnectionResetError:
            entry['end'] = 'reset'
        except (BrokenPipeError, OSError):
            if entry['end'] == 'open':
                entry['end'] = 'broken'
        finally:
            if entry['end'] == 'open' and any(s[0] == 'close' for s in plan):
                entry['end'] = 'we closed'
            conn.close()
            with self.lock:
                self.open -= 1


def command(path, text):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(5)
        s.connect(path)
        s.sendall(text.encode() + b'\n')
        out = b''
        while True:
            data = s.recv(65536)
            if not data:
                return out.decode(errors='replace')
            out += data


def get(address, path, body=None):
    """The status line of one request: a GET, or a POST of `body`."""
    host, port = address.split(':')
    try:
        with socket.create_connection((host, int(port)), 3) as s:
            head = 'GET %s' if body is None else 'POST %s'
            more = '' if body is None else 'content-length: %d\r\n' % len(body)
            s.sendall(((head + ' HTTP/1.1\r\nhost: x\r\nconnection: close\r\n%s\r\n%s') % (
                path, more, body or '')).encode())
            return s.recv(4096).split(b'\r\n')[0].decode()
    except OSError as e:
        return type(e).__name__


CRASHED = []


def run(case, binary):
    with tempfile.TemporaryDirectory() as tmp:
        start = time.monotonic()
        servers = {n: Server(p, start) for n, p in case.get('servers', {}).items()}
        fields = {n: '127.0.0.1:%d' % s.port for n, s in servers.items()}
        fields.update({n + 'port': s.port for n, s in servers.items()})
        with socket.socket() as probe:
            probe.bind(('127.0.0.1', 0))
            fields['fe'] = '127.0.0.1:%d' % probe.getsockname()[1]
        config = ('global\n  stats socket %s/sock level admin\n%sdefaults\n  mode %s\n'
                  '  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n%s') % (
            tmp, ''.join(l + '\n' for l in case.get('global', '').splitlines()), case.get('mode', 'http'),
            case.get('options', '  option log-health-checks\n'))
        config += case['config'].format(**fields)
        with open(tmp + '/c.cfg', 'w') as f:
            f.write(config)
        log = open(tmp + '/err', 'w+b')
        if 'before' in case:
            case['before']()
        proc = subprocess.Popen(case.get('wrap', []) + [binary, '-f', tmp + '/c.cfg', '-db'] + case.get('args', []),
                                stdout=log, stderr=log)
        answers = []
        after = case.get('after')
        acts = [(at, 'cli', text) for at, text in case.get('cli', []) if not after]
        acts += [(at, 'get', request) for at, *request in case.get('requests', [])]
        try:
            for at, kind, text in sorted(acts, key=lambda c: c[0]):
                time.sleep(max(0, start + at - time.monotonic()))
                if proc.poll() is None and os.path.exists(tmp + '/sock'):
                    if kind == 'cli':
                        answers.append((text, command(tmp + '/sock', text)))
                    else:
                        answers.append(('request ' + ' '.join(text), get(fields['fe'], *text)))
            if after:
                name, count, delay = after
                server = servers[name]
                while len(server.seen) - server.open < count and time.monotonic() - start < 6:
                    time.sleep(0.01)
                time.sleep(delay)
                for _, text in case.get('cli', []):
                    if proc.poll() is None and os.path.exists(tmp + '/sock'):
                        answers.append((text, command(tmp + '/sock', text)))
            else:
                time.sleep(max(0, start + case.get('seconds', 1.0) - time.monotonic()))
        finally:
            if (proc.poll() or 0) < 0:
                CRASHED.append((binary, case['name']))
            proc.send_signal(signal.SIGKILL)
            proc.wait()
        time.sleep(0.05)
        log.seek(0)
        said = log.read().decode(errors='replace')
        for s in servers.values():
            s.sock.close()
        ports = {str(s.port): n for n, s in servers.items()}

        def plain(text):
            text = text.replace(tmp, 'TMP')
            for port, name in ports.items():
                text = text.replace(port, name)
            text = re.sub(r'\(\d+\)', '(PID)', text)
            text = re.sub(r'\) : kill \d+', ') : kill PID', text)
            text = re.sub(r'[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[0-9a-f]{4}-[0-9a-f]{12}', 'UUID',
                          text)
            return re.sub(r'duration: \d+ms', 'duration: Nms', text)

        lines = [plain(l) for l in said.splitlines()
                 if not l.startswith('[NOTICE]') and 'privileges' not in l]
        transcript = {}
        times = {}
        for name, s in servers.items():
            out = []
            for e in s.seen:
                got = e['got']
                # Also behind what a SOCKS4 proxy has been asked.
                got = re.sub(rb'\x16\x03\x01.*', b'<ClientHello of the TLS library>', got,
                             flags=re.S)
                if got.startswith(b'<'):
                    pass
                elif got.startswith(b'\x16\x03\x00'):
                    # `option ssl-hello-chk` puts the time into its hello.
                    got = got[:11] + b'TIME' + got[15:]
                got = re.sub(rb'(TCP4 127.0.0.1 127.0.0.\d) \d+ \d+', rb'\1 P P', got)
                # The ports of a binary header from 127.0.0.1 to itself.
                got = re.sub(rb'(QUIT\n!\x11\x00\x0c\x7f\x00\x00\x01\x7f\x00\x00\x01)....', rb'\1PPPP',
                             got, flags=re.S)
                out.append((plain(got.decode('latin-1')), e['end']))
            transcript[name] = out
            times[name] = [e['at'] for e in s.seen]
        answers = [(c, plain(mask_answer(c, a))) for c, a in answers]
        return {'log': lines, 'cli': answers, 'servers': transcript, 'times': times}


# Columns of show stat which depend on the moment or on the machine.
KEEP = ('status weight act bck chkfail chkdown lastchg downtime throttle check_status '
        'check_code hanafail last_chk check_desc check_rise check_fall check_health '
        'tracked econ agent_status agent_code agent_desc last_agt agent_rise agent_fall agent_health').split()


def mask_answer(text, answer):
    if text.startswith('show stat') and answer.startswith('# '):
        rows = list(csv.reader(answer.splitlines()))
        names = [rows[0][0][2:]] + rows[0][1:]
        out = []
        for values in rows[1:]:
            if len(values) > 10:
                named = dict(zip(names, values))
                # Whole seconds since some moment: which side of a boundary
                # it falls on is chance.
                for seconds in ('lastchg', 'downtime'):
                    if named.get(seconds) in ('0', '1', '2'):
                        named[seconds] = 's'

                out.append(','.join([named['pxname'], named['svname']] +
                                    ['%s=%s' % (k, named.get(k, '')) for k in KEEP]))
        return '\n'.join(out)
    if text.startswith('show servers state'):
        out = []
        for row in answer.splitlines():
            values = row.split(' ')
            if len(values) == 25 and values[0] != '#':
                values[9] = 'T'
                row = ' '.join(values)
            out.append(row)
        return '\n'.join(out)
    return answer


def differences(case, ref, ours):
    out = []
    loose = case.get('unordered')
    for key in ('log', 'cli'):
        a, b = ref[key], ours[key]
        if loose and key == 'log':
            a, b = sorted(a), sorted(b)
        if a != b:
            import difflib
            out += ['--- %s' % key] + list(difflib.unified_diff(
                [str(x) for x in a], [str(x) for x in b], 'ref', 'ours', lineterm='', n=2))
    for name in ref['servers']:
        a, b = ref['servers'][name], ours['servers'][name]
        # One connection more or less at the very end is the moment of the kill.
        n = min(len(a), len(b))
        if a[:n] != b[:n] or abs(len(a) - len(b)) > 1:
            out.append('--- server %s: %d and %d connections' % (name, len(a), len(b)))
            for i in range(max(len(a), len(b))):
                x = a[i] if i < len(a) else None
                y = b[i] if i < len(b) else None
                if x != y:
                    out += ['  first difference at %d' % i, '  ref  %r' % (x,), '  ours %r' % (y,)]
                    break
        ta, tb = ref['times'][name], ours['times'][name]
        gaps = lambda t: [round(t[i + 1] - t[i], 2) for i in range(len(t) - 1)]
        ga, gb = gaps(ta), gaps(tb)
        tolerance = case.get('tolerance', 0.15)
        if any(abs(x - y) > tolerance for x, y in zip(ga, gb)):
            out += ['--- server %s: gaps' % name, '  ref  %s' % ga, '  ours %s' % gb]
    return out


def main():
    args = [a for a in sys.argv[1:]]
    verbose = '-v' in args
    only = None
    if '--only' in args:
        at = args.index('--only')
        only = args[at + 1]
        del args[at:at + 2]
    args = [a for a in args if a != '-v']
    space = {}
    exec(open(args[0]).read(), space)
    cases = [c for c in space['CASES'] if len(args) < 2 or args[1] in c['name']]
    failed = []
    from concurrent.futures import ThreadPoolExecutor

    sample = {'cases': [], 'reached': [], 'differ': [], 'crashed': []}

    def one(case):
        results = {}
        for who, binary in (('ref', REF), ('ours', OURS)):
            if only in (None, who):
                results[who] = run(case, binary)
        return case, results

    with ThreadPoolExecutor(2) as pool:
        for case, results in pool.map(one, cases):
            diff = [] if only else differences(case, results['ref'], results['ours'])
            sample['cases'].append(case['name'])
            if not only:
                # The point: the reference checked the server more than once.
                if any(len(s) > 1 for s in results['ref']['servers'].values()):
                    sample['reached'].append(case['name'])
                if diff:
                    sample['differ'].append(case['name'])
            # Two equal refusals say nothing about what runs.
            refused = any('Fatal errors found in configuration' in line for r in results.values() for line in r['log'])
            if refused:
                sample.setdefault('refused', []).append(case['name'])
            print('%s %s' % ('differs' if diff else 'refused' if refused else 'same   ', case['name']), flush=True)
            if diff:
                failed.append(case['name'])
                print('\n'.join(diff))
            if verbose or only:
                for who, r in results.items():
                    print('  [%s]' % who)
                    for line in r['log']:
                        print('   ', line)
                    for c, a in r['cli']:
                        print('    > %s\n%s' % (c, a))
                    for name, s in r['servers'].items():
                        print('    %s: %d connections %s' % (name, len(s), s[:3]))
                        print('      at', [round(t, 2) for t in r['times'][name]][:12])
    print('%d of %d cases differ' % (len(failed), len(cases)))
    if sample.get('refused'):
        print('%d had a configuration which is refused' % len(sample['refused']))
    sample['crashed'] = [name for binary, name in CRASHED if binary == REF]
    print('SAMPLE ' + json.dumps(sample))
    sys.stdout.flush()
    os._exit(1 if failed else 0)


if __name__ == '__main__':
    main()
