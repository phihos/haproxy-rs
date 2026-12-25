#!/usr/bin/env python3
"""Retries, redispatch, replays and queues with TLS servers, through both proxies.

    serversretry.py REFERENCE OURS [name-part ...]

Each case has a backend of several scripted servers of servers.py, each `server` line with its own
settings. Compared are the answers, the connections each server saw, the log lines and the counters.
"""
import os, re, shutil, socket, subprocess, sys, threading, time

exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'servers.py')).read().split('\ndef main():')[0])
pki()

GOOD = CA + ' sni str(a.example)'
WRONG = CA + ' sni str(c.example)'
ALL = '  retries 3\n  retry-on all-retryable-errors\n  option redispatch 1\n'
CONN = '  retries 2\n  option redispatch 1\n'
# name, backend lines, [(server kind, server options)], steps
CASES = []


def case(name, lines, servers, steps=(('/',),), mode='http'):
    CASES.append((name, lines, servers, steps, mode))


for mode in ('http', 'tcp'):
    lines = CONN if mode == 'tcp' else ALL
    case(mode + '-wrong-name-first', lines, [('other', GOOD), ('ok', GOOD)], mode=mode)
    case(mode + '-wrong-name-alone', lines, [('ok', WRONG)], mode=mode)
    case(mode + '-wrong-name-verifyhost', lines, [('other', CA + ' no-sni-auto verifyhost a.example'), ('ok', GOOD)], mode=mode)
    case(mode + '-closed-then-good', lines, [('close', GOOD), ('ok', CA + ' sni str(b.example)')], mode=mode)
    case(mode + '-plain-then-good', lines, [('plain', GOOD), ('ok', CA + ' verifyhost b.example no-sni-auto')], mode=mode)
    case(mode + '-closed-then-wrong-name', lines, [('close', GOOD), ('ok', WRONG)], mode=mode)
    case(mode + '-closed-then-plain', lines, [('close', GOOD), ('ok', 'no-check')], mode=mode)
    case(mode + '-stalled-then-good', lines, [('stall', GOOD), ('ok', GOOD)], mode=mode)
    case(mode + '-closed-alone', lines, [('close', GOOD)], mode=mode)
case('no-l7-closed-alone', '  retries 1\n  retry-on none\n', [('close', GOOD)])
case('503-replayed-elsewhere', ALL, [('503', GOOD), ('ok', CA + ' sni str(b.example)')])
case('503-replayed-wrong-name', ALL, [('503', GOOD), ('ok', WRONG)])
case('503-replayed-host-name', ALL, [('503', CA), ('ok', CA)])
case('drop-replayed-elsewhere', ALL, [('drop', GOOD), ('ok', CA + ' crt %sclient.pem sni str(b.example) alpn http/1.1' % D)])
case('drop-replayed-same', '  retries 2\n  retry-on all-retryable-errors\n', [('drop', GOOD)])
case('pooled-replayed', '  retries 2\n  retry-on all-retryable-errors\n  http-reuse always\n', [('stale', CA + ' sni req.hdr(host)')],
     (('/', 'a.example'), ('/', 'a.example'), ('/', 'b.example'), ('/', 'b.example'), ('/', 'a.example')))
case('pooled-replayed-elsewhere', ALL + '  http-reuse always\n', [('stale', GOOD), ('stale', CA + ' sni str(b.example)')],
     (('/',), ('/',), ('/',), ('/',), ('/',), ('/',)))


def run(binary, tag, lines, specs, steps, mode, abort=None):
    servers = [Server(kind) for kind, _ in specs]
    port = free_port()
    config = HEAD.format(D=D, tag=tag)
    config += 'listen p\n  bind 127.0.0.1:%d\n  mode %s\n  balance roundrobin\n%s' % (port, mode, lines)
    for i, (server, (_, opts)) in enumerate(zip(servers, specs)):
        config += '  server s%d 127.0.0.1:%d %s\n' % (i, server.port, '' if opts == 'no-check' else opts)
    open(D + tag + '.cfg', 'w').write(config)
    h = subprocess.Popen([binary, '-db', '-f', D + tag + '.cfg'], stdout=open(D + tag + '.log', 'w'), stderr=subprocess.STDOUT)
    began = time.time()
    while time.time() - began < 20 and h.poll() is None and not os.path.exists(D + tag + '.sock'):
        time.sleep(0.05)
    time.sleep(0.3)
    got = []
    if h.poll() is None:
        if abort:
            got += abort(port)
        for step in steps:
            began = time.time()
            r = request(port, *step, timeout=12)
            took = time.time() - began
            r = re.sub(r'<html>.*', '', r, flags=re.S)
            got.append(r + (' after %ds' % round(took) if took > 0.7 else ''))
            time.sleep(0.15)
        time.sleep(0.3)
        rows = [l.split(',') for l in cli(D + tag + '.sock', 'show stat').splitlines() if l]
        for row in rows[1:]:
            r = dict(zip(rows[0], row))
            if r['svname'] != 'FRONTEND':
                got.append('stat %s ' % r['svname'] + ' '.join('%s=%s' % (k, r.get(k)) for k in ('scur', 'qcur', 'stot', 'econ', 'eresp', 'wretr', 'wredis', 'connect', 'reuse', 'cli_abrt')))
        info = dict(l.split(': ', 1) for l in cli(D + tag + '.sock', 'show info').splitlines() if ': ' in l)
        got.append('info CumSslConns=%s CurrSslConns=%s' % (info.get('CumSslConns'), info.get('CurrSslConns')))
        got.append('servers saw %s' % [s.count for s in servers])
        h.terminate()
        h.wait()
    if os.path.exists(D + tag + '.sock'):
        os.unlink(D + tag + '.sock')
    text = open(D + tag + '.log').read()
    got += ['log ' + l for l in text.splitlines() if l.startswith('p ')]
    if 'ALERT' in text:
        got.append(text[-900:])
    return got


def leaving(mode, early):
    """The first client leaves after `early` seconds, during the handshake; two more wait."""
    def act(port):
        out = [None, None, None]

        def first():
            s = socket.create_connection(('127.0.0.1', port), 8)
            s.sendall(b'GET /first HTTP/1.1\r\nhost: a.example\r\n\r\n')
            time.sleep(early)
            if mode == 'half':
                s.shutdown(socket.SHUT_WR)
                s.settimeout(8)
                try:
                    out[0] = 'first ' + s.recv(4096).split(b'\r\n')[0].decode()
                except OSError as e:
                    out[0] = 'first ' + type(e).__name__
            else:
                out[0] = 'first left'
            s.close()

        def later(i):
            out[i] = 'later%d ' % i + request(port, '/later', 'a.example', timeout=12).split(' ')[0]

        threads = [threading.Thread(target=first)]
        threads[0].start()
        time.sleep(0.1)
        for i in (1, 2):
            threads.append(threading.Thread(target=later, args=(i,)))
            threads[-1].start()
            time.sleep(0.05)
        for t in threads:
            t.join()
        return out
    return act


ABORTS = []
for how in ('close', 'half'):
    for kind, extra in (('slow', ''), ('slow', '  option abortonclose\n'), ('slow', '  no option abortonclose\n'), ('stall', '  retries 0\n')):
        name = 'leaving-%s-%s%s' % (how, kind, ('-' + extra.split()[-1] + ('-no' if 'no option' in extra else '')) if extra else '')
        ABORTS.append((name, extra + '  timeout queue 8s\n', [(kind, GOOD + ' maxconn 1')], leaving(how, 0.4)))


def main():
    reference, ours = sys.argv[1:3]
    wanted = sys.argv[3:]
    different = 0
    for name, lines, specs, steps, mode, abort in [c + (None,) for c in CASES] + [(n, l, s, (), 'http', a) for n, l, s, a in ABORTS]:
        if wanted and not any(w in name for w in wanted):
            continue
        answers = {tag: run(binary, tag, lines, specs, steps, mode, abort) for tag, binary in (('C', reference), ('ours', ours))}
        same = answers['C'] == answers['ours']
        different += not same
        print(('ok ' if same else '!! ') + name)
        if not same or os.environ.get('SHOW'):
            for tag in answers:
                print('  ', tag)
                for line in answers[tag]:
                    print('     ', line)
        sys.stdout.flush()
    shutil.rmtree(D, ignore_errors=True)
    sys.exit(different > 0)


main()
