#!/usr/bin/env python3
"""Two refusals of the certificate commands that need their own set up: ssl_refusals.py HAPROXY [HAPROXY...]

"Operations on certificates are currently locked": a certificate served under many names takes long to commit; each
command is sent over a second connection while that goes on. "unable to create a sni context": `add ssl crt-list` of
a certificate with a name of `tune.bufsize` bytes or more, which only a `crt-store` can have loaded. The answers of
each binary are compared with those of the first. Needs the openssl tool."""
import resource, shutil, socket, subprocess, sys, tempfile, time
from pathlib import Path

resource.setrlimit(resource.RLIMIT_AS, (4 << 30, 4 << 30))
NAMES = 6000
PEM = 'payload'
COMMANDS = [
    'set ssl cert b.pem ' + PEM, 'set ssl cert a.pem ' + PEM, 'commit ssl cert a.pem', 'abort ssl cert a.pem',
    'del ssl cert b.pem', 'update ssl ocsp-response b.pem', 'show ssl ocsp-response b.pem', 'add ssl crt-list list b.pem',
    'del ssl crt-list list b.pem', 'show ssl cert', 'show ssl sni', 'show ssl ca-file', 'show ssl crl-file',
    'show ssl crt-list list', 'new ssl ca-file x.crt', 'set ssl ca-file ca.crt ' + PEM, 'commit ssl ca-file ca.crt',
    'abort ssl ca-file ca.crt', 'del ssl ca-file ca.crt', 'new ssl crl-file x.crl', 'set ssl crl-file x.crl ' + PEM,
    'commit ssl crl-file x.crl', 'abort ssl crl-file x.crl', 'del ssl crl-file x.crl', 'new ssl cert n.pem',
]


def connect(path):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(120)
    s.connect(path)
    s.sendall(b'prompt\n')
    until(s, b'\n> ')
    return s


def until(s, end, seen=b''):
    while end not in seen:
        got = s.recv(65536)
        if not got:
            raise RuntimeError('closed after %r' % seen[-300:])
        seen += got
    return seen


def ask(s, command, payload):
    if command.endswith(PEM):
        command = command[:-len(PEM)] + '<<\n' + payload
    s.sendall(command.encode() + b'\n')
    return until(s, b'\n> ')[:-3].decode('latin1').strip()


def run(binary, directory, payload, port):
    (directory / 't.cfg').write_text(
        'global\n stats socket %s/s.sock level admin\n stats timeout 2m\n'
        'defaults\n mode http\n timeout connect 1s\n timeout client 1m\n timeout server 1s\n'
        'frontend f\n bind 127.0.0.1:%d ssl crt-list list\n' % (directory, port))
    log = open(directory / 'log', 'wb')
    process = subprocess.Popen([binary, '-db', '-f', 't.cfg'], cwd=directory, stdout=log, stderr=log)
    try:
        path = str(directory / 's.sock')
        for _ in range(600):
            try:
                other = connect(path)
                break
            except OSError:
                time.sleep(0.1)
        else:
            raise RuntimeError((directory / 'log').read_text())
        first = connect(path)
        ask(first, 'set ssl cert a.pem ' + PEM, payload)
        first.sendall(b'commit ssl cert a.pem\n')
        seen = until(first, b'.')
        answers = {command: ask(other, command, payload) for command in COMMANDS}
        first.setblocking(False)
        try:
            seen += first.recv(1 << 20)
        except BlockingIOError:
            pass
        first.settimeout(120)
        if b'Success!' in seen:
            print(binary, ': the commit ended before the last command; answers after that are worth nothing')
        until(first, b'Success!', seen)
        return answers
    finally:
        process.kill()
        process.wait()


def long_name(binary, directory, port):
    """`add ssl crt-list` of a certificate whose only name is longer than a buffer."""
    (directory / 'n.cfg').write_text(
        'global\n stats socket %s/n.sock level admin\n tune.bufsize 4096\ncrt-store\n load crt big.pem\n'
        'defaults\n mode http\n timeout connect 1s\n timeout client 1s\n timeout server 1s\n'
        'frontend f\n bind 127.0.0.1:%d ssl crt-list short\n' % (directory, port))
    log = open(directory / 'log', 'wb')
    process = subprocess.Popen([binary, '-db', '-f', 'n.cfg'], cwd=directory, stdout=log, stderr=log)
    try:
        for _ in range(600):
            try:
                s = connect(str(directory / 'n.sock'))
                break
            except OSError:
                time.sleep(0.1)
        else:
            raise RuntimeError((directory / 'log').read_text())
        commands = ['add ssl crt-list short big.pem', 'show ssl crt-list short',
                    'add ssl crt-list short <<\nbig.pem short.test\n']
        return {command: ask(s, command, '') for command in commands}
    finally:
        process.kill()
        process.wait()


top = Path(tempfile.mkdtemp(prefix='ssl-refusals-'))
try:
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
                    '-keyout', top / 'k', '-out', top / 'c', '-days', '30', '-subj', '/CN=a.test'],
                   check=True, capture_output=True)
    payload = (top / 'c').read_text() + (top / 'k').read_text()
    for name in ('a.pem', 'b.pem'):
        (top / name).write_text(payload)
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
                    '-keyout', top / 'k', '-out', top / 'c', '-days', '30', '-subj', '/CN=b',
                    '-addext', 'subjectAltName=DNS:' + 'a' * 5000 + '.test'], check=True, capture_output=True)
    (top / 'big.pem').write_text((top / 'c').read_text() + (top / 'k').read_text())
    (top / 'short').write_text('a.pem a.test\n')
    (top / 'list').write_text('b.pem b.test\n' + ''.join('a.pem n%d.test\n' % n for n in range(NAMES)))
    first = None
    differ = 0
    for binary in sys.argv[1:]:
        with socket.socket() as probe:
            probe.bind(('127.0.0.1', 0))
            port = probe.getsockname()[1]
        answers = run(str(Path(binary).resolve()), top, payload, port)
        with socket.socket() as probe:
            probe.bind(('127.0.0.1', 0))
            port = probe.getsockname()[1]
        answers.update(long_name(str(Path(binary).resolve()), top, port))
        if first is None:
            first = answers
            for command, answer in answers.items():
                print('%-32s %s' % (command.split(' ' + PEM)[0], answer.replace('\n', ' | ')[:120]))
        else:
            wrong = [c for c in first if answers[c] != first[c]]
            differ += len(wrong)
            for c in wrong:
                print('differs:', c, '\n  first:', first[c][:300], '\n  other:', answers[c][:300])
            print(binary, len(wrong), 'differ')
    sys.exit(bool(differ))
finally:
    shutil.rmtree(top)
