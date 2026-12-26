#!/usr/bin/env python3
"""`show errors` of the reference and ours after the same broken messages.

    show_errors.py <reference haproxy> <our haproxy> [name...]

Each case sends one request (a list: in pieces) to a scripted server's reply and
compares `show errors` and the status line, the times and ports masked.
"""
import difflib
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time

OK = b'HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n'
GET = b'GET / HTTP/1.1\r\nHost: a\r\n\r\n'
CHUNKED = b'POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n'
BAD = b'HTTP/1.1 200 OK\r\nbad hdr: 1\r\n\r\n'
ANSWER = b'HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n'

# name, request, reply of the server
CASES = [
    ('header', b'GET / HTTP/1.1\r\nHost: a\r\nfo o: 1\r\n\r\n', OK),
    ('method', b'G@T / HTTP/1.1\r\n\r\n', OK),
    ('cut', [b'GET / HT', b'TP/1.1\r\nHo', b'st: a\x01b\r\n\r\n'], OK),
    ('version', b'GET / HTTP/11\r\nHost: a\r\n\r\n', OK),
    ('coding', b'POST / HTTP/1.1\r\nTransfer-Encoding: foo\r\n\r\n', OK),
    ('chunk', CHUNKED + b'zz\r\n', OK),
    ('chunk2', [CHUNKED, b'3\r\nabc\r\n', b'3\r\nabcxx\r\n'], OK),
    ('trailer', CHUNKED + b'0\r\nbad hdr: 1\r\n\r\n', OK),
    ('pipelined', GET + b'GET / HTTP/1.1\r\nfo o: 1\r\n\r\n', OK),
    ('headfull', b'GET / HTTP/1.1\r\nX: ' + b'a' * 20000, OK),
    ('urifull', b'GET /' + b'a' * 20000, OK),
    ('chunkfull', [CHUNKED, b'1;' + b'a' * 20000], OK),
    ('answer', GET, BAD),
    ('head', b'HEAD / HTTP/1.1\r\nHost: a\r\n\r\n', BAD),
    ('connect', b'CONNECT a:1 HTTP/1.1\r\nHost: a:1\r\n\r\n', BAD),
    ('closing', b'GET / HTTP/1.1\r\nConnection: close\r\n\r\n', BAD),
    ('interim', GET, [b'HTTP/1.1 100 C\r\n\r\n', BAD]),
    ('answerchunk', GET, [ANSWER, b'3\r\nabc\r\n', b'zz\r\n']),
    ('status', GET, b'HTTP/1.1 20 OK\r\n\r\n'),
    ('answerfull', GET, b'HTTP/1.1 200 OK\r\nx: ' + b'a' * 20000),
]


def free():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def serve(listener, reply):
    def one(c):
        try:
            c.recv(65536)
            for part in reply[0] if isinstance(reply[0], list) else [reply[0]]:
                c.sendall(part)
                time.sleep(0.05)
            time.sleep(0.2)
        except OSError:
            pass
        c.close()

    while True:
        c, _ = listener.accept()
        threading.Thread(target=one, args=(c,), daemon=True).start()


def everything(sock, timeout):
    got = b''
    try:
        while True:
            data = sock.recv(65536)
            if not data:
                return got
            got += data
            if timeout and b'\r\n\r\n' in got:
                sock.settimeout(timeout)
    except OSError:
        return got


def run(binary, request, reply, directory):
    listener = socket.socket()
    listener.bind(('127.0.0.1', 0))
    listener.listen(16)
    threading.Thread(target=serve, args=(listener, [reply]), daemon=True).start()
    port, path = free(), os.path.join(directory, 's.sock')
    config = os.path.join(directory, 'e.cfg')
    with open(config, 'w') as f:
        f.write(f"""global
    stats socket {path} level admin
defaults
    mode http
    timeout client 2s
    timeout server 2s
    timeout connect 2s
frontend fe
    bind 127.0.0.1:{port}
    default_backend be
backend be
    server s1 127.0.0.1:{listener.getsockname()[1]}
""")
    if os.path.exists(path):
        os.unlink(path)
    proxy = subprocess.Popen([binary, '-db', '-f', config],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(200):
            if os.path.exists(path):
                break
            time.sleep(0.02)
        client = socket.create_connection(('127.0.0.1', port))
        try:
            for part in request if isinstance(request, list) else [request]:
                client.sendall(part)
                time.sleep(0.05)
        except OSError:
            pass
        client.settimeout(2)
        status = everything(client, 0.5).split(b'\r\n')[0]
        client.close()
        cli = socket.socket(socket.AF_UNIX)
        cli.connect(path)
        cli.sendall(b'show errors\n')
        answer = everything(cli, None).decode('latin1')
    finally:
        proxy.kill()
        proxy.wait()
    answer = re.sub(r'\[\d\d/\w+/\d{4}:[\d:.]+\]', '[T]', answer)
    return [status.decode('latin1'), *re.sub(r'127\.0\.0\.1:\d+', 'A', answer).split('\n')]


def main():
    reference, ours, names = sys.argv[1], sys.argv[2], sys.argv[3:]
    differ = 0
    with tempfile.TemporaryDirectory() as directory:
        for name, request, reply in CASES:
            if names and name not in names:
                continue
            a = run(reference, request, reply, directory)
            b = run(ours, request, reply, directory)
            if a != b:
                differ += 1
                print('=====', name)
                print('\n'.join(list(difflib.unified_diff(a, b, lineterm='', n=1))[:40]))
    print(differ, 'differ')


if __name__ == '__main__':
    main()
