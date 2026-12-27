#!/usr/bin/env python3
"""What of a response which the server's close ends reaches the client, by size.

    fin_with_data.py BINARY [extra args, e.g. -dF]

Prints, for each body size and each way the server sends it, the bytes lost. `one` sends head, body and
FIN together, `head` the head alone and then body with FIN (MSG_MORE, so the FIN is in the segment),
`apart` sends the FIN later. The sizes around the buffer boundaries vary from run to run in the
reference: run it a few times before reading them as a difference.
"""
import os, socket, subprocess, sys, tempfile, threading, time

binary, args = sys.argv[1], sys.argv[2:]
server = socket.socket()
server.bind(('127.0.0.1', 0))
server.listen(64)
head = b'HTTP/1.1 200 OK\r\n\r\n'


def serve():
    while True:
        c, _ = server.accept()
        req = b''
        while b'\r\n\r\n' not in req:
            req += c.recv(65536)
        mode, n = req.split()[1][1:].split(b'/')
        n = int(n)
        try:
            if mode == b'one':
                c.sendall(head + b'a' * n, socket.MSG_MORE)
            elif mode == b'head':
                c.sendall(head)
                time.sleep(0.2)
                c.sendall(b'a' * n, socket.MSG_MORE)
            else:
                c.sendall(head)
                time.sleep(0.2)
                c.sendall(b'a' * n)
                time.sleep(0.2)
        except OSError:
            pass
        c.close()


threading.Thread(target=serve, daemon=True).start()
probe = socket.socket()
probe.bind(('127.0.0.1', 0))
port = probe.getsockname()[1]
probe.close()
with tempfile.TemporaryDirectory() as d:
    open(d + '/c', 'w').write(f"""global
 nbthread 1
defaults
 mode http
 timeout connect 1s
 timeout client 2s
 timeout server 2s
listen l
 bind 127.0.0.1:{port}
 server s 127.0.0.1:{server.getsockname()[1]}
""")
    p = subprocess.Popen([binary, '-db', '-f', d + '/c'] + args, stderr=subprocess.DEVNULL)
    time.sleep(0.3)
    try:
        for mode in ('one', 'head', 'apart'):
            for n in (100, 5000, 15263, 16000, 30575, 40000, 64000, 100000, 200000):
                c = socket.create_connection(('127.0.0.1', port))
                c.settimeout(8)
                c.sendall(b'GET /%s/%d HTTP/1.1\r\nhost: a\r\n\r\n' % (mode.encode(), n))
                got = b''
                while True:
                    try:
                        r = c.recv(65536)
                    except OSError:
                        break
                    if not r:
                        break
                    got += r
                c.close()
                print(mode, n, 'lost', n - len(got.split(b'\r\n\r\n', 1)[-1]), flush=True)
    finally:
        p.kill()
        p.wait()
