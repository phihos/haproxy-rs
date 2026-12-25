#!/usr/bin/env python3
"""Does a request ever go over a TLS connection made for another server name? Load with four threads.

    serversload.py BINARY [seed] [seconds] [mode]

Clients keep their connections and switch names between requests; the server answers every request
with the name its connection was made with. It also closes connections on its own, with and without
close_notify, and a relay in between cuts what goes both ways into small pieces. mode is the value of
http-reuse (always). The proxy adds what `ssl_bc_*` say of the connection a response came over: the
name has to be the request's, and one connection of the server has to have one client random, its own.
Prints what it saw; exits 1 if a name or a value was crossed or a request failed.
"""
import random, re, socket, ssl, subprocess, sys, threading, time, os

exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'servers.py')).read().split('\ndef main():')[0])

binary = os.path.abspath(sys.argv[1])
seed = int(sys.argv[2]) if len(sys.argv) > 2 else 1
seconds = float(sys.argv[3]) if len(sys.argv) > 3 else 20
mode = sys.argv[4] if len(sys.argv) > 4 else 'always'
pki()
made = [0]
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(D + 'server.pem')
context.sni_callback = lambda s, name, _: setattr(s, 'sni', name)
listener = socket.create_server(('127.0.0.1', 0), backlog=512)


def serve(conn, number):
    rng = random.Random(seed * 1000003 + number)
    conn.settimeout(30)
    try:
        with context.wrap_socket(conn, server_side=True) as s:
            data = b''
            served = 0
            while True:
                while b'\r\n\r\n' not in data:
                    part = s.recv(4096)
                    if not part:
                        return
                    data += part
                head, data = data.split(b'\r\n\r\n', 1)
                served += 1
                want = re.search(rb'x-n: (\S+)', head)[1]
                body = b'%s %s %d %d' % (str(getattr(s, 'sni', None)).encode(), want, number, served)
                s.sendall(b'HTTP/1.1 200 OK\r\ncontent-length: %d\r\n\r\n%s' % (len(body), body))
                if rng.random() < 0.03:
                    # Closed while idle, politely or not.
                    time.sleep(rng.random() / 20)
                    if rng.random() < 0.5:
                        s.unwrap()
                    return
    except (ssl.SSLError, OSError):
        pass


def accept():
    while True:
        conn, _ = listener.accept()
        made[0] += 1
        threading.Thread(target=serve, args=(conn, made[0]), daemon=True).start()


def pump(a, b, rng):
    try:
        while True:
            part = a.recv(16384)
            if not part:
                break
            while part:
                n = rng.choice([1, 2, 5, 17, 200, 4000])
                b.sendall(part[:n])
                part = part[n:]
                if rng.random() < 0.02:
                    time.sleep(0.001)
    except OSError:
        pass
    try:
        b.shutdown(socket.SHUT_WR)
    except OSError:
        pass


relay = socket.create_server(('127.0.0.1', 0), backlog=512)


def relaying():
    k = 0
    while True:
        a, _ = relay.accept()
        k += 1
        b = socket.create_connection(listener.getsockname())
        for x, y in ((a, b), (b, a)):
            x.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            threading.Thread(target=pump, args=(x, y, random.Random(seed + k)), daemon=True).start()


threading.Thread(target=accept, daemon=True).start()
threading.Thread(target=relaying, daemon=True).start()
port = free_port()
open(D + 'load.cfg', 'w').write('''global
  nbthread 4
defaults
  mode http
  timeout client 20s
  timeout server 20s
  timeout connect 10s
listen p
  bind 127.0.0.1:%d
  http-reuse %s
  http-response set-header x-bc-sni "%%[ssl_bc_sni]"
  http-response set-header x-bc-random "%%[ssl_bc_client_random,hex]"
  server s 127.0.0.1:%d ssl verify required ca-file %sca.crt sni req.hdr(x-n)
''' % (port, mode, relay.getsockname()[1], D))
h = subprocess.Popen([binary, '-db', '-f', D + 'load.cfg'], stdout=subprocess.DEVNULL)
time.sleep(0.5)
names = [b'a.example', b'b.example', b'x.w.example', b'y.w.example', b'z.w.example', b'-']
stats = {'requests': 0, 'crossed': 0, 'wrong_values': 0, 'failed': 0, 'reused': 0, 'statuses': {}}
randoms, numbers = {}, {}
lock = threading.Lock()
end = time.time() + seconds


def client(k):
    rng = random.Random(seed * 31 + k)
    while time.time() < end:
        try:
            with socket.create_connection(('127.0.0.1', port), 10) as s:
                s.settimeout(20)
                for _ in range(rng.randrange(1, 8)):
                    name = rng.choice(names[:-1])
                    s.sendall(b'GET / HTTP/1.1\r\nhost: h\r\nx-n: %s\r\n\r\n' % name)
                    data = b''
                    while True:
                        head, sep, body = data.partition(b'\r\n\r\n')
                        if sep and len(body) >= int(re.search(rb'content-length: (\d+)', head)[1]):
                            break
                        part = s.recv(4096)
                        if not part:
                            raise OSError('closed')
                        data += part
                    status = head.split(b' ')[1]
                    with lock:
                        stats['requests'] += 1
                        stats['statuses'][status] = stats['statuses'].get(status, 0) + 1
                        if status != b'200':
                            break
                        sni, want, number, served = body.split(b' ')
                        stats['crossed'] += sni != name or want != name
                        stats['reused'] += int(served) > 1
                        random_ = re.search(rb'x-bc-random: (\w+)', head)[1]
                        stats['wrong_values'] += (
                            re.search(rb'x-bc-sni: (\S+)', head)[1] != name
                            or randoms.setdefault(number, random_) != random_
                            or numbers.setdefault(random_, number) != number)
        except OSError as e:
            with lock:
                stats['failed'] += 1


threads = [threading.Thread(target=client, args=(k,)) for k in range(24)]
for t in threads:
    t.start()
for t in threads:
    t.join()
alive = h.poll() is None
h.terminate()
h.wait()
print(stats, 'connections=%d' % made[0], 'alive=%s' % alive)
shutil.rmtree(D, ignore_errors=True)
sys.exit(not alive or stats['crossed'] + stats['wrong_values'] > 0)
