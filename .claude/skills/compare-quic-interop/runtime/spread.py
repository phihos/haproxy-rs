"""UDP relay which forwards the server's datagrams no closer together than GAP ms (15), so that what one packet says
is acted on before the next arrives. It prints each datagram with its time, direction and size.
    [GAP=ms] spread.py LISTENPORT TARGETPORT   (ends after 30 s without traffic)"""
import os, select, socket, sys, time
lp, sp = int(sys.argv[1]), int(sys.argv[2])
gap = float(os.environ.get("GAP", "15")) / 1000
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", lp))
up, back, queue, start = {}, {}, [], time.time()


def note(a, way, d):
    print("%.3f c%d %s %d %02x" % (time.time() - start, list(up).index(a), way, len(d), d[0]), flush=True)


while True:
    r, _, _ = select.select([s, *up.values()], [], [], 0.002 if queue else 30)
    if not r and not queue:
        break
    for x in r:
        try:
            d, a = x.recvfrom(65536)
        except OSError:
            continue
        if x is s:
            if a not in up:
                u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                u.connect(("127.0.0.1", sp))
                up[a], back[u] = u, a
            note(a, ">", d)
            up[a].send(d)
        else:
            due = max(time.time(), queue[-1][0] if queue else 0) + gap
            queue.append((due, back[x], d))
    while queue and queue[0][0] <= time.time():
        _, a, d = queue.pop(0)
        note(a, "<", d)
        s.sendto(d, a)
