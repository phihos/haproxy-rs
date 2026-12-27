# UDP relay: forwards, of each client connection after the first SKIP, only the first KEEP datagrams of the client.
import socket, selectors, sys, time, resource
resource.setrlimit(resource.RLIMIT_NOFILE, (16384, 16384))
listen, target, skip, keep = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
l = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); l.bind(("127.0.0.1", listen))
ups, back, seen, number = {}, {}, {}, {}
sel = selectors.DefaultSelector(); sel.register(l, selectors.EVENT_READ)
end = time.time() + 300
while time.time() < end:
    for key, _ in sel.select(1):
        s = key.fileobj
        if s is l:
            d, a = l.recvfrom(65536)
            if a not in ups:
                u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.connect(("127.0.0.1", target))
                ups[a] = u; back[u] = a; number[a] = len(number); seen[a] = 0; sel.register(u, selectors.EVENT_READ)
            seen[a] += 1
            if number[a] >= skip and seen[a] > keep: continue
            ups[a].send(d)
        else:
            try: d = s.recv(65536)
            except OSError: continue
            l.sendto(d, back[s])
