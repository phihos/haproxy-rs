#!/usr/bin/env python3
"""The TCP listening sockets of a haproxy and one accepted connection of each, read with getsockopt through
pidfd_getfd (as root; there is no `ss` here). usage: bind_sockets.py <haproxy> <cfg>
Prints (port, congestion, TCP_SAVE_SYN, congestion of the accepted socket) and the output; add options to `read`."""
import ctypes, os, socket, subprocess, sys, time
libc = ctypes.CDLL(None, use_errno=True)
def get(exe, cfg):
    p = subprocess.Popen([exe, '-f', cfg, '-db'], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    time.sleep(0.6)
    out = []
    try:
        pfd = os.pidfd_open(p.pid)
        for name in sorted(os.listdir(f'/proc/{p.pid}/fd'), key=int):
            fd = libc.syscall(438, pfd, int(name), 0)
            if fd < 0: continue
            try:
                s = socket.socket(fileno=fd)
            except OSError:
                os.close(fd); continue
            if s.family != socket.AF_INET or s.type & 0xf != socket.SOCK_STREAM or not s.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN):
                s.close(); continue
            port = s.getsockname()[1]
            cc = s.getsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, 16).split(b'\0')[0].decode()
            ss = s.getsockopt(socket.IPPROTO_TCP, 27)  # TCP_SAVE_SYN
            c = socket.create_connection(('127.0.0.1', port), timeout=2); time.sleep(0.2)
            word = []
            for other in os.listdir(f'/proc/{p.pid}/fd'):
                g = libc.syscall(438, pfd, int(other), 0)
                if g < 0: continue
                try: t = socket.socket(fileno=g)
                except OSError: os.close(g); continue
                try:
                    if t.family == socket.AF_INET and t.getsockname()[1] == port and t.getpeername()[1] == c.getsockname()[1]:
                        word.append(t.getsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, 16).split(b'\0')[0].decode())
                except OSError: pass
                t.close()
            c.close()
            out.append((port, 'listener', cc, 'save_syn', ss, 'accepted', ' '.join(sorted(set(word)))))
            s.close()
    finally:
        p.terminate()
        log = p.communicate(timeout=5)[0].decode()
    return sorted(set(out)), log
print(*get(sys.argv[1], sys.argv[2]), sep='\n')
