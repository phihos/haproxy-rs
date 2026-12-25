import socket, threading, sys, time, hashlib
def serve(c):
    f = c.makefile("rb")
    try:
        while True:
            line = f.readline()
            if not line: return
            method, path, _ = line.decode().split(" ", 2)
            headers = {}
            while True:
                h = f.readline()
                if h in (b"\r\n", b""): break
                k, v = h.decode().split(":", 1); headers[k.lower()] = v.strip()
            data = b""
            if headers.get("transfer-encoding") == "chunked":
                while True:
                    n = int(f.readline(), 16)
                    if n == 0:
                        while f.readline() not in (b"\r\n", b""): pass
                        break
                    data += f.read(n); f.readline()
            elif "content-length" in headers:
                data = f.read(int(headers["content-length"]))
            info = "%s %s got %d %s host=%s te=%s cl=%s cookie=%s" % (method, path, len(data), hashlib.md5(data).hexdigest(),
                headers.get("host"), headers.get("transfer-encoding"), headers.get("content-length"), headers.get("cookie"))
            def head(status, extra=""):
                c.sendall(("HTTP/1.1 %s\r\n%s\r\n" % (status, extra)).encode())
            p = path.split("?")[0]
            if p.startswith("/big"):
                n = int(p[4:]); head("200 OK", "content-length: %d\r\n" % n)
                if method != "HEAD": c.sendall(bytes(i % 251 for i in range(251)) * (n // 251) + bytes(n % 251))
            elif p == "/chunked":
                head("200 OK", "transfer-encoding: chunked\r\n")
                for i in range(5):
                    c.sendall(b"3\r\nab%d\r\n" % i); time.sleep(0.02)
                c.sendall(b"0\r\n\r\n")
            elif p == "/trailers":
                head("200 OK", "transfer-encoding: chunked\r\ntrailer: x-t\r\n")
                c.sendall(b"3\r\nabc\r\n0\r\nx-t: end\r\nx-u: v\r\n\r\n")
            elif p == "/early":
                head("103 Early Hints", "link: </a>\r\n")
                head("200 OK", "content-length: 2\r\n"); c.sendall(b"ok")
            elif p == "/close":
                c.sendall(b"HTTP/1.0 200 OK\r\n\r\nuntil close"); c.close(); return
            elif p == "/204":
                head("204 No Content")
            elif p == "/304":
                head("304 Not Modified", "content-length: 7\r\netag: x\r\n")
            elif p == "/short":
                head("200 OK", "content-length: 100\r\n"); c.sendall(b"only this"); c.close(); return
            elif p == "/badchunk":
                head("200 OK", "transfer-encoding: chunked\r\n"); c.sendall(b"3\r\nabc\r\nzz\r\n"); c.close(); return
            elif p == "/slow":
                time.sleep(2); head("200 OK", "content-length: 2\r\n"); c.sendall(b"ok")
            elif p == "/drip":
                head("200 OK", "content-length: 4\r\n")
                for ch in b"abcd":
                    c.sendall(bytes([ch])); time.sleep(0.5)
            elif p == "/nothing":
                c.close(); return
            elif p == "/hdrs":
                head("200 OK", "content-length: 0\r\nConnection: keep-alive\r\nKeep-Alive: timeout=5\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\nX-Long: " + "y" * 3000 + "\r\n")
            else:
                b = info.encode()
                head("200 OK", "content-length: %d\r\n" % len(b))
                if method != "HEAD": c.sendall(b)
    except Exception as e:
        pass
    finally:
        try: c.close()
        except Exception: pass
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1]))); s.listen(256)
while True:
    c, _ = s.accept()
    threading.Thread(target=serve, args=(c,), daemon=True).start()
