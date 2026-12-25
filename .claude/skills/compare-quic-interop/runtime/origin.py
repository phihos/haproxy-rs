import socket, threading, time, sys
def serve(c):
    buf=b''
    try:
        while True:
            while b'\r\n\r\n' not in buf:
                d=c.recv(65536)
                if not d: return
                buf+=d
            head,buf=buf.split(b'\r\n\r\n',1)
            line=head.split(b'\r\n')[0].decode()
            path=line.split()[1]
            cl=0
            for h in head.split(b'\r\n')[1:]:
                if h.lower().startswith(b'content-length:'): cl=int(h.split(b':')[1])
            while len(buf)<cl:
                d=c.recv(65536)
                if not d: return
                buf+=d
            buf=buf[cl:]
            if path.startswith('/nohead'): return
            if path.startswith('/half'):
                c.sendall(b'HTTP/1.1 200 OK\r\ncontent-length: 1000\r\n\r\n'+b'x'*100); time.sleep(0.1); return
            if path.startswith('/chalf'):
                c.sendall(b'HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n64\r\n'+b'x'*100+b'\r\n'); time.sleep(0.1); return
            if path.startswith('/slow'): time.sleep(2.0)
            if path.startswith('/stall'):
                c.sendall(b'HTTP/1.1 200 OK\r\ncontent-length: 1000\r\n\r\n'+b'x'*100); time.sleep(2.0); return
            if path.startswith('/big'):
                n=int(path.split('=')[1]) if '=' in path else 1000000
                c.sendall(b'HTTP/1.1 200 OK\r\ncontent-length: %d\r\n\r\n'%n+b'y'*n)
            elif path.startswith('/trail'):
                c.sendall(b'HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\ntrailer: x-t\r\n\r\n3\r\nabc\r\n0\r\nx-t: 1\r\n\r\n')
            elif path.startswith('/early'):
                c.sendall(b'HTTP/1.1 103 Early Hints\r\nlink: </a>\r\n\r\nHTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok')
            elif path.startswith('/204'):
                c.sendall(b'HTTP/1.1 204 No Content\r\n\r\n')
            else:
                c.sendall(b'HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok')
    except OSError: pass
    finally: c.close()
threading.stack_size(128*1024); s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('127.0.0.1',int(sys.argv[1]))); s.listen(200)
while True:
    c,_=s.accept(); threading.Thread(target=serve,args=(c,),daemon=True).start()
