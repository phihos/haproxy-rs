def frame(t,fl,sid,p): return len(p).to_bytes(3,'big')+bytes([t,fl])+sid.to_bytes(4,'big')+p
def h2case(c,k,u):
    path=u.encode()
    hp=b'\x82\x86\x41\x01a\x04'+bytes([len(path)])+path
    c.sendall(b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'+frame(4,0,0,b'')+frame(1,5,1,hp))
    if k=='h2':
        buf=b''
        try:
            while True:
                d=c.recv(65536)
                if not d: break
                buf+=d
                i=0
                done=False
                while i+9<=len(buf):
                    n=int.from_bytes(buf[i:i+3],'big'); t,fl=buf[i+3],buf[i+4]
                    if t in (0,1) and fl&1 or t==3: done=True
                    i+=9+n
                if done: break
        except Exception: pass
        time.sleep(.1); c.close(); return
    time.sleep(.2)
    if k=='h2rst': c.sendall(frame(3,0,1,(8).to_bytes(4,'big'))); time.sleep(.3); c.close()
    elif k=='h2close': c.sendall(frame(7,0,0,(0).to_bytes(8,'big'))); c.close()
    elif k=='h2sockclose': c.shutdown(socket.SHUT_WR); rdall(c); c.close()
    elif k=='h2sockrst': c.recv(100); rst(c)
