# usage: ends.py REFERENCE OURS
# How the connection to an agent ends, with and without `option nolinger`: a silent agent, a junk frame, one which
# half-closes, a soft stop. Prints one line per case and binary.
import shutil, socket, subprocess, sys, time, threading, select, os, tempfile
D = tempfile.mkdtemp(prefix='spoe-ends-')
def free():
    s = socket.socket(); s.bind(('127.0.0.1', 0)); p = s.getsockname()[1]; s.close(); return p
def ended(c):
    p = select.poll(); p.register(c, select.POLLERR); p.poll(300)
    return 'fin+rst' if c.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) else 'fin'
for name, BIN in zip(('ref ', 'ours'), sys.argv[1:3]):
    for opt in ('', 'option nolinger'):
        for behaviour in ('silent', 'junk', 'fin', 'softstop'):
            seen = []
            s = socket.socket(); s.bind(('127.0.0.1', 0)); s.listen(20)
            def one(c):
                c.settimeout(4); n = 0
                try:
                    d = c.recv(65536); n += len(d)
                    if behaviour == 'junk': c.sendall(b'\0\0\0\x04junk')
                    if behaviour == 'fin': c.shutdown(socket.SHUT_WR)
                    while True:
                        d = c.recv(65536)
                        if not d: break
                        n += len(d)
                    seen.append(ended(c))
                except ConnectionResetError: seen.append('reset')
                except socket.timeout: seen.append('open')
                except OSError as e: seen.append(type(e).__name__)
            def run(s=s):
                while True:
                    try: c, _ = s.accept()
                    except OSError: return
                    threading.Thread(target=one, args=(c,), daemon=True).start()
            threading.Thread(target=run, daemon=True).start()
            fe = free()
            open(D + '/spoe.conf', 'w').write('''[x]
spoe-agent a
  messages m
  use-backend agents
  timeout processing 800ms
spoe-message m
  args ip=src
  event on-frontend-http-request
''')
            open(D + '/c.cfg', 'w').write(f'''global
  nbthread 1
  chroot /
defaults
  mode http
  timeout client 3s
  timeout server 700ms
  timeout connect 500ms
frontend f
  bind 127.0.0.1:{fe}
  filter spoe engine x config {D}/spoe.conf
  http-request return status 200
backend agents
  mode spop
  {opt}
  retries 1
  server s 127.0.0.1:{s.getsockname()[1]}
''')
            p = subprocess.Popen([BIN, '-db', '-f', D + '/c.cfg'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(.4)
            try:
                c = socket.create_connection(('127.0.0.1', fe), timeout=3)
                c.sendall(b'GET / HTTP/1.1\r\nHost: a\r\n\r\n'); 
                if behaviour == 'softstop': time.sleep(.2); p.send_signal(10)
                c.recv(1000); c.close()
            except OSError: pass
            time.sleep(2.5)
            out = sorted(seen); p.kill(); p.wait(); s.close()
            print(name, opt or '-', behaviour, out)
shutil.rmtree(D)
