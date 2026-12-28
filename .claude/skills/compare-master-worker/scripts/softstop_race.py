#!/usr/bin/env python3
"""Sends SIGUSR1 the moment a response has arrived and says what became of the kept connection.

    softstop_race.py HAPROXY THREADS ROUNDS      port 12757 must be free

The reference closes every time: a connection whose response is out is idle.
"""
import collections,os,shutil,signal,socket,subprocess,sys,tempfile,time
sys.argv[1]=os.path.abspath(sys.argv[1])
os.chdir(tempfile.mkdtemp(prefix='sr'))
open('r.cfg','w').write("global\n    nbthread %s\ndefaults\n    mode http\n    timeout client 3s\n    timeout http-keep-alive 3s\nfrontend fe\n    bind 127.0.0.1:12757\n    http-request return status 200\n"%sys.argv[2])
res=collections.Counter()
for i in range(int(sys.argv[3])):
    p=subprocess.Popen([sys.argv[1],'-db','-q','-f','r.cfg'])
    for _ in range(100):
        try: s=socket.create_connection(('127.0.0.1',12757)); break
        except OSError: time.sleep(0.02)
    s.sendall(b'GET / HTTP/1.1\r\nhost: a\r\n\r\n'); s.recv(200)
    p.send_signal(signal.SIGUSR1)
    s.settimeout(1.5)
    try: res['closed' if s.recv(100)==b'' else 'data']+=1
    except OSError: res['kept']+=1
    s.close(); p.kill(); p.wait()
print(dict(res))
shutil.rmtree(os.getcwd(), ignore_errors=True)
