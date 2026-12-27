#!/usr/bin/env python3
"""How many entries a lesson holds which is asked for in the middle of one burst
of updates: a definition, N updates and a resync request behind the first P of
them, all sent at once. Each AT is N:P, and prints as AT=in the lesson/in the
table. A fresh process of one program takes them in turn.

  lesson.py <haproxy> N:P [N:P ...]     (SHOW=1 adds the lesson's update numbers)
"""
import os, shutil, socket, struct, subprocess, sys, tempfile, time
sys.dont_write_bytecode=True
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
from hostile import frame,number,messages,hello
from peers import free_port,cli
prog=sys.argv[1]
extra=os.environ.get("THREADS","2")
d=tempfile.mkdtemp(prefix="peers-lesson-"); port=free_port()
open(d+"/cfg","w").write(f"""global
  stats socket {d}/s level admin
  nbthread {extra}
defaults
  timeout client 30s
  timeout server 30s
  timeout connect 1s
peers p
  peer A 127.0.0.1:{port}
  peer X 127.0.0.1:{free_port()}
backend int
  stick-table type integer size 200000 expire 1h store gpc0 peers p
""")
proc=subprocess.Popen([prog,"-db","-L","A","-f",d+"/cfg"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
def table_def():
    body=number(1)+number(3)+b"int"+number(2)+number(4)+number(1<<2)+number(3600000)
    return frame((10,0x82,body))
try:
    time.sleep(0.5)
    for spec in sys.argv[2:]:
        n,p=map(int,spec.split(':'))
        cli(d+"/s","clear table int")
        ups=[frame((10,0x80,struct.pack(">I",i+1)+struct.pack(">I",i)+number(1))) for i in range(n)]
        data=bytearray(hello())+table_def()+b"".join(ups[:p])+b"\0\0"+b"".join(ups[p:])
        s=socket.create_connection(("127.0.0.1",port),2); s.settimeout(0.4)
        s.sendall(bytes(data))
        out=b""
        try:
            while True:
                x=s.recv(65536)
                if not x: break
                out+=x
                if out.endswith((b"\0\1",b"\0\2")): break
        except socket.timeout: pass
        s.close()
        ms=messages(out[4:])
        got=[m for m in ms if m[0]==10 and m[1] in (0x80,0x81,0x85,0x86)]
        nums=[struct.unpack(">I",m[2][:4])[0] for m in got if m[1] in (0x80,0x85)]
        if os.environ.get("SHOW"): print("first",len(nums),[n-nums[0] for n in nums],[got[0][1],got[0][2][:12].hex(), got[-1][2][:12].hex()],[ (m[0],m[1]) for m in ms if m[0]!=10 or m[1] not in (0x81,0x85,0x86)][:8])
        used=cli(d+"/s","show table int").split("used:")[1].split()[0]
        print(f"{spec}={len(got)}/{used}",end=" ")
        time.sleep(0.15)
    print()
finally:
    proc.kill(); proc.wait()
    shutil.rmtree(d,ignore_errors=True)
