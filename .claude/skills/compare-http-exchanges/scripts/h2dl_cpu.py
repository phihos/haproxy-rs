"""CPU ms per response of 1 MB from an HTTP/2 server to HTTP/1 clients: quiet.sh python3 -B h2dl_cpu.py ROUNDS NAME=BIN..."""
import subprocess,sys,time,os,tempfile,statistics
from pathlib import Path
R=str(Path(__file__).resolve().parents[5]/'upstream/ref/haproxy'); d=tempfile.mkdtemp(); port=25000+os.getpid()%500*4
open(d+'/s','w').write(f"defaults\n mode haterm\n timeout client 20s\nfrontend f\n bind 127.0.0.1:{port} proto h2\n")
open(d+'/p','w').write(f"global\n nbthread 1\ndefaults\n mode http\n timeout client 20s\n timeout server 20s\n timeout connect 2s\nlisten l\n bind 127.0.0.1:{port+1}\n server s 127.0.0.1:{port} proto h2\n")
def st(c,b,f): p=subprocess.Popen(['taskset','-c',c,b,'-db','-f',f],stderr=subprocess.DEVNULL); time.sleep(1); return p
def cpu(p): a=open(f'/proc/{p}/stat').read().rsplit(')',1)[1].split(); return (int(a[11])+int(a[12]))*10
s=st('1',R,d+'/s'); out={}
try:
    for r in range(int(sys.argv[1])):
        for a in sys.argv[2:]:
            n,b=a.split('=',1); p=st('0',b,d+'/p')
            subprocess.run(['h2load','--h1','-n200','-c8',f'http://127.0.0.1:{port+1}/?s=1m'],capture_output=True)
            c=cpu(p.pid); t=time.time()
            o=subprocess.run(['taskset','-c','2,3','h2load','--h1','-n3000','-c8',f'http://127.0.0.1:{port+1}/?s=1m'],capture_output=True,text=True).stdout
            ok='3000 succeeded' in o; out.setdefault(n,[]).append((cpu(p.pid)-c)/3000); print(r,n,ok,round(out[n][-1],3),round(3/(time.time()-t),2),'GB/s',flush=True); p.kill(); p.wait()
finally: s.kill()
print({n:round(statistics.median(v),3) for n,v in out.items()},'ms per MB')
