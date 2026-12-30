"""What a process does at the limits of descriptors: low `ulimit -n`, soft and hard, `ulimit-n`, `strict-limits`,
`fd-hard-limit` - the messages, `show info`, /proc/PID/limits and how many connections are served.

    descriptor_limits.py HAPROXY       BASE moves the port (21600); as root; run it for both and diff
"""
import subprocess,sys,time,socket,os,resource,re,tempfile,shutil
b=os.path.abspath(sys.argv[1]); base=int(os.environ.get('BASE','21600')); d=tempfile.mkdtemp(prefix='lim-')
def run(name,g,soft=None,hard=None,conns=40,nb=1,server=False):
    cfg=f"global\n{g} nbthread {nb}\n log stdout format raw daemon\n stats socket {d}/s level admin\ndefaults\n mode http\n log global\n timeout client 8s\n timeout server 8s\n timeout connect 2s\nfrontend f\n bind 127.0.0.1:{base}\n http-request return status 200\n"
    open(d+'/c.cfg','w').write(cfg)
    def pre():
        if soft: resource.setrlimit(resource.RLIMIT_NOFILE,(soft,hard or resource.getrlimit(resource.RLIMIT_NOFILE)[1]))
    p=subprocess.Popen([b,'-db','-f',d+'/c.cfg'],stdout=open(d+'/out','w'),stderr=open(d+'/err','w'),preexec_fn=pre)
    time.sleep(0.6)
    served=0; socks=[]; info={}; lim=''
    if p.poll() is None:
        lim=[l for l in open(f'/proc/{p.pid}/limits') if 'open files' in l][0].split()[3:5]
        try:
            c=socket.socket(socket.AF_UNIX); c.settimeout(2); c.connect(d+'/s'); c.send(b'show info\n'); o=b''
            while True:
                x=c.recv(65536)
                if not x: break
                o+=x
            info={k:v for k,v in (l.split(': ',1) for l in o.decode().split('\n') if ': ' in l) if k in('Maxsock','Ulimit-n','Maxconn','Hard_maxconn')}
            c.close()
        except OSError as e: info=str(e)
        for i in range(conns):
            try:
                s=socket.create_connection(('127.0.0.1',base),1); s.settimeout(0.4); s.send(b'GET / HTTP/1.1\r\nHost: a\r\n\r\n')
                if not s.recv(100).startswith(b'HTTP/1.1 200'): break
                socks.append(s); served+=1
            except OSError: break
        time.sleep(0.5)
        p.kill()
    rc=p.wait()
    txt=open(d+'/err').read()+open(d+'/out').read()
    txt=re.sub(r'\(\d+\)','(PID)',txt).replace(b,'haproxy').replace(d,'D')
    txt='\n'.join(l for l in txt.split('\n') if ('FD' in l or 'descriptor' in l or 'maxconn' in l or 'limit' in l or 'ALERT' in l or 'ERR' in l or 'socket' in l) and 'root user' not in l)
    print(f'== {name}: rc={rc} served={served} rlimit={lim} info={info}\n{txt[:2000]}')
    for s in socks: s.close()
    time.sleep(0.2)
run('maxconn20',' maxconn 20\n')
run('maxconn20-t4',' maxconn 20\n',nb=4)
run('low-ulimit-auto','',soft=60,hard=60,conns=30)
run('low-ulimit-auto-t4','',soft=60,hard=60,conns=30,nb=4)
run('soft-low-hard-high',' maxconn 100\n',soft=50,hard=1000,conns=30)
run('hard-below',' maxconn 100\n',soft=60,hard=60,conns=80)
run('ulimit-n-40',' maxconn 100\n ulimit-n 40\n',conns=60)
run('ulimit-n-40-t4',' maxconn 100\n ulimit-n 40\n',conns=60,nb=4)
run('strict',' maxconn 100\n strict-limits\n',soft=60,hard=60,conns=1)
run('nostrict',' maxconn 100\n no strict-limits\n',soft=60,hard=60,conns=80)
run('fdhard',' fd-hard-limit 64\n',conns=40)
shutil.rmtree(d)
