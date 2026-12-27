#!/usr/bin/env python3
"""serversresume.py REFERENCE BINARY [PORTBASE]: how often connections to
servers are resumed, with one and four threads, alternating server names,
checks on the same server and a restart of the server. The reference is the
server each time; run once with BINARY the reference itself and diff. With four
threads the counts after the restart move by one or two from run to run."""
import subprocess, sys, time, http.client, atexit, os, collections, tempfile
ref, bin = (os.path.abspath(a) for a in sys.argv[1:3])
base = int(sys.argv[3]) if len(sys.argv) > 3 else 21000
here = tempfile.mkdtemp(prefix='tls-resume.')
data = os.path.join(os.path.dirname(os.path.abspath(__file__)), '../../../../crates/hap-tls/src/store/testdata')
with open(os.path.join(here, 'leaf.pem'), 'w') as pem:
    pem.write(open(data + '/leaf.crt').read() + open(data + '/leaf.key').read())
def start(path,cfg,name):
    f=os.path.join(here,f'{name}-{base}.cfg'); open(f,'w').write(cfg)
    p=subprocess.Popen([path,'-f',f,'-db'],stdout=subprocess.DEVNULL,stderr=open(f+'.err','w'))
    atexit.register(p.kill); time.sleep(0.5); return p
def origin(extra=''):
    return start(ref,f'''global
  nbthread 1
  {extra}
defaults
  mode http
  timeout client 5s
  timeout server 5s
  timeout connect 5s
frontend o
  bind 127.0.0.1:{base+1} ssl crt {here}/leaf.pem
  bind 127.0.0.1:{base+2} ssl crt {here}/leaf.pem ssl-max-ver TLSv1.2
  http-request return status 200 hdr x-r %[ssl_fc_is_resumed] hdr x-sni %[ssl_fc_sni]
''','origin')
for threads in (1,4):
    for name,port,extra in (('tls13',base+1,''),('tls12',base+2,''),('sni',base+1,'sni req.hdr(host)'),
                            ('sni12',base+2,'sni req.hdr(host)'),('check',base+1,'check check-ssl inter 300ms')):
        o=origin()
        p=start(bin,f'''global
  nbthread {threads}
defaults
  mode http
  timeout client 5s
  timeout server 5s
  timeout connect 5s
frontend f
  bind 127.0.0.1:{base}
  default_backend b
backend b
  http-reuse never
  server s 127.0.0.1:{port} ssl verify none {extra}
  http-response set-header x-bc %[ssl_bc_is_resumed]
''','proxy')
        def run(n,hosts):
            res=[]
            for i in range(n):
                c=http.client.HTTPConnection('127.0.0.1',base,timeout=5)
                c.request('GET','/',headers={'Host':hosts[i%len(hosts)],'Connection':'close'})
                r=c.getresponse(); r.read(); res.append(r.getheader('x-bc') or str(r.status)); c.close()
            return res
        hosts=['a.test','a.test','a.test','b.test','b.test'] if name.startswith('sni') else ['a.test']
        if name=='check': time.sleep(1)
        first=run(40,hosts)
        o.kill(); o.wait(); o=origin(); time.sleep(0.3)
        after=run(8,hosts)
        c=collections.Counter(first)
        summary = ''.join(first[:16]) if threads==1 and name!='check' else f"resumed>half={c['1']>20}"
        if threads==4: summary=f"resumed>=28={c['1']>=28} full={c['0'] if name=='tls13' or name=='tls12' else '-'}"
        print(threads,name,summary,'after-restart',''.join(after) if threads==1 else after.count('1'))
        o.kill(); p.kill(); o.wait(); p.wait()
