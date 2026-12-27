"""What a log format with HTTP fetches does at `log-steps accept`: answers and log lines, both programs.
log_steps_accept.py [our binary]; ports from 26000."""
import os,sys,tempfile
import socket,subprocess,time,select,http.server,threading
import http.server
class H(http.server.BaseHTTPRequestHandler):
    def log_message(s,*a): pass
    def do_GET(s): s.send_response(200); s.send_header('content-length','2'); s.end_headers(); s.wfile.write(b'ok')
o=http.server.ThreadingHTTPServer(('127.0.0.1',25999),H); threading.Thread(target=o.serve_forever,daemon=True).start()
i=0
def go(tag,fe,be,ls='accept,close',fmt='%OG %ST %tsc',srv='127.0.0.1:1',req=b'GET /dead HTTP/1.1\r\nHost: a\r\n\r\n'):
    global i
    for name,b in (('ref','/home/user/upstream/ref/haproxy'),('ours',(sys.argv[1] if len(sys.argv)>1 else 'target/debug/haproxy'))):
      i+=1; P=26000+3*i; l=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); l.bind(('127.0.0.1',P+1))
      c=f"""defaults
 mode http
 timeout client 2s
 timeout server 2s
 timeout connect 100ms
 retries 1
frontend f
 bind 127.0.0.1:{P}
 log 127.0.0.1:{P+1} format raw local0
 log-format "{fmt}"
 log-steps {ls}
{fe}
 default_backend dead
backend dead
{be}
 server x {srv}
"""
      f=f'{X}/dd{i}.cfg'; open(f,'w').write(c)
      p=subprocess.Popen([b,'-db','-f',f],stderr=subprocess.DEVNULL); time.sleep(.4)
      s=socket.create_connection(('127.0.0.1',P)); s.settimeout(3); out=[]
      for _ in range(2):
          try: s.sendall(req); r=s.recv(4096)[:12]
          except Exception as e: r=repr(e)
          out.append(r)
      s.close(); time.sleep(.2)
      while select.select([l],[],[],.1)[0]: out.append(l.recv(9999).decode())
      print(f'{tag:22}',name,out); p.kill()
X=tempfile.mkdtemp()

go('after do-log',' http-after-response do-log','')
go('status fmt','','',fmt='%OG %[status] %ST %tsc')
go('status+after',' http-after-response set-header x y','',fmt='%OG %[status] %ST %tsc')
go('HM fmt','','',fmt='%OG %HM %ST %tsc')
go('HM no accept','','',fmt='%OG %HM %ST %tsc',ls='close')
go('path use_backend',' use_backend dead if { path /dead }','')
go('path+HM',' use_backend dead if { path /dead }','',fmt='%OG %HM %ST %tsc')
go('path+HM live',' use_backend dead if { path /dead }','',fmt='%OG %HM %ST %tsc',srv='127.0.0.1:25999')
go('path+status',' use_backend dead if { path /dead }','',fmt='%OG %[status] %ST %tsc')
go('path+status live',' use_backend dead if { path /dead }','',fmt='%OG %[status] %ST %tsc',srv='127.0.0.1:25999')
go('path req+status',' use_backend dead if { path /dead }','',fmt='%OG %[method] %ST %tsc',srv='127.0.0.1:25999')
