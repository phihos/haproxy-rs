#!/usr/bin/env python3
# usage: tcp_connect_ends.py HAPROXY [HAPROXY_REF_OUTPUT...]
# The termination state and term_events of mode tcp when the client ends around the connect: close, FIN and
# reset at once or 0.2 s later, with and without data, with content rules, to a server which answers, hangs
# (full backlog) or refuses; SERVERS="queue hang-retry redisp" for a full server and for retries.
# The first argument alone prints the table. With more, they are tables of the reference (make two or more):
# only rows whose state none of them has are printed. Rows with `0.00` are races in the reference itself.
import socket, subprocess, sys, time, struct, tempfile, os, re
from concurrent.futures import ThreadPoolExecutor
BIN = sys.argv[1]
def free():
    s = socket.socket(); s.bind(('127.0.0.1', 0)); p = s.getsockname()[1]; s.close(); return p
def rst(c):
    c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0)); c.close()
RULES = {
    'plain': '', 'accept': 'tcp-request content accept',
    'waitend': 'tcp-request inspect-delay 300ms\n  tcp-request content accept if WAIT_END',
    'len': 'tcp-request inspect-delay 5s\n  tcp-request content accept if { req.len gt 0 }',
    'be-rules': '', 'resp': '',
}
def run(job):
    server, rules, data, how, after = job
    keep = []
    s = socket.socket(); s.bind(('127.0.0.1', 0))
    port = s.getsockname()[1]
    srv_opts = ''
    if server == 'queue': s.listen(50); srv_opts = 'maxconn 1'
    if server.startswith('hang'):
        s.listen(0)
        for _ in range(3):
            c = socket.socket(); c.setblocking(False); c.connect_ex(('127.0.0.1', port)); keep.append(c)
        time.sleep(.1)
    elif server in ('ok', 'silent'):
        s.listen(50)
    elif server == 'refuse':
        pass
    fe = free()
    f = tempfile.NamedTemporaryFile('w', suffix='.cfg', delete=False)
    f.write(f"""global
  log stdout format raw local0
  nbthread 1
defaults
  mode tcp
  log global
  timeout connect 600ms
  timeout client 900ms
  timeout server 900ms
  retries {1 if server in ('refuse','hang-retry','redisp') else 0}\n  timeout queue 700ms
frontend fe
  bind 127.0.0.1:{fe}
  log-format "%ts te=%[term_events] %Tc"
  {RULES[rules]}
  default_backend be
backend be
  {'tcp-request content accept' if rules=='be-rules' else ''}
  {'tcp-response content accept' if rules=='resp' else ''}
  server s 127.0.0.1:{port} {srv_opts}
"""); f.close()
    p = subprocess.Popen([BIN, '-db', '-f', f.name], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    for _ in range(200):
        try:
            c = socket.socket(); c.connect(('127.0.0.1', fe)); break
        except OSError: c.close(); time.sleep(.02)
    if server == 'queue':
        keep.append(c); time.sleep(.15); c = socket.socket(); c.connect(('127.0.0.1', fe))
    try:
        if data: c.sendall(b'hello')
        time.sleep(after)
        if how == 'close': c.close()
        elif how == 'shut': c.shutdown(socket.SHUT_WR)
        elif how == 'rst': rst(c)
    except OSError: pass
    time.sleep(1.9)
    p.kill(); out = p.communicate()[0].decode(errors='replace')
    os.unlink(f.name)
    lines = [re.sub(r' \d+$', '', l) for l in out.splitlines() if ' te=' in l]
    return '%-6s %-8s %-4s %-5s %.2f %s' % (server, rules, 'data' if data else '-', how, after, ' | '.join(lines))
jobs = []
for server in os.environ.get('SERVERS', 'ok hang refuse').split():
    for rules in ('plain', 'accept', 'waitend', 'len', 'be-rules', 'resp'):
        for data in (False, True):
            for how in ('close', 'shut', 'rst'):
                for after in ((0, 0.2) if server != 'ok' or rules in ('waitend','len') else (0,)):
                    jobs.append((server, rules, data, how, after))
with ThreadPoolExecutor(8) as pool:
    lines = list(pool.map(run, jobs))
def state(line): return re.sub(r' te=\{[^}]*\}', '', line)
if len(sys.argv) > 2:
    refs = [open(name).read().splitlines() for name in sys.argv[2:]]
    for i, line in enumerate(lines):
        seen = {state(r[i]) for r in refs}
        if state(line) not in seen: print(sorted(seen)[0], '| ours', state(line)[30:])
else:
    print('\n'.join(lines))
