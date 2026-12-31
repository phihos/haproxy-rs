#!/usr/bin/env python3
"""The environment which `%[env()]`, Lua (`os.getenv`, `io.popen`, `os.execute`, at load, in `register_init`
and at run time), external checks and the master CLI's `show env` see, in both programs: with `-db`, `-D`,
`-W`, `-Ws` and after good and failing reloads, under the global lines of `VARIANTS`.

    environment.py <reference haproxy> <ours> ['VARIANT MODE [reloads]' ...]

About ten minutes for all of it. Run as root: the worker is put into `chroot /`, without which the default
chroot (an empty directory) keeps it from running anything.
"""
import os, re, subprocess, sys, tempfile, time, socket, signal, shutil

REF = OURS = None
SCRATCH = None

NAMES = ['SSLKEYLOGFILE', 'FOO', 'NEW', 'HAPROXY_CLI', 'HAPROXY_MASTER_CLI', 'HAPROXY_BRANCH', 'HAPROXY_LOCALPEER',
         'HAPROXY_CFGFILES', 'HAPROXY_MWORKER', 'HAPROXY_MASTER_ID', 'HAPROXY_WORKER_ID', 'HAPROXY_STARTUP_VERSION',
         'HAPROXY_PROCESSES', 'HAPROXY_MWORKER_REEXEC', 'NOTIFY_SOCKET', 'HAPROXY_HTTP_LOG_FMT', 'HAPROXY_KEYLOG_FC_LOG_FMT', 'INIT']

LUA = '''
local names = {%s}
local function dump(tag)
  local t = {tag}
  for _, n in ipairs(names) do t[#t+1] = n .. "=" .. tostring(os.getenv(n)) end
  local p = io.popen("env | sort")
  t[#t+1] = "popen:"
  t[#t+1] = p:read("*a")
  p:close()
  os.execute("env | sort > @D@/execute." .. tag)
  return table.concat(t, "\\n") .. "\\n"
end
local f = io.open("@D@/lua.load", "w"); f:write(dump("load")); f:close()
core.register_init(function() local f = io.open("@D@/lua.init", "w"); f:write(dump("init")); f:close() end)
core.register_service("env", "http", function(a)
  local body = dump("run")
  a:set_status(200); a:add_header("content-length", #body); a:start_response(); a:send(body)
end)
''' % ','.join('"%s"' % n for n in NAMES)

def cfg(d, extra, section='', check=True):
    fmt = ''.join('[%%[env(%s)]]' % n for n in NAMES if not n.endswith('LOG_FMT')) + '[${SSLKEYLOGFILE}]'
    return f'''global
  stats socket unix@{d}/cli level admin
  external-check preserve-env
  insecure-fork-wanted
  chroot /
  lua-load {d}/s.lua
{extra}
defaults
  mode http
  timeout client 5s
  timeout server 5s
  timeout connect 5s
frontend f
  bind unix@{d}/h
  http-request use-service lua.env if {{ path /lua }}
  http-request return status 200 content-type text/plain lf-string "{fmt}"
backend b
  option external-check
  external-check command {d}/check.sh
  server s 127.0.0.1:1 check inter 100ms
{section}
'''

def files(d, extra, section=''):
    open(f'{d}/s.lua', 'w').write(LUA.replace('@D@', d))
    open(f'{d}/check.sh', 'w').write(f'#!/bin/sh\n[ -e {d}/check.env ] && exit 0\n/bin/cat /proc/$$/environ | /usr/bin/tr "\\000" "\\n" > {d}/check.tmp\n/bin/mv {d}/check.tmp {d}/check.env\n')
    os.chmod(f'{d}/check.sh', 0o755)
    open(f'{d}/a.cfg', 'w').write(cfg(d, extra, section))

def ask(path, data, t=5):
    s = socket.socket(socket.AF_UNIX); s.settimeout(t)
    for _ in range(100):
        try: s.connect(path); break
        except OSError: time.sleep(0.05)
    try:
        s.sendall(data)
        out = b''
        while True:
            x = s.recv(65536)
            if not x: break
            out += x
    except OSError as e:
        out = b'ERR %s' % str(e).encode()
    finally:
        s.close()
    return out.decode(errors='replace')

def norm(text, d):
    text = text.replace(d, '@D@')
    text = re.sub(r'[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[0-9a-f]{4}-[0-9a-f]{12}', '@UUID@', text)
    text = re.sub(r'\b(pid=|\[|\()\d{2,}', r'\1@PID@', text)
    text = re.sub(r'\d+\.\d+\.\d+-[0-9a-f]{6}(-\d+)?', '@V@', text)
    text = re.sub(r'(date|Date): .*', r'\1: @', text)
    text = re.sub(r'pid \d+|process \d+|worker \(\d+\)|\(\d+\) (exited|is)', '@P@', text)
    return text

def read(p):
    try: return open(p, errors='replace').read()
    except OSError as e: return 'MISSING'

def run(binary, variant, mode, reloads=''):
    d = tempfile.mkdtemp(prefix='ke-', dir=SCRATCH)
    out = []
    try:
        extra, envx = VARIANTS[variant]
        files(d, extra)
        env = {'PATH': '/usr/bin:/bin', 'SSLKEYLOGFILE': f'{d}/kl', 'FOO': 'bar'}
        env.update({k: v.replace('@D@', d) for k, v in envx.items()})
        ns = None
        if mode == 'Ws':
            ns = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM); ns.bind(f'{d}/notify')
            env['NOTIFY_SOCKET'] = f'{d}/notify'
        args = [binary, '-f', f'{d}/a.cfg', '-p', f'{d}/pid']
        master = mode in ('W', 'Ws', 'WD')
        if mode in ('db',): args.append('-db')
        if mode == 'D': args.append('-D')
        if master: args += ['-' + mode.replace('D', ''), '-S', f'unix@{d}/m,level,admin'.replace(',level,admin', '')]
        if mode == 'WD': args.append('-D')
        log = open(f'{d}/log', 'wb')
        p = subprocess.Popen(args, env=env, stdout=log, stderr=log, stdin=subprocess.DEVNULL, cwd=d, start_new_session=True)
        def snapshot(tag):
            for _ in range(100):
                if os.path.exists(f'{d}/check.env') and os.path.exists(f'{d}/h'): break
                if mode not in ('D', 'WD') and p.poll() is not None:
                    out.append('ended\n' + read(f'{d}/log').split('\n', 1)[-1]); return
                time.sleep(0.05)
            r = ask(f'{d}/h', b'GET / HTTP/1.0\r\n\r\n')
            out.append(f'== {tag} http\n' + r.split('\r\n\r\n', 1)[-1])
            r = ask(f'{d}/h', b'GET /lua HTTP/1.0\r\n\r\n')
            out.append(f'== {tag} lua run\n' + r.split('\r\n\r\n', 1)[-1])
            for f in ('lua.load', 'lua.init', 'execute.load', 'execute.init', 'execute.run', 'check.env'):
                out.append(f'== {tag} {f}\n' + read(f'{d}/{f}'))
            if master:
                out.append(f'== {tag} show env\n' + ask(f'{d}/m', b'show env\n'))
                out.append(f'== {tag} show env SSLKEYLOGFILE\n' + ask(f'{d}/m', b'show env SSLKEYLOGFILE\n'))
        snapshot('start')
        if master:
            for i, kind in enumerate(reloads.split() if reloads else []):
                for f in ('check.env', 'lua.load', 'lua.init', 'execute.load', 'execute.init', 'execute.run'):
                    if os.path.exists(f'{d}/{f}'): os.unlink(f'{d}/{f}')
                if kind == 'ok': files(d, extra)
                elif kind == 'badglobal': files(d, extra + '\n  nosuchkeyword\n')
                elif kind == 'badsection': files(d, extra, 'frontend g\n  nosuchkeyword\n')
                elif kind == 'nofile': os.rename(f'{d}/a.cfg', f'{d}/a.gone')
                r = ask(f'{d}/m', b'reload\n', 10)
                out.append(f'== reload {kind}: ' + r.split('\n')[0])
                if kind != 'ok':
                    # the old worker goes on; its check does not run again
                    open(f'{d}/check.env', 'w').write('old\n')
                time.sleep(0.3)
                # an old worker may have run its check once more
                if kind == 'ok' and os.path.exists(f'{d}/check.env'): os.unlink(f'{d}/check.env')
                snapshot(f'after {i} {kind}')
        for f in ('pid',):
            pids = read(f'{d}/{f}').split()
        if p.poll() is None and mode not in ('D', 'WD'):
            os.kill(p.pid, signal.SIGTERM)
        if mode in ('D', 'WD'):
            for x in pids:
                if x.isdigit(): 
                    try: os.kill(int(x), signal.SIGTERM)
                    except OSError: pass
        try: p.wait(5)
        except subprocess.TimeoutExpired: p.kill(); p.wait()
        time.sleep(0.1)
        out.append(f"== exit {p.returncode}")
        try: os.killpg(p.pid, signal.SIGKILL)
        except OSError: pass
        return norm('\n'.join(out), d)
    finally:
        subprocess.run(['pkill', '-9', '-f', d], check=False)
        shutil.rmtree(d, ignore_errors=True)

BOGUS = '  expose-experimental-directives\n  ssl-workaround-bogus-keylogfile'
VARIANTS = {
    'plain': ('', {}),
    'bogus': (BOGUS + ' on', {}),
    'bogusoff': (BOGUS + ' off', {}),
    'setenv': ('  setenv SSLKEYLOGFILE set\n  setenv NEW "${SSLKEYLOGFILE}+"', {}),
    'presetenv': ('  presetenv SSLKEYLOGFILE set\n  presetenv NEW x', {}),
    'bogusset': (BOGUS + ' on\n  setenv SSLKEYLOGFILE set', {}),
    'resetenv': ('  resetenv SSLKEYLOGFILE PATH\n  setenv NEW "${SSLKEYLOGFILE}+"', {}),
    'unsetworker': ('  unsetenv HAPROXY_WORKER_ID HAPROXY_LOCALPEER', {}),
    'workerid': ('  worker-id me\n  unsetenv HAPROXY_WORKER_ID', {}),
    'workeridreset': ('  worker-id me\n  resetenv PATH', {}),
    'resetall': ('  resetenv', {}),
    'unsetenv': ('  unsetenv SSLKEYLOGFILE FOO', {}),
    'foreign': ('', {'HAPROXY_CLI': 'old', 'HAPROXY_MASTER_CLI': 'oldm', 'HAPROXY_BRANCH': 'x', 'HAPROXY_LOCALPEER': 'y',
                     'HAPROXY_HTTP_LOG_FMT': 'z', 'HAPROXY_MASTER_ID': 'abc', 'HAPROXY_STARTUP_VERSION': '1', 'HAPROXY_CFGFILES': 'q'}),
}

if __name__ == '__main__':
    import concurrent.futures as cf, difflib
    REF, OURS = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
    only = sys.argv[3:]
    SCRATCH = tempfile.mkdtemp(prefix='environment-')
    cases = []
    for v in VARIANTS:
        for m in ('db', 'D'):
            cases.append((v, m, ''))
    for v in VARIANTS:
        for m in ('W', 'Ws'):
            cases.append((v, m, 'ok'))
    for v in ('plain', 'bogus', 'setenv'):
        cases.append((v, 'W', 'badglobal ok'))
        cases.append((v, 'W', 'badsection ok'))
        cases.append((v, 'Ws', 'nofile'))
        cases.append((v, 'WD', 'ok'))
    if only:
        cases = [c for c in cases if ' '.join(c).strip() in only]
    def one(c):
        return c, run(REF, *c), run(OURS, *c)
    bad = 0
    with cf.ThreadPoolExecutor(2) as ex:
        for c, a, b in ex.map(one, cases):
            if a != b:
                bad += 1
                print('DIFF', c)
                if bad <= 4 or only:
                    print('\n'.join(list(difflib.unified_diff(a.split('\n'), b.split('\n'), 'C', 'ours', lineterm='', n=1))[:80]))
            elif only:
                print(a)
    shutil.rmtree(SCRATCH, ignore_errors=True)
    print(len(cases), 'cases', bad, 'differ')
