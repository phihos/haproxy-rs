# External checks: arguments, environment, exit codes, signals, timeouts. See checks.py.
import atexit, os, shutil, tempfile

DIR = tempfile.mkdtemp(prefix='checks-external-')
atexit.register(shutil.rmtree, DIR, True)
os.chmod(DIR, 0o755)          # some cases give up root before they run the command
CASES = []
STAT = 'show stat b 4 -1'
STATE = 'show servers state b'


def script(name, text, head='#!/bin/sh\n', mode=0o755):
    path = DIR + '/' + name
    with open(path, 'w') as f:
        f.write(head + text + '\n')
    os.chmod(path, mode)
    return path


# Both proxies run at once: what a script remembers goes under the number of its parent.
# What the command is given, on the standard error it shares with the proxy. Only the first run
# says it, so the number of runs does not matter.
TELL = script('tell', '''if /bin/mkdir "$0.once.$PPID" 2>/dev/null; then
  { echo "args: $0 $*"; /usr/bin/env | /bin/grep -v '^\\(PWD\\|SHLVL\\|_\\|OLDPWD\\)=' | /usr/bin/sort
    echo "cwd: $(pwd)"; echo "fds: $(/bin/ls /proc/$$/fd | /usr/bin/tr '\\n' ' ')"
    /bin/grep '^Sig[BIC]' /proc/self/status; echo "nofile: $(ulimit -Sn) $(ulimit -Hn)"; } >&2
fi
rmdir_later=1''')


def case(name, command, server='', globals_='', backend='', seconds=0.8, cli=None, more='',
         config=None, path=None, check='check inter 5s', **extra):
    text = config or ('backend b\n  option external-check\n  external-check command %s\n%s%s'
                      '  server s {s1} %s %s\n' % (
                          command, '' if path is None else '  external-check path %s\n' % path,
                          backend, check, server))
    text = text + more
    extra.setdefault('global', '  external-check\n  insecure-fork-wanted\n  chroot /\n' + globals_)

    def forget():
        for name in os.listdir(DIR):
            if name.startswith(('tell.once', 'order.once')):
                shutil.rmtree(DIR + '/' + name, ignore_errors=True)
    CASES.append(dict(name=name, config=text, servers={'s1': [('hang',)]}, seconds=seconds,
                      before=forget,
                      cli=list(cli if cli is not None else [(0.4, STAT), (0.5, STATE)]), **extra))


case('tell', TELL)
case('tell-preserve', TELL, globals_='  external-check preserve-env\n  setenv FOO bar\n'
     '  unsetenv HOME\n  setenv HAPROXY_SERVER_NAME mine\n')
# The order, as the program was started with it (a shell sorts what it passes on).
ORDER = script('order', '''if /bin/mkdir "$0.once.$PPID" 2>/dev/null; then
  /usr/bin/tr '\\0' '\\n' < /proc/$$/environ | /bin/grep -v '^\\(PWD\\|SHLVL\\|_\\|OLDPWD\\)=' >&2
fi''')
case('order', ORDER, path=DIR + ':/usr/bin')
case('order-preserve', ORDER, globals_='  external-check preserve-env\n  setenv FOO bar\n'
     '  unsetenv HOME\n  setenv HAPROXY_SERVER_NAME mine\n')
case('tell-path', 'tell', path=DIR + ':/usr/bin:/bin')
case('tell-listen', TELL, config='listen b\n  bind 127.0.0.1:18641\n  bind 127.0.0.2:18642\n'
     '  option external-check\n  external-check command %s\n  maxconn 5\n'
     '  server s {s1} check inter 5s maxconn 7 ssl verify none id 9\n' % TELL)
case('tell-listen-unix', TELL, config='listen b\n  bind unix@%s/u.sock\n  mode tcp\n'
     '  option external-check\n  external-check command %s\n'
     '  server s unix@/nowhere check inter 5s\n' % (DIR, TELL))
case('tell-listen-abns', TELL, config='listen b\n  bind abns@checks-external\n'
     '  bind 127.0.0.1:18643-18645\n  option external-check\n  external-check command %s\n'
     '  server s [::1]:80 check inter 5s proto h1\n' % TELL)
case('tell-h2', TELL, server='proto h2 id 300', backend='  id 77\n')
case('tell-ulimit', TELL, globals_='  ulimit-n 100\n  maxconn 20\n')
case('tell-quiet', script('quiet', '/bin/ls /proc/$$/fd > %s/quiet.out; exit $(/usr/bin/wc -l < %s/quiet.out)'
                          % (DIR, DIR)), args=['-q'])
for code in (0, 1, 2, 126, 127, 200, 255):
    case('exit-%d' % code, script('exit%d' % code, 'exit %d' % code),
         seconds=1.2, check='check inter 300ms rise 2 fall 2',
         cli=[(0.4, STAT), (1.0, STAT), (1.05, STATE)])
for sig in ('TERM', 'KILL', 'SEGV'):
    case('signal-' + sig, script('sig' + sig, 'kill -%s $$' % sig))
case('missing', DIR + '/missing')
case('not-executable', script('noexec', 'exit 0', mode=0o644))
case('directory', DIR)
case('no-shebang', script('noshebang', 'exit 3', head=''))
case('bad-interpreter', script('badinterp', 'exit 0', head='#!/nowhere/sh\n'))
case('not-on-path', 'nowhere', path='/usr/bin')
case('empty-path', 'true', path='""')
# `execvp()`: what is refused is remembered and the search goes on; a name too long ends it before
# it begins; a script without an interpreter line is run by the shell also when `PATH` finds it.
os.makedirs(DIR + '/first', 0o755)
script('first/again', 'exit 0', mode=0o644)
script('again', 'exit 5')
script('barely', 'echo "$0 $*" >&2; exit 4', head='')
case('refused-then-found', 'again', path=DIR + '/first:' + DIR)
case('refused-only', 'again', path=DIR + '/first:/nowhere')
case('no-shebang-on-path', 'barely', path='/nowhere:' + DIR)
case('name-too-long', 'n' * 256, path=DIR)
case('path-too-long', DIR + '/' + 'n' * 256)
case('through-a-file', DIR + '/again/x')
case('loop', DIR + '/loop')
os.symlink(DIR + '/loop', DIR + '/loop')
case('missing-quiet', DIR + '/missing', args=['-q'])
case('missing-verbose', DIR + '/missing', args=['-q', '-V'])
# Without `chroot` the proxy started by root shuts itself into an empty directory.
case('default-chroot', script('jailed', 'exit 0'))
CASES[-1]['global'] = '  external-check\n  insecure-fork-wanted\n'
# Time. The default `PATH` of a check is empty: programs need their whole name.
SLOW = script('slow', 'exec /bin/sleep 3')
case('timeout', SLOW, check='check inter 300ms fall 2', seconds=1.1,
     cli=[(0.15, STAT), (0.45, STAT), (0.5, STATE), (0.95, STAT)])
case('timeout-connect-alone', SLOW, check='check inter 900ms',
     backend='  timeout connect 100ms\n', seconds=0.6, cli=[(0.3, STAT)])
case('timeout-connect-check', SLOW, check='check inter 900ms',
     backend='  timeout connect 100ms\n  timeout check 5s\n', seconds=0.6, cli=[(0.3, STAT)])
case('timeout-check-alone', SLOW, check='check inter 300ms',
     backend='  timeout check 50ms\n', seconds=0.6, cli=[(0.15, STAT), (0.45, STAT)])
case('ignores-term', script('stubborn', "trap '' TERM; /bin/sleep 0.5; echo done >&2"),
     check='check inter 200ms', seconds=1.0, cli=[(0.3, STAT)])
case('exits-on-term', script('polite', "trap 'echo term >&2; exit 0' TERM; /bin/sleep 1 & wait"),
     check='check inter 300ms', seconds=0.5, cli=[(0.4, STAT)])
FLIP = script('flip', 'if /bin/mkdir "%s/flip.d.$PPID" 2>/dev/null; then exit 0; else /bin/rmdir "%s/flip.d.$PPID"; '
                      'exit 1; fi' % (DIR, DIR))
case('flip', FLIP, check='check inter 200ms rise 1 fall 1', seconds=1.1)
case('flip-rise', FLIP, check='check inter 200ms fastinter 100ms downinter 500ms rise 3 fall 3',
     seconds=1.6)
# The code of the run before stays shown while the next runs, and after a time limit.
CODE = script('code', 'if /bin/mkdir "%s/code.d.$PPID" 2>/dev/null; then exit 3; else exec /bin/sleep 3; fi' % DIR)
case('code-stays', CODE, check='check inter 600ms rise 3 fall 3', seconds=1.6,
     cli=[(0.3, STAT), (0.9, STAT), (1.5, STAT)])
# Commands.
cmd = lambda *l: [(0.3 + i * 0.1, c) for i, c in enumerate(l)]
case('cli', script('ok', 'exit 0'), check='check inter 30s', seconds=1.4, cli=cmd(
    STAT, 'disable health b/s', STAT, STATE, 'enable health b/s', 'set server b/s health down',
    STAT, 'set server b/s check-port 1', 'set server b/s check-addr 127.0.0.1', STATE))
case('cli-addr', script('addr', 'echo "$*" "$HAPROXY_SERVER_ADDR:$HAPROXY_SERVER_PORT" >&2'),
     check='check inter 400ms', seconds=1.4,
     cli=[(0.2, 'set server b/s addr 127.0.0.9 port 99'), (0.6, STATE)])
case('disabled', script('loud', 'echo ran >&2'), check='check inter 200ms', server='disabled',
     seconds=0.7)
case('maint-cli', script('loud2', 'echo ran >&2'), check='check inter 250ms', seconds=1.0,
     cli=[(0.35, 'set server b/s state maint'), (0.9, 'set server b/s state ready')])
# With an agent beside it.
case('with-agent', script('ok2', 'exit 0'), server='agent-check agent-port 1 agent-inter 300ms',
     check='check inter 300ms', seconds=1.0)
# Who the program is and what it may do, taken over from the thread which started it.
WHO = script('who', "/bin/grep -E '^(Uid|Gid|Groups|Cap|NoNewPrivs|Seccomp|Umask|Cpus_allowed_list)' /proc/self/status >&2")
for name, more_globals in (('root', ''), ('nobody', '  user nobody\n  group daemon\n'),
                           ('setuid-wanted', '  user nobody\n  insecure-setuid-wanted\n'),
                           ('capabilities', '  user nobody\n  setcap cap_net_raw,cap_net_admin\n'),
                           ('cpu-map', '  nbthread 1\n  cpu-map 1 1\n')):
    case('who-' + name, WHO, globals_=more_globals)
# `fork()` fails: without `insecure-fork-wanted` the limit of processes is 0, which root ignores.
NOBODY = '  external-check\n  chroot /\n  user nobody\n'
FAIL = script('never', 'exit 0')
case('cannot-fork', FAIL, check='check inter 300ms fall 2 rise 2', seconds=1.0,
     cli=[(0.4, STAT), (0.8, STAT), (0.85, STATE)])
CASES[-1]['global'] = NOBODY
# Somebody lowers the hard limit of the running proxy, here the command itself: later commands
# cannot be given the limits of the start back, and the child says so.
LOWER = script('lower', 'echo "nofile: $(ulimit -Sn) $(ulimit -Hn)" >&2\n/usr/bin/prlimit --pid=$PPID --nofile=500:600')
case('limits-not-restored', LOWER, config='backend b\n  option external-check\n'
     '  external-check command %s\n  server s {s1} check inter 250ms\n' % LOWER)
CASES[-1]['global'] = NOBODY + '  insecure-fork-wanted\n'
CASES[-1]['wrap'] = ['prlimit', '--nofile=1000:4000', '--']
