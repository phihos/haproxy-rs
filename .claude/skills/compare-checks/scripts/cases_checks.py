# Answers, failures and state changes of health checks. See checks.py.
OK = b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n'
BAD = b'HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n'
RECV = ('recv',)


def http(reply, *after):
    return [RECV, ('send', reply)] + list(after)


def backend(lines, server='check inter 300ms', more=''):
    return 'backend b\n%s\n  server s {s1} %s\n%s' % (lines, server, more)


STAT = 'show stat b 4 -1'
CASES = []


def case(name, config, plan, seconds=1.0, cli=(), **more):
    CASES.append(dict(name=name, config=config, servers={'s1': plan}, seconds=seconds,
                      cli=list(cli), **more))


H = '  option httpchk'
T = '  option tcp-check\n  tcp-check send PING\\r\\n\n  tcp-check expect string PONG'

case('l4', backend(''), [('hang',)], cli=[(0.8, STAT)])
case('http-ok', backend(H), http(OK), cli=[(0.8, STAT), (0.8, 'show servers state')])
case('http-503', backend(H), http(BAD), cli=[(0.8, STAT)])
case('http-hang', backend(H + '\n  timeout check 200ms'), [RECV, ('hang',)], cli=[(1.0, STAT)],
     seconds=1.2)
case('http-hang-no-timeout-check', backend(H, 'check inter 500ms'), [RECV, ('hang',)],
     seconds=1.4)
case('http-close', backend(H), [RECV, ('close',)])
case('http-reset', backend(H), [RECV, ('reset',)])
case('http-junk', backend(H), http(b'junk\r\n\r\n', ('close',)))
case('http-partial-hang', backend(H + '\n  timeout check 200ms'), http(b'HTTP/1.1 200 OK\r\nX:',
     ('hang',)))
case('http-partial-close', backend(H), http(b'HTTP/1.1 200 OK\r\nX:', ('close',)))
case('http-100', backend(H), http(b'HTTP/1.1 100 Continue\r\n\r\n' + BAD, ('close',)))
case('http-head-then-hang', backend(H + '\n  timeout check 200ms\n  http-check expect string ab'),
     http(b'HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n', ('hang',)))
case('http-body-short', backend(H + '\n  http-check expect string xyz'),
     http(b'HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc', ('close',)))
case('http-body-none', backend(H + '\n  http-check expect string xyz'), http(OK))
case('http-body-match-early', backend(H + '\n  timeout check 200ms\n  http-check expect string abc'),
     http(b'HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc', ('hang',)))
case('http-body-not', backend(H + '\n  http-check expect ! string abc'),
     http(b'HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc'))
case('http-body-regex', backend(H + '\n  http-check expect rstring ^a.c$'),
     http(b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n2\r\nbc\r\n0\r\n\r\n'))
case('http-body-huge', backend(H + '\n  http-check expect string never'),
     http(b'HTTP/1.1 200 OK\r\nContent-Length: 999999\r\n\r\n', ('flood',)))
case('http-body-huge-match', backend(H + '\n  http-check expect string xxx'),
     http(b'HTTP/1.1 200 OK\r\nContent-Length: 999999\r\n\r\n', ('flood',)))
case('http-head-huge', backend(H), http(b'HTTP/1.1 200 OK\r\nX: ', ('flood',)))
case('http-drip', backend(H + '\n  timeout check 300ms'),
     [RECV, ('drip', OK, 0.05)], seconds=1.4)
case('http-rstatus', backend(H + '\n  http-check expect ! rstatus ^3'),
     http(b'HTTP/1.1 302 Found\r\nContent-Length: 0\r\n\r\n'))
case('http-status-list', backend(H + '\n  http-check expect status 200,300-302,404'),
     http(b'HTTP/1.1 404 NF\r\nContent-Length: 0\r\n\r\n'))
case('http-hdr-split', backend(H + '\n  http-check expect hdr name X-A value 2'),
     http(b'HTTP/1.1 200 OK\r\nX-A: 1, 2\r\nContent-Length: 0\r\n\r\n'))
case('http-fhdr', backend(H + '\n  http-check expect fhdr name X-A value 2'),
     http(b'HTTP/1.1 200 OK\r\nX-A: 1, 2\r\nContent-Length: 0\r\n\r\n'))
case('http-disable-404', backend(H + '\n  http-check disable-on-404'),
     lambda n, t: http(OK if n < 2 else b'HTTP/1.1 404 NF\r\nContent-Length: 0\r\n\r\n'),
     seconds=1.5, cli=[(1.3, STAT)])
case('http-on-error', backend(H + '\n  http-check expect status 200 on-success "fine %[res.hdr(x)]" '
     'on-error "no %[res.hdr(x)]" status-code res.hdr(y)'),
     http(b'HTTP/1.1 201 C\r\nX: ex\r\nY: 42\r\nContent-Length: 0\r\n\r\n'))
case('http-send', backend(H + '\n  http-check send meth POST uri /%[be_name] ver HTTP/1.1 hdr Host '
     'h:1 hdr X-S %[srv_name]-%[str(a)] body-lf %[be_name]\n  http-check send-state'), http(OK))
case('http-head', backend(H + ' HEAD /x'), http(b'HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n'))
case('http-connect-twice', backend(H + '\n  http-check connect\n  http-check send uri /a\n'
     '  http-check expect status 200\n  http-check connect\n  http-check send uri /b\n'
     '  http-check expect status 200'), http(OK))

case('tcp-ok', backend(T), [('recv',), ('send', b'PONG'), ('hang',)])
case('tcp-split', backend(T), [('recv',), ('drip', b'PONG', 0.02), ('hang',)])
case('tcp-mismatch', backend(T), [('recv',), ('send', b'nope')])
case('tcp-mismatch-close', backend(T), [('recv',), ('send', b'nope'), ('close',)])
case('tcp-empty-close', backend(T), [('recv',), ('close',)])
case('tcp-reset', backend(T), [('recv',), ('reset',)])
case('tcp-hang', backend(T + '\n  timeout check 200ms'), [('recv',), ('hang',)])
case('tcp-partial', backend(T + '\n  timeout check 200ms'), [('recv',), ('send', b'PO'), ('hang',)])
case('tcp-flood', backend(T), [('recv',), ('flood',)])
case('tcp-min-recv', backend('  option tcp-check\n  tcp-check expect string ab min-recv 4\n'
     '  timeout check 200ms'), [('send', b'xab'), ('hang',)])
case('tcp-inverse-chain', backend('  option tcp-check\n  tcp-check expect ! string err\n'
     '  tcp-check expect ! string bad\n  tcp-check expect string ok'),
     [('send', b'xx'), ('sleep', 0.05), ('send', b'bad ok'), ('hang',)])
case('tcp-comment', backend('  option tcp-check\n  tcp-check comment "my \\"c\\""\n'
     '  tcp-check send PING\n  tcp-check expect string PONG'), [('recv',), ('send', b'no')])
case('tcp-binary', backend('  option tcp-check\n  tcp-check send-binary 00ff10\n'
     '  tcp-check expect binary 0102'), [('recv', 3), ('send', b'\x00\x01\x02'), ('hang',)])
case('tcp-rbinary', backend('  option tcp-check\n  tcp-check expect rbinary ^0[1]'),
     [('send', b'\x01'), ('hang',)])
case('tcp-lf', backend('  option tcp-check\n  tcp-check set-var(check.x) str(q)\n'
     '  tcp-check send-lf "%[var(check.x)] %[be_name]/%[srv_name] %[check.x,length]"\n'
     '  tcp-check expect string-lf "%[var(check.x)]"'), [('recv',), ('send', b'q'), ('hang',)])
case('tcp-connect-port', backend('  option tcp-check\n  tcp-check connect\n'
     '  tcp-check connect port 1 comment "nobody"'), [('hang',)])
case('tcp-connect-refused-first', backend('  option tcp-check\n  tcp-check connect port 1'),
     [('hang',)])
case('tcp-port-expr', backend('  option tcp-check\n  tcp-check connect port int(1)\n'), [('hang',)])
case('tcp-linger', backend('  option tcp-check\n  tcp-check connect linger\n  tcp-check send a'),
     [('recv', 1), ('hang',)])
case('tcp-send-only', backend('  option tcp-check\n  tcp-check send hello'), [('hang',)])
case('send-proxy', backend('  option tcp-check\n  tcp-check send hi\\n',
     'check inter 300ms check-send-proxy'), [('recv',), ('hang',)])
case('send-proxy-v2', backend('  option tcp-check\n  tcp-check send hi\\n',
     'check inter 300ms send-proxy-v2'), [('recv',), ('hang',)])
case('tls-plain', backend('  option tcp-check\n  tcp-check connect ssl',
     'check inter 300ms verify none'), [('recv', 1), ('send', b'hello\r\n\r\n'), ('close',)])
case('connect-twice', backend('  option tcp-check\n  tcp-check connect\n  tcp-check send a\n'
     '  tcp-check expect string x\n  tcp-check connect\n  tcp-check send b\n  tcp-check expect string x'),
     [('recv', 1), ('send', b'x')])
case('connect-twice-unread', backend('  option tcp-check\n  tcp-check connect\n'
     '  tcp-check send a\n  tcp-check connect\n  tcp-check send b'), [('send', b'zz'), ('hang',)])
case('tls-closed', backend('', 'check inter 300ms check-ssl verify none'), [('close',)])

case('smtp', 'backend b\n  option smtpchk EHLO x.example\n  server s {s1} check inter 300ms\n',
     [('send', b'220 hi\r\n'), ('recv', 16), ('send', b'250-a\r\n250 b\r\n'), ('recv', 6),
      ('send', b'221 bye\r\n'), ('hang',)], mode='tcp')
case('smtp-421', 'backend b\n  option smtpchk\n  server s {s1} check inter 300ms\n',
     [('send', b'421 later\r\n'), ('hang',)], mode='tcp')
case('redis', backend('  option redis-check'), [('recv',), ('send', b'+PONG\r\n'), ('hang',)])
case('redis-bad', backend('  option redis-check'), [('recv',), ('send', b'-ERR no\r\n'), ('hang',)])
case('pgsql', backend('  option pgsql-check user u'), [('recv',),
     ('send', b'R\x00\x00\x00\x08\x00\x00\x00\x00'), ('hang',)])
case('pgsql-error', backend('  option pgsql-check user u'), [('recv',),
     ('send', b'E\x00\x00\x00\x10SFATAL\x00C123\x00\x00'), ('close',)])
MYSQL_HELLO = b'\x0a8.0.1\x00' + b'x' * 20
MYSQL = len(MYSQL_HELLO).to_bytes(3, 'little') + b'\x00' + MYSQL_HELLO
case('mysql', backend('  option mysql-check'), [('send', MYSQL), ('hang',)])
case('mysql-user', backend('  option mysql-check user u post-41'),
     [('send', MYSQL), ('recv',), ('send', b'\x07\x00\x00\x02\x00\x00\x00\x02\x00\x00\x00'),
      ('hang',)], seconds=1.0)
case('mysql-switch', backend('  option mysql-check user u'),
     [('send', MYSQL), ('recv',),
      ('send', b'\x17\x00\x00\x02\xfemysql_native_password\x00'), ('recv',),
      ('send', b'\x07\x00\x00\x04\x00\x00\x00\x02\x00\x00\x00'), ('hang',)])
case('mysql-error', backend('  option mysql-check'),
     [('send', b'\x0b\x00\x00\x00\xff\x15\x04denied!!'), ('close',)])
case('ldap', backend('  option ldap-check'), [('recv',),
     ('send', b'\x30\x0c\x02\x01\x01\x61\x07\x0a\x01\x00\x04\x00\x04\x00'), ('hang',)],
     seconds=1.5, cli=[(1.3, STAT)])
case('ldap-49', backend('  option ldap-check'), [('recv',),
     ('send', b'\x30\x0c\x02\x01\x01\x61\x07\x0a\x01\x31\x04\x00\x04\x00'), ('hang',)])
case('spop-disconnect', 'backend b\n  option spop-check\n  server s {s1} check inter 300ms\n',
     [('recv',), ('send', b'\x00\x00\x00\x12\x66\x00\x00\x00\x01\x00\x00\x0bstatus-code\x03\x04'),
      ('hang',)], mode='tcp')
case('ssl-hello', backend('  option ssl-hello-chk'), [('recv', 1),
     ('send', b'\x15\x03\x00\x00\x02\x02\x28'), ('hang',)])

# Rise and fall, intervals and what follows of a server's state.
case('rise-fall', backend(H, 'check inter 300ms fastinter 100ms downinter 500ms rise 3 fall 2'),
     lambda n, t: http(OK if t < 0.4 or t > 1.5 else BAD), seconds=2.8,
     cli=[(1.2, STAT), (2.7, STAT)])
case('rise-fall-default', 'backend b\n  option httpchk\n  default-server inter 200ms\n'
     '  server s {s1} check\n', lambda n, t: http(OK if t < 0.5 else BAD), seconds=1.6)
for state in ('fully-up', 'up', 'down', 'fully-down'):
    case('init-state-' + state, backend(H, 'check inter 300ms rise 2 fall 2 init-state ' + state),
         [RECV, ('sleep', 0.15), ('send', OK)], seconds=1.0, cli=[(0.07, STAT), (0.9, STAT)])
    case('init-state-%s-bad' % state,
         backend(H, 'check inter 300ms rise 2 fall 2 init-state ' + state), http(BAD))
case('disabled', backend(H, 'check inter 300ms disabled'), http(OK), seconds=1.2,
     cli=[(0.1, STAT), (0.3, 'enable server b/s'), (0.35, STAT), (1.1, STAT)])
case('maint-cli', backend(H, 'check inter 5s'), http(OK), seconds=2.0,
     cli=[(0.5, 'disable server b/s'), (0.55, STAT), (0.55, 'show servers state b'),
          (1.27, 'enable server b/s'), (1.29, STAT), (1.9, STAT)])
case('health-cli', backend(H, 'check inter 5s'), http(OK), seconds=2.0,
     cli=[(0.5, 'set server b/s health down'), (0.55, STAT), (1.25, 'set server b/s health stopping'),
          (1.27, STAT), (1.35, 'set server b/s health up'), (1.37, STAT)])
case('disable-health', backend(H), http(OK), seconds=1.8,
     cli=[(0.4, 'disable health b/s'), (0.45, STAT), (1.2, 'enable health b/s'), (1.25, STAT),
          (1.3, 'enable health b/s2')])
case('check-port', backend(H), http(OK), seconds=1.2,
     cli=[(0.4, 'set server b/s check-port 1'), (1.0, STAT), (1.05, 'set server b/s check-port x')])
case('track', 'backend b\n  option httpchk\n  server s {s1} check inter 300ms rise 1 fall 1\n'
     'backend c\n  server t1 {s1} track b/s\n  server t2 {s1} track b/s\n'
     'backend d\n  server u {s1} track c/t1\n',
     lambda n, t: http(OK if t < 0.4 or t > 1.0 else BAD), seconds=1.8,
     cli=[(0.8, 'show stat'), (1.7, 'show stat'), (1.7, 'set server c/t1 health down')])
case('track-maint', 'backend b\n  server s {s1} check inter 300ms\n'
     'backend c\n  server t {s1} track b/s\nbackend d\n  server u {s1} track c/t\n',
     [('hang',)], seconds=1.6,
     cli=[(0.3, 'disable server b/s'), (0.35, 'show stat'), (0.4, 'disable server c/t'),
          (0.5, 'set server b/s state drain'), (0.55, 'show stat'),
          (0.7, 'set server c/t state ready'), (0.8, 'set server b/s state ready'),
          (0.9, 'show stat')])
case('track-disabled', 'backend b\n  server s {s1} check inter 300ms disabled\n'
     'backend c\n  server t {s1} track b/s\n', [('hang',)],
     cli=[(0.3, 'show stat'), (0.4, 'enable server b/s'), (0.6, 'show stat')])
def by_path(n, t):
    # Checks ask with OPTIONS and are answered well; requests of clients get what they name.
    return [RECV, ('answer',)]


FRONT = 'frontend f\n  bind {fe}\n  default_backend b\n'
for action in ('fail-check', 'sudden-death', 'mark-down', 'fastinter'):
    case('observe-l7-' + action, FRONT + backend(
        H, 'check inter 2s fastinter 100ms observe layer7 error-limit 2 on-error %s' % action),
        by_path, seconds=1.5, requests=[(0.2, '/500'), (0.25, '/404'), (0.3, '/500'),
                                        (0.35, '/503'), (0.9, '/500'), (0.95, '/500')],
        cli=[(0.39, STAT), (0.41, 'show stat b 4 -1'), (1.4, STAT)])
# `set-vars-from-map` in a ruleset, for two scopes and types.
import os, tempfile
MAP = os.path.join(tempfile.mkdtemp(), 'vars.map')
with open(MAP, 'w') as _map:
    _map.write('alpha one\nbeta 2\ngamma true\n')
for scope, kind in (('check', 'str'), ('check', 'int'), ('sess', 'bool')):
    case('vars-from-map-%s-%s' % (scope, kind),
         'backend b\n  option tcp-check\n  tcp-check set-vars-from-map(%s,%s,%s)\n'
         '  tcp-check send-lf "a=%%[var(%s.alpha)];b=%%[var(%s.beta)];g=%%[var(%s.gamma)]\\n"\n'
         '  server s {{s1}} check inter 300ms\n'.replace('{{', '{').replace('}}', '}')
         % (scope, MAP, kind, scope, scope, scope),
         [('recv', 5), ('sleep', 0.05), ('hang',)], seconds=0.8)

# What an HTTP/1 server does wrong with a request, as `observe` names it (health
# stays up, so that no line counts the sessions of the server).
for name, plan in (('close', [('close',)]), ('reset', [('reset',)]),
                   ('partial', [('send', b'HTTP/1.1 200 OK\r\n'), ('close',)]),
                   ('garbage', [('send', b'garbage\r\n\r\n')])):
    case('observe-l7-bad-' + name, FRONT + backend(
        H, 'check inter 5s rise 1 fall 3 observe layer7 error-limit 1 on-error fail-check'),
        lambda n, t, plan=plan: [RECV, ('answer',)] if n == 0 else [RECV] + plan,
        seconds=1.0, requests=[(0.3, '/a')], cli=[(0.7, 'show stat b 3 -1')])
case('observe-l4', FRONT + 'backend b\n  retries 0\n'
     '  server s 127.0.0.1:1 check addr 127.0.0.1 port %d inter 5s observe layer4 error-limit 2 '
     'on-error mark-down\n  server t {s1}\n' % 1, [RECV], seconds=0.8,
     requests=[(0.2, '/a'), (0.3, '/b'), (0.4, '/c')], cli=[(0.6, STAT)])
case('marked-down-shutdown', FRONT + backend(
    H, 'check inter 200ms rise 1 fall 1 on-marked-down shutdown-sessions'),
    lambda n, t: [RECV, ('answer',)], requests=[], cli=[(0.8, STAT)])
case('all-down-backup', FRONT + 'backend b\n  option httpchk\n'
     '  default-server inter 200ms rise 1 fall 1\n  server s {s1} check\n'
     '  server t {s2} check backup\n', lambda n, t: http(OK if t < 0.4 or t > 1.0 else BAD),
     seconds=1.6, requests=[(0.2, '/'), (0.8, '/'), (1.4, '/')])
CASES[-1]['servers']['s2'] = [RECV, ('answer',)]
case('slowstart', backend(H, 'check inter 500ms rise 1 fall 1 slowstart 4s weight 100'),
     lambda n, t: http(BAD if n == 0 else OK), seconds=5.5,
     cli=[(1.0, STAT), (2.6, STAT), (5.2, STAT)], unordered=False)
case('spread', 'backend b\n  server a {s1} check inter 800ms\n  server b {s1} check inter 800ms\n'
     '  server c {s1} check inter 800ms\n  server d {s1} check inter 800ms\n', [('hang',)],
     seconds=1.8, unordered=True, options='', global_='')
