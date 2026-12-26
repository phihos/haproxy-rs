# Checks and traffic through a SOCKS4 proxy (`socks4`, `check-via-socks4`). See checks.py.
CASES = []
STAT = 'show stat b 4 -1'
RECV = ('recv', 16)
GRANTED = b'\x00\x5a' + b'\x00' * 6
DENIED = b'\x00\x5b' + b'\x00' * 6
HTTP = b'HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok'


def case(name, plan, check='check inter 5s check-via-socks4', server='', seconds=0.8, backend='',
         address='127.0.0.9:8080', config=None, cli=None, **extra):
    text = config or ('backend b\n%s  server s %s socks4 {s1} %s %s\n' % (backend, address, check,
                                                                          server))
    CASES.append(dict(name=name, config=text, servers={'s1': plan}, seconds=seconds,
                      cli=list(cli if cli is not None else [(0.5, STAT)]), **extra))


HANG = ('hang',)
ANSWERS = [
    ('granted', [RECV, ('send', GRANTED), HANG]),
    ('denied', [RECV, ('send', DENIED), HANG]),
    ('denied-close', [RECV, ('send', DENIED), ('close',)]),
    ('silent', [HANG]),
    ('read-close', [RECV, ('close',)]),
    ('read-reset', [RECV, ('reset',)]),
    ('read-shut', [RECV, ('shut',), HANG]),
    ('partial-close', [RECV, ('send', GRANTED[:3]), ('sleep', 0.1), ('close',)]),
    ('partial-hang', [RECV, ('send', GRANTED[:3]), HANG]),
    ('partial-then-rest', [RECV, ('send', GRANTED[:3]), ('sleep', 0.1), ('send', GRANTED[3:]), HANG]),
    ('partial-deny', [RECV, ('send', DENIED[:2]), ('sleep', 0.1), ('send', DENIED[2:]), HANG]),
    ('bytewise', [RECV, ('drip', GRANTED, 0.02), HANG]),
    ('early', [('send', GRANTED), HANG]),
    ('partial-reset', [RECV, ('send', GRANTED[:3]), ('sleep', 0.1), ('reset',)]),
    ('garbage', [RECV, ('send', b'HTTP/1.1 200 OK\r\n\r\n'), HANG]),
    ('long', [RECV, ('send', GRANTED + HTTP), HANG]),
    ('version', [RECV, ('send', b'\x07\x5a' + b'x' * 6), HANG]),
]
for name, plan in ANSWERS:
    # A plain connection check, an HTTP check, and one with TLS behind the proxy.
    case('tcp-' + name, plan, backend='  timeout check 500ms\n')
    case('http-' + name, plan, backend='  option httpchk\n  timeout check 500ms\n')
    case('tls-' + name, plan, check='check inter 5s check-via-socks4 check-ssl verify none',
         backend='  timeout check 500ms\n')

for name, plan in ANSWERS:
    # What the check's time ends.
    case('expiry-' + name, plan, check='check inter 600ms check-via-socks4',
         backend='  timeout check 300ms\n  timeout connect 200ms\n')
    case('expiry-tls-' + name, plan, check='check inter 600ms check-via-socks4 check-ssl verify none',
         backend='  timeout check 300ms\n  timeout connect 200ms\n')
case('granted-http', [RECV, ('send', GRANTED), ('recv',), ('send', HTTP), HANG],
     backend='  option httpchk\n')
case('not-via', [('recv',), ('send', HTTP), HANG], check='check inter 5s',
     address='{s1}', backend='  option httpchk\n')
case('no-proxy-there', [HANG], config='backend b\n  server s 127.0.0.9:8080 socks4 127.0.0.1:1 '
     'check inter 5s check-via-socks4\n')
case('send-proxy', [RECV, ('send', GRANTED), ('recv',), ('send', HTTP), HANG],
     check='check inter 5s check-via-socks4 check-send-proxy', backend='  option httpchk\n')
case('tcp-check-connect', [RECV, ('send', GRANTED), ('recv',), ('send', HTTP), HANG],
     check='check inter 5s', backend='  option tcp-check\n  tcp-check connect via-socks4\n'
     '  tcp-check send GET\\r\\n\\r\\n\n  tcp-check expect string 200\n')
case('tcp-check-connect-port', [RECV, ('send', GRANTED), HANG], check='check inter 5s',
     backend='  option tcp-check\n  tcp-check connect via-socks4 port 99\n')
case('tcp-check-default', [RECV, ('send', GRANTED), HANG],
     backend='  option tcp-check\n  tcp-check connect default\n')
case('check-port', [RECV, ('send', GRANTED), HANG],
     check='check inter 5s check-via-socks4 port 77 addr 127.0.0.3')
case('agent', [RECV, ('send', GRANTED), ('send', b'down\n'), HANG],
     check='agent-check agent-port 99 agent-inter 5s check-via-socks4')
case('agent-not-via', [HANG], check='agent-check agent-port 99 agent-inter 5s',
     address='{s1}')

# Traffic.
FRONT = 'frontend f\n  bind {fe}\n  mode %s\n  default_backend b\nbackend b\n  mode %s\n%s' \
        '  server s %s socks4 {s1} %s\n'
LOG = ('global_log')


def traffic(name, plan, mode='http', server='', backend='', address='127.0.0.9:8080', paths=('/a',),
            seconds=0.8):
    text = FRONT % (mode, mode, '  option httplog\n' if 0 else backend, address, server)
    CASES.append(dict(
        name=name, config=text, servers={'s1': plan}, seconds=seconds, mode=mode,
        options='  log stderr format raw local0\n  log-format "%ST %tsc %rc %[bc_err] '
                '%[bc_err_str] %si:%sp"\n  log global\n',
        requests=[(0.2 + i * 0.15, p) for i, p in enumerate(paths)], cli=[(seconds - 0.1, STAT)]))


for name, plan in ANSWERS:
    traffic('http-traffic-' + name, plan, backend='  timeout connect 300ms\n  timeout server 300ms\n')
    traffic('tcp-traffic-' + name, plan, mode='tcp',
            backend='  timeout connect 300ms\n  timeout server 300ms\n')
ANSWER = [RECV, ('send', GRANTED), ('recv',), ('send', HTTP), ('recv',), ('send', HTTP), HANG]
traffic('traffic-reuse', ANSWER, paths=('/a', '/b'), backend='  http-reuse always\n')
traffic('traffic-proxy-v1', ANSWER, server='send-proxy')
traffic('traffic-proxy-v2', ANSWER, server='send-proxy-v2')
traffic('traffic-tls', [RECV, ('send', GRANTED), HANG], server='ssl verify none',
        backend='  timeout connect 300ms\n')
CASES.append(dict(
    name='tls-without-socks4', mode='http', seconds=0.8, servers={'s1': [HANG]},
    config='frontend f\n  bind {fe}\n  mode http\n  default_backend b\nbackend b\n  mode http\n'
           '  timeout connect 300ms\n  server s {s1} ssl verify none\n',
    requests=[(0.2, '/a')], cli=[]))
traffic('traffic-h2', [RECV, ('send', GRANTED), ('recv', 24), HANG], server='proto h2',
        backend='  timeout server 300ms\n')
traffic('traffic-h2-denied', [RECV, ('send', DENIED), HANG], server='proto h2',
        backend='  timeout server 300ms\n')
traffic('traffic-retry', [RECV, ('send', DENIED), HANG], backend='  retries 2\n'
        '  option redispatch\n  timeout connect 300ms\n', seconds=4)
