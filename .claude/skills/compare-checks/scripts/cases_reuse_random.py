# Random `check-reuse-pool` settings with traffic over the same pool: `SEED=1 N=40 checks.py cases_reuse_random.py`.
# The servers answer by the number of the request on their connection, so runs agree; one thread, as which of them
# a connection is left on is chance.
import os, random

RECV = ('recv',)
def frame(kind, flags, sid, payload=b''):
    return len(payload).to_bytes(3, 'big') + bytes([kind, flags]) + sid.to_bytes(4, 'big') + payload

def h1_reply(r):
    version = r.choice([b'1.1'] * 6 + [b'1.0'])
    status = r.choice([b'200 OK'] * 6 + [b'503 No', b'404 No', b'302 Found'])
    body = r.choice([b'', b'ok'])
    head = b'HTTP/' + version + b' ' + status + b'\r\n'
    head += r.choice([b''] * 6 + [b'Connection: close\r\n', b'Connection: keep-alive\r\n'])
    if r.random() < 0.15:
        return head + b'Transfer-Encoding: chunked\r\n\r\n' + (b'2\r\nok\r\n' if body else b'') + b'0\r\n\r\n'
    reply = head + b'Content-Length: %d\r\n\r\n' % len(body) + body
    return reply + (b'x' if r.random() < 0.05 else b'')

def h1_plan(r):
    steps = []
    for i in range(30):
        steps += [RECV, ('send', h1_reply(r))]
        if i < 4 and r.random() < 0.06:
            return steps + [r.choice([('close',), ('reset',)])]
        if i < 4 and r.random() < 0.05:
            return steps + [RECV, r.choice([('close',), ('reset',), ('hang',)])]
    return steps + [('hang',)]

def h2_plan(r):
    steps = [RECV, ('send', frame(4, 0, 0) + frame(4, 1, 0)), ('sleep', 0.02)]
    for i in range(12):
        if i:
            steps.append(RECV)
        status = r.choice([b'\x88'] * 6 + [b'\x8e', b'\x8d'])
        data = r.random() < 0.3
        steps.append(('send', frame(1, 4 if data else 5, 2 * i + 1, status) + (frame(0, 1, 2 * i + 1, b'ok') if data else b'')))
        if i < 4 and r.random() < 0.06:
            return steps + [r.choice([('close',), ('send', frame(7, 0, 0, (2 * i + 1).to_bytes(4, 'big') + bytes(4)))]), ('hang',)]
    return steps + [('hang',)]

def build(seed):
    r = random.Random(seed)
    h2 = r.random() < 0.35
    back = '  option httpchk\n'
    send = '  http-check send meth %s uri /h' % r.choice(['GET', 'OPTIONS', 'HEAD'])
    if not h2 and r.random() < 0.85:
        send += ' ver HTTP/1.%d' % r.choice([1, 1, 1, 0])
    send += ' hdr host a'
    if not h2:
        send += r.choice([' hdr connection keep-alive'] * 5 + ['', ' hdr connection close', ' hdr connection foo'])
    connect = r.choice([''] * 6 + ['  http-check connect\n', '  http-check connect default\n', '  http-check connect linger\n'])
    back += connect + send + '\n'
    if connect:
        back += '  http-check expect status 200-399\n'
    elif r.random() < 0.2:
        back += r.choice(['  http-check expect status 200\n', '  http-check expect string ok\n', '  http-check disable-on-404\n'])
    back += '  http-reuse %s\n' % r.choice(['always'] * 4 + ['aggressive', 'safe', 'safe', 'never'])
    if r.random() < 0.2:
        back += '  retry-on conn-failure empty-response response-timeout\n'
    if r.random() < 0.15:
        back += '  option %s\n' % r.choice(['httpclose', 'http-server-close', 'http-keep-alive'])
    if r.random() < 0.2:
        back += '  timeout check %dms\n' % r.choice([150, 250])
    server = 'check inter 300ms check-reuse-pool'
    if h2:
        server += ' proto h2'
    for chance, words in ((0.08, 'pool-max-conn 0'), (0.08, 'pool-max-conn 1'), (0.06, 'pool-purge-delay 0'), (0.1, 'max-reuse %d' % r.choice([0, 1, 2])),
                          (0.06, 'check-pool-conn-name x'), (0.06, 'pool-conn-name str(x)'), (0.05, 'pool-low-conn 2'), (0.04, 'port {s1port}'),
                          (0.04, 'send-proxy')):
        if r.random() < chance:
            server += ' ' + words
    plan = h2_plan(r) if h2 else h1_plan(r)
    conf = 'backend b\n%s  server s {s1} %s\n' % (back, server)
    case = dict(name='r%d' % seed, config=conf, servers={'s1': plan}, seconds=1.4,
                cli=[(1.25, 'show stat b 4 -1'), (1.25, 'show servers conn b')], **{'global': '  nbthread 1'})
    if r.random() < 0.5:
        case['config'] = 'frontend f\n  bind {fe}\n  default_backend b\n' + conf
        case['requests'] = [(t, '/%d' % i) for i, t in enumerate(sorted(r.sample([0.1, 0.16, 0.45, 0.52, 0.75, 1.05], r.randint(1, 4))))]
    return case

FIRST = int(os.environ.get('SEED', 1))
CASES = [build(seed) for seed in range(FIRST, FIRST + int(os.environ.get('N', 40)))]
