# Random health checks: the protocol, the rules, what the server does with each connection, rise, fall and inter.
# SEED=1 N=40 python3 -B checks.py cases_random.py
import os
import random

R = random.Random(int(os.environ['SEED']))


def pick(*choices):
    return R.choice(choices)


def http_reply():
    status = pick('200 OK', '200 OK', '200 OK', '204 No', '301 Moved', '404 No', '503 Unavailable', '100 Continue')
    body = pick(b'', b'ok', b'abc def', b'y' * 3000, b'x' * 20000)
    head = 'HTTP/1.1 %s\r\n%s' % (status, pick('', 'x-state: up\r\n', 'x-state: down\r\n'))
    if R.random() < 0.8:
        head += 'Content-Length: %d\r\n' % (len(body) + pick(0, 0, 0, 5))
    return (head + '\r\n').encode() + body


def line_reply(protocol):
    return pick(*{
        'tcp': [b'PONG\r\n', b'PONG', b'-ERR no\r\n', b'PO'],
        'redis': [b'+PONG\r\n', b'-LOADING\r\n', b'+PONG', b'$4\r\nPONG\r\n'],
        'smtp': [b'220 a ESMTP\r\n', b'554 no\r\n', b'220-a\r\n220 b\r\n', b'22'],
        'mysql': [b'J\0\0\0\n8.0.1\0' + bytes(66), b'\x17\0\0\0\xff\x15\x04denied by the server', b'J\0\0'],
        'pgsql': [b'R\0\0\0\x08\0\0\0\0', b'R\0\0\0\x0c\0\0\0\x05salt', b'E\0\0\0\x0cSFATAL\0\0', b'R\0'],
        'ldap': [bytes.fromhex('300c02010161070a010004000400'), bytes.fromhex('300c02010161070a013104000400'), b'0'],
        'spop': [b'\0\0\0\x05\x65\0\0\0\x01', b'junk'],
    }[protocol])


def plan_of(reply):
    """What the server does with one connection."""
    how = pick('send', 'send', 'send', 'send-close', 'late', 'pieces', 'close', 'reset', 'hang', 'shut')
    if how == 'send':
        return [('recv',), ('send', reply)]
    if how == 'send-close':
        return [('recv',), ('send', reply), ('close',)]
    if how == 'late':
        return [('recv',), ('sleep', pick(0.05, 0.3)), ('send', reply)]
    if how == 'pieces':
        cut = R.randrange(len(reply) + 1)
        return [('recv',), ('send', reply[:cut]), ('sleep', 0.05), ('send', reply[cut:]), ('close',)]
    if how == 'close':
        return [('recv',), ('close',)]
    if how == 'reset':
        return [('recv',), ('reset',)]
    if how == 'hang':
        return [('recv',), ('hang',)]
    return [('recv',), ('shut',), ('hang',)]


def case(number):
    protocol = pick('l4', 'http', 'http', 'http', 'http', 'tcp', 'redis', 'smtp', 'mysql', 'pgsql', 'ldap', 'spop')
    lines, mode = [], 'http'
    if protocol == 'http':
        lines.append('  option httpchk%s' % pick('', ' GET /c', ' HEAD /', ' OPTIONS * HTTP/1.1\\r\\nhost:\\ a'))
        if R.random() < 0.6:
            lines.append('  http-check expect %s%s' % (pick('', '', '! '), pick(
                'status 200', 'status 200-204,301', 'string abc', 'rstatus ^[23]', 'rstring ^ok$', 'string def',
                'hdr name x-state value up', 'status 503')))
        if R.random() < 0.2:
            lines.append('  http-check disable-on-404')
    elif protocol == 'tcp':
        lines.append('  option tcp-check\n  tcp-check send PING\\r\\n\n  tcp-check expect %s' % pick(
            'string PONG', '! string ERR', 'rstring ^PO', 'binary 504f4e47', 'string PONG\\r'))
    elif protocol == 'redis':
        lines.append('  option redis-check')
    elif protocol == 'smtp':
        lines.append('  option smtpchk%s' % pick('', ' EHLO a.example', ' HELO b'))
    elif protocol == 'mysql':
        lines.append('  option mysql-check%s' % pick('', ' user haproxy', ' user haproxy pre-41'))
    elif protocol == 'pgsql':
        lines.append('  option pgsql-check user %s' % pick('haproxy', 'a'))
    elif protocol == 'ldap':
        lines.append('  option ldap-check')
    elif protocol == 'spop':
        lines.append('  option spop-check')
        mode = 'spop'
    # A server which answers in pieces takes 100ms: the recv's quiet moment and its pause.
    lines.append('  timeout check %s' % pick('150ms', '200ms'))
    replies = [http_reply() if protocol in ('http', 'l4') else line_reply(protocol) for _ in range(2)]
    plans = [plan_of(replies[0]), plan_of(replies[0]), plan_of(replies[1])]
    order = [pick(0, 0, 1, 2) for _ in range(4)]

    def plan(connection, _since, plans=plans, order=order):
        return plans[order[(connection // 2) % 4]]

    server = 'check inter 400ms rise %d fall %d' % (pick(1, 2), pick(1, 2, 3))
    server += pick('', '', ' backup', ' weight 3', ' observe layer4', ' on-marked-down shutdown-sessions')
    # The proxy is asked and killed between two checks, when none is under way: the next starts `inter` after the end.
    found = {'name': 'r%03d-%s' % (number, protocol), 'mode': mode, 'servers': {'s1': plan},
             'config': 'backend b\n%s\n  server s {s1} %s\n' % ('\n'.join(lines), server),
             'after': ('s1', pick(3, 4), 0.15), 'cli': [(0, 'show stat b 4 -1'), (0, 'show servers state b')]}
    if protocol == 'l4':
        # Reset before the handshake is over, which the server never accepts, and over at once: by the clock.
        del found['after']
        found['seconds'] = 1.57
        found['cli'] = [(1.5, 'show stat b 4 -1'), (1.52, 'show servers state b')]
    return found


CASES = [case(n) for n in range(int(os.environ.get('N', '40')))]
