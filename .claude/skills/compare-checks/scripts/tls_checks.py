#!/usr/bin/env python3
"""Checks over TLS of the reference and ours against a scripted TLS server: what
the server sees of each connection (session resumed, how it ends) and what the
proxy says.

    python3 -B tls_checks.py [name-part] [-v]     (REF=, OURS= as in checks.py)
"""
import os, signal, socket, ssl, struct, subprocess, sys, tempfile, threading, time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '../../../..'))
REF = os.environ.get('REF', '/home/user/upstream/ref/haproxy')
OURS = os.environ.get('OURS', os.path.join(ROOT, 'target/debug/haproxy'))
OK = b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'


class Server:
    """`act` of each connection: answer, hang (no TLS at all), stall (TLS, then
    silence), close, reset, garbage, alert, fin (shut after the hello)."""

    def __init__(self, act, context):
        self.act, self.context = act, context
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(('127.0.0.1', 0))
        self.sock.listen(64)
        self.port = self.sock.getsockname()[1]
        self.seen = []
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            entry = {'resumed': '-', 'end': 'open'}
            self.seen.append(entry)
            threading.Thread(target=self.serve, args=(conn, entry), daemon=True).start()

    def raw_end(self, conn):
        """Reads the socket until the peer ends it."""
        try:
            while conn.recv(65536):
                pass
            return 'closed'
        except ConnectionResetError:
            return 'reset'
        except OSError:
            return 'open'

    def serve(self, conn, entry):
        conn.settimeout(3)
        try:
            if self.act == 'hang':
                entry['end'] = self.raw_end(conn)
            elif self.act in ('close', 'reset', 'fin', 'garbage', 'alert'):
                if self.act != 'close':
                    conn.recv(65536)
                if self.act == 'reset':
                    conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
                    entry['end'] = 'we reset'
                elif self.act == 'alert':
                    conn.sendall(bytes([0x15, 3, 3, 0, 2, 2, 40]))
                    entry['end'] = self.raw_end(conn)
                elif self.act == 'garbage':
                    conn.sendall(b'HTTP/1.1 200 OK\r\n\r\n')
                    entry['end'] = self.raw_end(conn)
                elif self.act == 'fin':
                    conn.shutdown(socket.SHUT_WR)
                    entry['end'] = self.raw_end(conn)
                else:
                    entry['end'] = 'we closed'
            else:
                wire = conn.dup()
                secured = self.context.wrap_socket(conn, server_side=True)
                entry['resumed'] = secured.session_reused
                secured.recv(65536)
                if self.act == 'answer':
                    secured.sendall(OK)
                entry['end'] = self.raw_end(wire)
                wire.close()
                conn = secured
        except (ssl.SSLError, ConnectionResetError, BrokenPipeError, OSError) as error:
            entry['end'] = type(error).__name__
        conn.close()


def certificate(directory):
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '30',
                    '-subj', '/CN=server.example', '-addext', 'subjectAltName=DNS:server.example',
                    '-keyout', directory + '/key.pem', '-out', directory + '/cert.pem'],
                   check=True, capture_output=True)


def run(case, binary, directory):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(directory + '/cert.pem', directory + '/key.pem')
    if case.get('client_auth'):
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_verify_locations(directory + '/cert.pem')
    if case.get('tls13'):
        context.minimum_version = ssl.TLSVersion.TLSv1_3
    if case.get('tls12'):
        context.maximum_version = ssl.TLSVersion.TLSv1_2
    server = Server(case.get('act', 'answer'), context)
    text = ('global\n  stats socket %s/sock level admin\n%sdefaults\n  mode %s\n'
            '  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n%s'
            '  option log-health-checks\nbackend b\n  option httpchk\n'
            '  server s 127.0.0.1:%d check inter 300ms %s\n') % (
        directory, case.get('global', ''), case.get('mode', 'http'), case.get('defaults', ''),
        server.port, case['server'].format(dir=directory))
    with open(directory + '/c.cfg', 'w') as f:
        f.write(text)
    log = open(directory + '/err', 'w+b')
    proxy = subprocess.Popen([binary, '-f', directory + '/c.cfg', '-db'], stdout=log, stderr=log)
    time.sleep(case.get('seconds', 1.0))
    proxy.send_signal(signal.SIGKILL)
    proxy.wait()
    time.sleep(0.05)
    server.sock.close()
    log.seek(0)
    said = []
    for line in log.read().decode(errors='replace').splitlines():
        if line.startswith('[NOTICE]') or 'privileges' in line:
            continue
        line = line.replace(directory, 'DIR')
        import re
        line = re.sub(r'\(\d+\)', '(PID)', line)
        said.append(re.sub(r'duration: \d+ms', 'duration: Nms', line))
    # The last connection may still be under way when the proxy is killed.
    seen = [(e['resumed'], e['end']) for e in server.seen[:max(1, len(server.seen) - 1)]]
    return said, seen


CASES = {}
CHECK = 'check-ssl verify none'
for version in ('tls13', 'tls12'):
    CASES['resume-' + version] = dict(server=CHECK, tls12=version == 'tls12')
    CASES['resume-ssl-' + version] = dict(server='ssl verify none', tls12=version == 'tls12')
    CASES['resume-no-tickets-' + version] = dict(server=CHECK + ' no-tls-tickets',
                                                  tls12=version == 'tls12')
for act in ('hang', 'close', 'reset', 'fin', 'garbage', 'alert', 'stall'):
    for mode in ('http', 'tcp'):
        CASES['%s-%s' % (act, mode)] = dict(server=CHECK, act=act, mode=mode,
                                            defaults='  timeout check 200ms\n')
CASES['verify-failed'] = dict(server='check-ssl verify required ca-file {dir}/other.pem')
CASES['verify-host'] = dict(server='check-ssl verify required ca-file {dir}/cert.pem verifyhost x.y')
CASES['verify-good'] = dict(server='check-ssl verify required ca-file {dir}/cert.pem '
                                   'verifyhost server.example')
CASES['versions'] = dict(server=CHECK + ' force-tlsv13', tls12=True)
CASES['no-common-suite'] = dict(server=CHECK + ' ciphers ECDHE-ECDSA-AES128-GCM-SHA256 force-tlsv12')
CASES['no-common-version'] = dict(server=CHECK + ' force-tlsv12', tls13=True)
CASES['client-certificate-wanted'] = dict(server=CHECK, client_auth=True)
CASES['client-certificate-wanted-12'] = dict(server=CHECK, client_auth=True, tls12=True)
CASES['no-bytes-after'] = dict(server=CHECK, act='stall', defaults='  timeout check 200ms\n',
                               tls12=True)
CASES['alpn'] = dict(server=CHECK + ' check-alpn h2')


def main():
    verbose = '-v' in sys.argv
    wanted = [a for a in sys.argv[1:] if a != '-v']
    failed = 0
    with tempfile.TemporaryDirectory() as directory:
        os.mkdir(directory + '/other')
        certificate(directory + '/other')
        certificate(directory)
        os.rename(directory + '/other/cert.pem', directory + '/other.pem')
        for name, case in CASES.items():
            if wanted and wanted[0] not in name:
                continue
            ref, ours = run(case, REF, directory), run(case, OURS, directory)
            same = ref == ours
            failed += not same
            print('%s %s' % ('same   ' if same else 'differs', name), flush=True)
            if verbose or not same:
                for who, (said, seen) in (('ref', ref), ('ours', ours)):
                    print('  [%s] %s' % (who, seen[:4]))
                    for line in said[:4]:
                        print('   ', line)
    print('%d cases differ' % failed)
    sys.stdout.flush()
    os._exit(1 if failed else 0)


if __name__ == '__main__':
    main()
