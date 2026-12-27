#!/usr/bin/env python3
"""`tune.max-checks-per-thread` under overload: checks which fast servers get beside slow ones.

    python3 -B overload.py BINARY [fast] [slow] [limit] [threads] [seconds] [slow-delay] [inter-ms]

Prints the checks of the slow servers together, and of the fast servers together, least and
most per server. Which thread a check runs on is chance: run each binary several times, one
at a time under `quiet.sh`.
"""
import asyncio, os, subprocess, sys, tempfile

binary = sys.argv[1]
given = sys.argv[2:]
fast, slow, limit, threads, seconds, delay, inter = (
    float(given[i]) if len(given) > i else d for i, d in enumerate([10, 40, 2, 4, 6, 0.5, 200]))
OK = b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n'


async def main():
    counts = {}

    def server(number, wait):
        async def serve(reader, writer):
            counts[number] = counts.get(number, 0) + 1
            try:
                await reader.readuntil(b'\r\n\r\n')
                await asyncio.sleep(wait)
                writer.write(OK)
                await writer.drain()
                await reader.read()
            except (OSError, asyncio.IncompleteReadError):
                pass
            writer.close()
        return asyncio.start_server(serve, '127.0.0.1', 0, backlog=1024)

    servers = [await server(i, 0 if i < fast else delay) for i in range(int(fast + slow))]
    with tempfile.TemporaryDirectory() as tmp:
        lines = ''.join('  server s%d 127.0.0.1:%d\n' % (i, s.sockets[0].getsockname()[1])
                        for i, s in enumerate(servers))
        open(tmp + '/c.cfg', 'w').write(
            'global\n  nbthread %d\n  tune.max-checks-per-thread %d\n  stats socket %s/s level admin\ndefaults\n  mode http\n'
            '  timeout connect 3s\n  timeout client 3s\n  timeout server 3s\n  timeout check 3s\n'
            'backend b\n  option httpchk\n  default-server check inter %d\n%s'
            % (int(threads), int(limit), tmp, int(inter), lines))
        proxy = subprocess.Popen([binary, '-f', tmp + '/c.cfg', '-db'], stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL)
        await asyncio.sleep(seconds)
        proxy.kill()
        proxy.wait()
    quick = [counts.get(i, 0) for i in range(int(fast))]
    late = sum(counts.get(i, 0) for i in range(int(fast), int(fast + slow)))
    print('fast total %d, per server %d..%d; slow total %d' % (sum(quick), min(quick), max(quick), late))


asyncio.run(main())
