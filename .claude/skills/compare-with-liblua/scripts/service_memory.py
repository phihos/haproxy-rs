#!/usr/bin/env python3
"""What waiting Lua services hold: CLIENTS clients at a time ask for 1 MiB, hold the connection HOLD seconds, then go.

    service_memory.py BINARY PORT reset|slow|close|half CLIENTS HOLD SECONDS [same|distinct|socket]

Prints VmRSS (idle, median, largest, after), what `collectgarbage("count")` says, CurrStreams, the statuses and the
rate: compare two binaries at the same CLIENTS and HOLD (`side.py`, ports apart). `distinct` gives each request a
string of its own (`same`: equal text, but still a string per request, as in liblua); `socket` first sends it over a `core.tcp`
socket to a peer which never reads. The small `tune.sndbuf` lines are what make a service wait at all on loopback:
without them the kernel takes the whole answer. `tune.lua.maxmem`: add MAXMEM=64 to the environment.
PORT+1 is the peer of `socket`."""
import asyncio, os, shutil, socket, struct, subprocess, sys, tempfile, threading, time

binary, port, mode = sys.argv[1], int(sys.argv[2]), sys.argv[3]
clients, hold, seconds = int(sys.argv[4]), float(sys.argv[5]), float(sys.argv[6])
what = sys.argv[7] if len(sys.argv) > 7 else 'same'
here = tempfile.mkdtemp(prefix='service-memory-')
open(f'{here}/s.lua', 'w').write('''
local n = 0
core.register_service("big", "http", function(applet)
  n = n + 1
  local s = string.rep("x", 1048576)
  if "%WHAT%" ~= "same" then s = s:sub(9) .. string.format("%08d", n) end
  if "%WHAT%" == "socket" then
    local so = core.tcp()
    so:settimeout(2)
    so:connect("127.0.0.1", %SINK%)
    so:send(s)
    so:close()
  end
  applet:set_status(200)
  applet:add_header("content-length", #s)
  applet:start_response()
  applet:send(s)
end)
core.register_service("mem", "http", function(applet)
  local m = string.format("%d", math.floor(collectgarbage("count")))
  applet:set_status(200)
  applet:add_header("content-length", #m)
  applet:start_response()
  applet:send(m)
end)
'''.replace('%WHAT%', what).replace('%SINK%', str(port + 1)))
maxmem = f"  tune.lua.maxmem {os.environ['MAXMEM']}\n" if 'MAXMEM' in os.environ else ''
open(f'{here}/s.cfg', 'w').write(f'''global
  nbthread 4
  maxconn 2000
  stats socket {here}/sock mode 600 level admin
  tune.sndbuf.client 16384
  tune.sndbuf.server 16384
{maxmem}  lua-load {here}/s.lua
defaults
  mode http
  timeout client 30s
  timeout server 30s
  timeout connect 5s
frontend f
  bind 127.0.0.1:{port}
  http-request use-service lua.mem if {{ path /mem }}
  http-request use-service lua.big
''')

sink = socket.socket()
sink.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sink.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
sink.bind(('127.0.0.1', port + 1))
sink.listen(4000)


def never_read():
    held = []
    while True:
        connection, _ = sink.accept()
        held.append((time.time(), connection))
        while held and time.time() - held[0][0] > 8:
            held.pop(0)[1].close()


threading.Thread(target=never_read, daemon=True).start()
proxy = subprocess.Popen([binary, '-db', '-f', f'{here}/s.cfg'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def rss():
    for line in open(f'/proc/{proxy.pid}/status'):
        if line.startswith('VmRSS'):
            return int(line.split()[1]) // 1024
    return 0


def streams():
    with socket.socket(socket.AF_UNIX) as cli:
        cli.connect(f'{here}/sock')
        cli.sendall(b'show info\n')
        text = b''
        while data := cli.recv(65536):
            text += data
    return int(text.split(b'CurrStreams: ')[1].split()[0])


done, codes = 0, {}


async def client(i, stop):
    global done
    await asyncio.sleep(hold * i / clients)
    loop = asyncio.get_running_loop()
    while time.monotonic() < stop:
        began = time.monotonic()
        s = socket.socket()
        s.setblocking(False)
        if mode in ('slow', 'reset'):
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)
        try:
            await loop.sock_connect(s, ('127.0.0.1', port))
            await loop.sock_sendall(s, b'GET / HTTP/1.1\r\nhost: x\r\n\r\n')
            if mode == 'half':
                s.shutdown(socket.SHUT_WR)
            data = await loop.sock_recv(s, 4096)
            codes[data[9:12]] = codes.get(data[9:12], 0) + 1
            while time.monotonic() - began < hold:
                if mode == 'slow':
                    if not await loop.sock_recv(s, 4096):
                        break
                await asyncio.sleep(0.05)
            if mode in ('reset', 'slow'):
                s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
        except OSError:
            await asyncio.sleep(0.05)
        s.close()
        done += 1


async def main():
    await asyncio.sleep(0.5)
    idle = rss()
    stop = time.monotonic() + seconds
    tasks = [asyncio.create_task(client(i, stop)) for i in range(clients)]
    samples, lua, live = [], [], []
    while time.monotonic() < stop:
        await asyncio.sleep(0.25)
        samples.append(rss())
        if len(samples) % 8 == 4:
            live.append(streams())
            try:
                reader, writer = await asyncio.open_connection('127.0.0.1', port)
                writer.write(b'GET /mem HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n')
                answer = await asyncio.wait_for(reader.read(), 5)
                lua.append(int(answer.rsplit(b'\r\n\r\n', 1)[1]) // 1024)
                writer.close()
            except (OSError, ValueError, IndexError, asyncio.TimeoutError):
                pass
    await asyncio.gather(*tasks)
    await asyncio.sleep(1)
    later = sorted(samples[len(samples) // 3:])
    print(f'VmRSS MB: idle {idle} median {later[len(later) // 2]} max {max(samples)} after {rss()}; '
          f'lua MB {lua}; streams {live}; statuses {codes}; {done / seconds:.0f}/s')


try:
    asyncio.run(main())
finally:
    proxy.kill()
    proxy.wait()
    shutil.rmtree(here)
