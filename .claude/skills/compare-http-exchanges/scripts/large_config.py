#!/usr/bin/env python3
"""Time of `-c`, time to the first answer, memory and idle CPU with a large configuration, one line a proxy.

    large_config.py KIND N BINARY...      KIND: servers (N backends of two checked servers) map (N lines)
"""
import re, socket, subprocess, sys, tempfile, time

PORT = 21999
kind, count, binaries = sys.argv[1], int(sys.argv[2]), sys.argv[3:]
folder = tempfile.mkdtemp(prefix="large-")
config = f"""global
 maxconn 100
defaults
 mode http
 timeout connect 1s
 timeout client 1s
 timeout server 1s
frontend f
 bind 127.0.0.1:{PORT}
 http-request return status 200 if {{ path /ready }}
"""
if kind == "servers":
    config += "".join(
        f"backend b{i}\n server s1 127.0.0.1:{1000 + i % 60000} check\n server s2 127.0.0.2:{1000 + i % 60000} check\n"
        for i in range(count)
    )
else:
    with open(folder + "/map", "w") as out:
        out.writelines(f"/k{i * 7919 % 1000003} v{i}\n" for i in range(count))
    config += f" http-request deny if {{ path,map_beg({folder}/map) -m found }}\n"
with open(folder + "/cfg", "w") as out:
    out.write(config)
for binary in binaries:
    begin = time.time()
    code = subprocess.run([binary, "-c", "-f", folder + "/cfg"], capture_output=True).returncode
    checked = time.time() - begin
    begin = time.time()
    proxy = subprocess.Popen([binary, "-db", "-f", folder + "/cfg"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    while proxy.poll() is None and time.time() - begin < 60:
        try:
            with socket.create_connection(("127.0.0.1", PORT), 1) as s:
                s.sendall(b"GET /ready HTTP/1.0\r\n\r\n")
                if s.recv(100):
                    break
        except OSError:
            time.sleep(0.01)
    ready = time.time() - begin

    def cpu():
        return sum(map(int, open(f"/proc/{proxy.pid}/stat").read().rsplit(")", 1)[1].split()[11:13])) * 10

    time.sleep(5)
    before = cpu()
    time.sleep(5)
    status = open(f"/proc/{proxy.pid}/status").read()
    rss, peak = (int(re.search(f"{k}:\\s+(\\d+)", status)[1]) / 1024 for k in ("VmRSS", "VmHWM"))
    print(f"{binary}: -c {checked:.2f} s (exit {code}), ready {ready:.2f} s, memory {rss:.0f} MB, "
          f"at most {peak:.0f}, CPU {(cpu() - before) / 5:.0f} ms a second", flush=True)
    proxy.kill()
    proxy.wait()
