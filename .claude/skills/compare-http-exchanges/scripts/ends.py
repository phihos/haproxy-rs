#!/usr/bin/env python3
"""Compare how and when connections end, which exchange.py does not show.

    python3 -B ends.py CASES.py [name-substring ...]

Cases as in exchange.py. For each it compares what the client got, when its
connection ended (seconds, one decimal), and how each connection of the server
ended: `eof`, `reset` or still open when the client was done. Times within 0.2s
are the same.
"""
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from exchange import CLOSE, DEFAULT_CONFIG, OK, OURS, REF, REQ, SHUT, free_port, read_request


def serve(sock, script, seen, start):
    def one(conn):
        buf, end = b"", None
        conn.settimeout(8)
        try:
            for step in script:
                if step == REQ:
                    _, buf = read_request(conn, buf)
                elif step == CLOSE:
                    return
                elif isinstance(step, float):
                    time.sleep(step)
                else:
                    conn.sendall(step)
            while conn.recv(65536):
                pass
            end = "eof"
        except EOFError:
            end = "eof"
        except ConnectionResetError:
            end = "reset"
        except OSError:
            end = "error"
        finally:
            if end:
                seen.append((end, time.time() - start[0]))
            conn.close()

    while True:
        try:
            conn, _ = sock.accept()
        except OSError:
            return
        threading.Thread(target=one, args=(conn,), daemon=True).start()


def run(binary, case, base):
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(16)
    seen, start = [], [0.0]
    threading.Thread(target=serve, args=(server, case.get("serve", [REQ, OK]), seen, start), daemon=True).start()
    text = base + case.get("config", "")
    fe = free_port()
    for key, value in (("fe", fe), ("s1", server.getsockname()[1]), ("dead", free_port())):
        text = text.replace("{%s}" % key, str(value))
    with tempfile.NamedTemporaryFile("w", suffix=".cfg", delete=False) as f:
        f.write(text + "\n")
    proc = subprocess.Popen([binary, "-db", "-f", f.name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    got, ended = b"", ("open", 0.0)
    try:
        for _ in range(200):
            try:
                client = socket.create_connection(("127.0.0.1", fe), timeout=1)
                break
            except OSError:
                if proc.poll() is not None:
                    return {"startup": "failed"}
                time.sleep(0.02)
        else:
            return {"startup": "no listener"}
        start[0] = time.time()
        send = case["send"]
        for step in send if isinstance(send, list) else [send]:
            if step == SHUT:
                client.shutdown(socket.SHUT_WR)
            elif isinstance(step, float):
                time.sleep(step)
            else:
                try:
                    client.sendall(step)
                except OSError:
                    break
        client.settimeout(case.get("wait", 3.0))
        try:
            while data := client.recv(65536):
                got += data
            ended = ("eof", time.time() - start[0])
        except socket.timeout:
            pass
        except OSError:
            ended = ("reset", time.time() - start[0])
        client.close()
        time.sleep(0.1)
        ends = sorted(seen)
    finally:
        proc.kill()
        proc.wait()
        server.close()
        os.unlink(f.name)
    return {"client": got, "client end": ended, "server ends": ends}


def same(a, b):
    if a.keys() != b.keys() or "startup" in a:
        return a == b
    close = lambda x, y: x[0] == y[0] and abs(x[1] - y[1]) <= 0.2
    return (a["client"] == b["client"] and close(a["client end"], b["client end"])
            and len(a["server ends"]) == len(b["server ends"])
            and all(map(close, a["server ends"], b["server ends"])))


def main():
    scope = {"REQ": REQ, "CLOSE": CLOSE, "SHUT": SHUT, "OK": OK}
    with open(sys.argv[1]) as f:
        exec(compile(f.read(), sys.argv[1], "exec"), scope)
    cases = [c for c in scope["CASES"] if len(sys.argv) < 3 or any(w in c["name"] for w in sys.argv[2:])]
    base = scope.get("CONFIG", DEFAULT_CONFIG)
    differences = 0
    with ThreadPoolExecutor(2) as pool:
        for case, ref, ours in pool.map(lambda c: (c, run(REF, c, base), run(OURS, c, base)), cases):
            if not same(ref, ours):
                differences += 1
                print(f"=== {case['name']}\n  ref : {ref!r}\n  ours: {ours!r}")
    print(f"{len(cases)} cases, {differences} differ")


if __name__ == "__main__":
    main()
