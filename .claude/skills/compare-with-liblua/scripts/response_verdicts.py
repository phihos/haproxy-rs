#!/usr/bin/env python3
"""What the client gets when a response rule says `act.ABORT`, `act.DONE` or waits while the server closes,
resets or stays.

    response_verdicts.py <haproxy> [--filter] [--port N]

Prints one line per rule and server behaviour; run it for the reference twice (other ports) and for ours and
diff, side by side with side.py. `<open>` is a connection still open after 5 s, `<EOF n>` one closed after n s.
Where the reference differs from itself it is mostly the second request of a kept connection."""
import concurrent.futures as cf, os, shutil, socket, struct, subprocess, sys, tempfile, threading, time

args = sys.argv[1:]
BINARY = os.path.abspath(args.pop(0))
FILTER = "--filter" in args
BASE = int(args[args.index("--port") + 1]) if "--port" in args else 18450

LUA = r'''
local function rule(name, at, verdict)
  core.register_action(name, {at}, function(txn) core.msleep(200) return verdict end)
end
rule("abort", "http-res", act.ABORT) rule("done", "http-res", act.DONE) rule("sleep", "http-res", act.CONTINUE)
rule("tabort", "tcp-res", act.ABORT) rule("tdone", "tcp-res", act.DONE) rule("tsleep", "tcp-res", act.CONTINUE)
'''
HTTP, TCP = ("abort", "done", "sleep"), ("tabort", "tdone", "tsleep")
HEAD = b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\n"
NOLEN = b"HTTP/1.1 200 OK\r\n\r\nhello"
# What the server sends, how long it then waits, and how it ends.
SERVER = {
    "whole_soon": (HEAD + b"0123456789", 0.05, "close"),
    "part_soon": (HEAD + b"01234", 0.05, "close"),
    "head_soon": (HEAD, 0.05, "close"),
    "whole_later": (HEAD + b"0123456789", 0.5, "close"),
    "part_later": (HEAD + b"01234", 0.5, "close"),
    "whole_open": (HEAD + b"0123456789", 8, "close"),
    "part_open": (HEAD + b"01234", 8, "close"),
    "whole_rst": (HEAD + b"0123456789", 0.05, "reset"),
    "part_rst": (HEAD + b"01234", 0.05, "reset"),
    "nolen_soon": (NOLEN, 0.05, "close"),
    "nolen_later": (NOLEN, 0.5, "close"),
}


def serve():
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", BASE + 2))
    listener.listen(64)

    def one(conn):
        try:
            data = b""
            while b"\r\n\r\n" not in data:
                more = conn.recv(4096)
                if not more:
                    return
                data += more
            sent, pause, end = SERVER[data.split()[1].decode().split("m=")[1].split("&")[0]]
            conn.sendall(sent)
            time.sleep(pause)
            if end == "reset":
                conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            conn.close()
        except OSError:
            pass

    while True:
        conn, _ = listener.accept()
        threading.Thread(target=one, args=(conn,), daemon=True).start()


def client(case):
    port, rule, mode = case
    conn = socket.create_connection(("127.0.0.1", port))
    conn.settimeout(5)
    start, got, again = time.time(), [], False
    conn.sendall(("GET /x?c=%s&m=%s HTTP/1.1\r\nhost: a\r\n\r\n" % (rule, mode)).encode())
    while True:
        try:
            more = conn.recv(4096)
        except socket.timeout:
            got.append("<open>")
            break
        except ConnectionError:
            got.append("<RST>")
            break
        if not more:
            got.append("<EOF %d>" % round(time.time() - start))
            break
        got.append(repr(more)[1:])
        if not again and more.endswith(b"6789"):
            again = True
            time.sleep(0.3)
            conn.sendall(b"GET /x?c=none&m=whole_soon HTTP/1.1\r\nhost: a\r\n\r\n")
    conn.close()
    return "%s %s: %s" % (rule, mode, "".join(got))


def config(directory):
    trace = "  filter trace name T quiet\n" if FILTER else ""
    text = """global
  lua-load %s/v.lua
defaults
  mode http
  timeout client 2s
  timeout server 2s
  timeout connect 2s
""" % directory
    for front, back, port, var, rules, line in (("fe", "be", BASE + 1, "txn.case", HTTP, "http-response"),
                                              ("fet", "bet", BASE + 3, "sess.case", TCP, "tcp-response content")):
        text += "frontend %s\n  bind 127.0.0.1:%d\n  http-request set-var(%s) url_param(c)\n  default_backend %s\n" % (
            front, port, var, back)
        text += "backend %s\n%s  server s 127.0.0.1:%d\n" % (back, trace, BASE + 2)
        if back == "bet":
            text += "  tcp-response inspect-delay 1s\n"
        for rule in rules:
            text += "  %s lua.%s if { var(%s) -m str %s }\n" % (line, rule, var, rule)
    return text


directory = tempfile.mkdtemp(prefix="verdicts.")
open(directory + "/v.lua", "w").write(LUA)
open(directory + "/c", "w").write(config(directory))
threading.Thread(target=serve, daemon=True).start()
time.sleep(0.2)
process = subprocess.Popen([BINARY, "-db", "-f", directory + "/c"], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
try:
    time.sleep(0.7)
    cases = [(port, rule, mode) for port, rules in ((BASE + 1, HTTP), (BASE + 3, TCP))
             for rule in rules for mode in SERVER]
    with cf.ThreadPoolExecutor(8) as pool:
        for line in pool.map(client, cases):
            print(line)
finally:
    process.kill()
    process.wait()
    shutil.rmtree(directory)
