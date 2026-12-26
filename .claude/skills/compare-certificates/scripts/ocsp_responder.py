#!/usr/bin/env python3
"""A scripted OCSP responder: responder.py <port> <directory> [<modefile>]

<directory> holds <serial hex>.der, the good response of each certificate. The
mode file holds "<serial hex> <mode> [args]" lines ("*" for any serial), read at
each request: good, silent, close, half <n>, slow <pause>, split <n>,
status <line>, ctype <value>, redirect, empty, junk <n>, big <n> [<hold>],
pad <n> [<hold>] (the good response filled up to n bytes), endless <pause>,
chunked <n>, noclose <seconds>, raw <hex>, file <path>. Each request is written
to stdout with the time since the start."""
import base64, os, socket, sys, threading, time, urllib.parse

HERE = sys.argv[2]
START = time.time()


def modes():
    out = {}
    if len(sys.argv) > 3 and os.path.exists(sys.argv[3]):
        for line in open(sys.argv[3]):
            parts = line.split(None, 1)
            if len(parts) == 2:
                out[parts[0]] = parts[1].strip()
    return out


def good(serial):
    name = f"{HERE}/{serial:X}.der"
    return open(name, "rb").read() if os.path.exists(name) else b""


def read_request(conn):
    data = b""
    while b"\r\n\r\n" not in data:
        got = conn.recv(65536)
        if not got:
            return data, b""
        data += got
    head, _, body = data.partition(b"\r\n\r\n")
    if b"transfer-encoding: chunked" in head.lower():
        while not body.endswith(b"0\r\n\r\n"):
            got = conn.recv(65536)
            if not got:
                break
            body += got
        out = b""
        while body:
            size, _, body = body.partition(b"\r\n")
            n = int(size, 16)
            if n == 0:
                break
            out, body = out + body[:n], body[n + 2 :]
        return head, out
    length = 0
    for line in head.split(b"\r\n")[1:]:
        name, _, value = line.partition(b":")
        if name.lower() == b"content-length":
            length = int(value)
    while len(body) < length:
        got = conn.recv(65536)
        if not got:
            break
        body += got
    return head, body


def reply(body, status="200 OK", ctype="application/ocsp-response", extra="", length=True):
    head = f"HTTP/1.1 {status}\r\n"
    if ctype:
        head += f"Content-Type: {ctype}\r\n"
    if length:
        head += f"Content-Length: {len(body)}\r\n"
    head += extra + "Connection: close\r\n\r\n"
    return head.encode() + body


def respond(conn, serial, words):
    kind = words[0]
    data = good(serial)
    if kind == "good":
        conn.sendall(reply(data))
    elif kind == "silent":
        time.sleep(3600)
    elif kind == "close":
        pass
    elif kind == "half":
        conn.sendall(reply(data)[: int(words[1])])
    elif kind in ("slow", "split"):
        whole = reply(data)
        step = 1 if kind == "slow" else int(words[1])
        pause = float(words[1]) if kind == "slow" else 0.002
        for i in range(0, len(whole), step):
            conn.sendall(whole[i : i + step])
            time.sleep(pause)
    elif kind == "status":
        conn.sendall(reply(data, status=" ".join(words[1:])))
    elif kind == "ctype":
        conn.sendall(reply(data, ctype=" ".join(words[1:])))
    elif kind == "redirect":
        conn.sendall(reply(b"", status="302 Found", extra="Location: http://127.0.0.1:1/\r\n"))
    elif kind == "empty":
        conn.sendall(reply(b""))
    elif kind == "junk":
        conn.sendall(reply(os.urandom(int(words[1]))))
    elif kind == "big":
        conn.sendall(reply(b"\x30" * int(words[1])))
        time.sleep(float(words[2]) if len(words) > 2 else 0)
    elif kind == "pad":
        conn.sendall(reply(data + bytes(int(words[1]) - len(data))))
        time.sleep(float(words[2]) if len(words) > 2 else 0)
    elif kind == "endless":
        conn.sendall(reply(b"", length=False))
        while True:
            conn.sendall(b"x" * 1000)
            time.sleep(float(words[1]))
    elif kind == "raw":
        conn.sendall(bytes.fromhex(words[1]))
    elif kind == "chunked":
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/ocsp-response\r\nTransfer-Encoding: chunked\r\n\r\n")
        step = int(words[1])
        for i in range(0, len(data), step):
            piece = data[i : i + step]
            conn.sendall(f"{len(piece):x}\r\n".encode() + piece + b"\r\n")
            time.sleep(0.002)
        conn.sendall(b"0\r\n\r\n")
    elif kind == "noclose":
        conn.sendall(reply(data, length=False))
        time.sleep(float(words[1]))
    elif kind == "file":
        conn.sendall(reply(open(words[1], "rb").read()))


def serve(conn):
    try:
        head, body = read_request(conn)
        line = head.split(b"\r\n")[0].decode("latin1")
        der = body
        if line.startswith("GET "):
            path = line.split(" ")[1]
            der = base64.b64decode(urllib.parse.unquote(path.rsplit("/", 1)[1]))
        serial = int.from_bytes(der[-2:], "big") if len(der) > 4 else 0
        print(f"{time.time() - START:7.2f} serial={serial:X} {head!r} body={body.hex()}", flush=True)
        table = modes()
        respond(conn, serial, table.get(f"{serial:X}", table.get("*", "good")).split())
        conn.shutdown(socket.SHUT_WR)
        conn.settimeout(5)
        while conn.recv(4096):
            pass
    except (OSError, ValueError, IndexError) as error:
        print(f"{time.time() - START:7.2f} ended: {error}", flush=True)
    finally:
        print(f"{time.time() - START:7.2f} closed", flush=True)
        conn.close()


listener = socket.create_server(("127.0.0.1", int(sys.argv[1])), backlog=128)
while True:
    client, _ = listener.accept()
    threading.Thread(target=serve, args=(client,), daemon=True).start()
