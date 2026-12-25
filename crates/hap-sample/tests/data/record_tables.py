#!/usr/bin/env python3
"""Records what the reference haproxy answers about stick tables, for tests/tables.rs.

    python3 -I record_tables.py [--ref BINARY] [--out FILE] [--seed N] [--requests N]

Every request tracks some keys and evaluates random expressions with the table_* converters and the sc_* and src_*
fetches, against tables of each key type; after the last one, `show table` says what the tables hold. A larger run
is replayed with HAP_TABLE_RECORDS=FILE cargo test -p hap-sample --test tables.

Lines: `T <config line of a table>`, `R <tracks> | <expressions> | <values>`, `S <table> <entry as show table has it>`;
fields of R are separated by the byte 0x1f.
"""
import argparse, os, random, socket, subprocess, tempfile, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
S = "\x1f"

SINGLE = ("gpc0,gpc1,gpt0,server_id,conn_cnt,conn_cur,conn_rate(1d),sess_cnt,sess_rate(1d),http_req_cnt,"
          "http_req_rate(1d),http_err_cnt,http_err_rate(1d),http_fail_cnt,http_fail_rate(1d),gpc0_rate(1d),"
          "gpc1_rate(1d),glitch_cnt,glitch_rate(1d)")
ARRAYS = "gpc(3),gpc_rate(3,1d),gpt(2),conn_cnt"
TABLES = {
    "single": f"type string len 8 size 100 expire 1h store {SINGLE}",
    "arrays": f"type string len 8 size 100 expire 1h store {ARRAYS}",
    "rates": "type string size 100 expire 1h store gpc_rate(1,1d),gpt(1),gpc(1)",
    "bytes": "type string size 100 expire 1h store bytes_in_cnt,bytes_out_cnt,bytes_in_rate(1d),bytes_out_rate(1d) brates-factor 3",
    "bare": "type string size 100 expire 1h",
    "full": "type string size 3 expire 1h nopurge store gpc0",
    "ip": "type ip size 100 expire 1h store gpc0,conn_cnt,http_req_cnt",
    "ipv6": "type ipv6 size 100 expire 1h store gpc0,conn_cur",
    "num": "type integer size 100 expire 1h store gpc0,server_id",
    "bin": "type binary len 4 size 100 expire 1h store gpc0",
    "keep": "type string size 100 store gpc0,gpt0",
}

KEYS = ["str(alice)", "str(bob)", "str(carol)", "str(longer-than-the-table)", "str(longer-tha)", "str()", "str(a)",
        "int(5)", "int(-1)", "int(4294967301)", "str(17)", "str(-3x)", "str(1.2.3.4)", "ipv4(10.0.0.1)",
        "ipv4(127.0.0.1)", "ipv6(::1)", "ipv6(::ffff:10.0.0.1)", "str(2001:db8::7)", "bin(0102)", "bin(01020304)",
        "bin(0102030405)", "str(ab),hex", "bool(1)", "str(1.2.3.4.5)", "meth(GET)"]

PLAIN = ["conn_cnt", "conn_cur", "conn_rate", "sess_cnt", "sess_rate", "http_req_cnt", "http_req_rate", "http_err_cnt",
         "http_err_rate", "http_fail_cnt", "http_fail_rate", "glitch_cnt", "glitch_rate", "kbytes_in", "kbytes_out",
         "bytes_in_rate", "bytes_out_rate", "gpc0_rate", "gpc1_rate"]


def expression(r, tracked):
    table = r.choice(list(TABLES))
    key = r.choice(KEYS)
    index = r.choice([0, 0, 1, 1, 2, 3, 7, 99])
    form = r.random()
    if form < 0.5:
        name = r.choice(["in_table", "expire", "expire", "idle", "server_id", "trackers", "gpt0", "gpt", "gpc0", "gpc1",
                         "gpc", "gpc_rate", "inc_gpc0", "inc_gpc1", "inc_gpc", "clr_gpc0", "clr_gpc1", "clr_gpc"]
                        + PLAIN)
        if name == "in_table":
            return f"{key},in_table({table})"
        if name in ("expire", "idle"):
            default = r.choice(["", ",42", ",-1", ","])
            return f"{key},table_{name}({table}{default})"
        if name in ("gpt", "gpc", "gpc_rate", "inc_gpc", "clr_gpc"):
            return f"{key},table_{name}({index},{table})"
        return f"{key},table_{name}({table})"
    getters = ["get_gpt0", "get_gpc0", "get_gpc1", "inc_gpc0", "inc_gpc1", "clr_gpc0", "clr_gpc1"] + PLAIN
    indexed = ["get_gpt", "get_gpc", "gpc_rate", "inc_gpc", "clr_gpc"]
    if form < 0.65:
        if r.random() < 0.25:
            return f"src_{r.choice(indexed)}({index},{table})"
        name = r.choice(getters + ['updt_conn_cnt'] * 3)
        # Only where connections are counted: elsewhere the reference never lets go of the entry it made, which
        # shows in trackers, and ours does.
        if name == "updt_conn_cnt" and "conn_cnt" not in TABLES[table]:
            table = "single"
        return f"src_{name}({table})"
    if form < 0.7:
        return f"table_{r.choice(['cnt', 'avl'])}({table})"
    number = r.choice(list(tracked) * 6 + [0, 1, 2, 3, 100]) if tracked else r.choice([0, 1, 2])
    name = r.choice(getters + indexed + ["tracked", "trackers", "trackers", "key", "key"])
    other = f",{table}" if r.random() < 0.35 else ""
    fixed = number < 3 and r.random() < 0.6
    if name in indexed:
        if fixed and number == 1 and name == "clr_gpc":
            return f"sc1_clr_gpc({index}{other})"
        return f"sc_{name}({index},{number}{other})"
    if name == "key":
        conversion = r.choice(["", ",hex"])
        return f"sc{number}_key{conversion}" if fixed else f"sc_key({number}){conversion}"
    if fixed:
        return f"sc{number}_{name}({other[1:]})" if other else f"sc{number}_{name}"
    return f"sc_{name}({number}{other})"


def accepts(table, key):
    """Whether the reference takes the expression for keys of the table."""
    every = ("integer", "ip", "ipv6", "string", "binary")
    made = {"str": every, "int": every, "bool": ("integer", "string", "binary"),
            "ipv4": every, "ipv6": ("ip", "ipv6", "string", "binary"), "bin": ("string", "binary"),
            "meth": ("string", "binary")}
    source = "str" if key.endswith(",hex") else key[:key.index("(")]
    return TABLES[table].split()[1] in made[source]


def requests(seed, count):
    r = random.Random(seed)
    for _ in range(count):
        tracks = {}
        for number in range(3):
            if r.random() < 0.45:
                # not `bytes`: the stream would add its own to what it tracks
                key = r.choice(KEYS)
                table = r.choice([t for t in TABLES if t != "bytes" and accepts(t, key)])
                tracks[number] = (key, table)
        yield tracks, [expression(r, tracks) for _ in range(12)]


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--ref", default="/home/user/upstream/ref/haproxy")
    parser.add_argument("--out", type=Path, default=HERE / "tables.txt")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--requests", type=int, default=150)
    args = parser.parse_args()
    work = Path(tempfile.mkdtemp())
    port, stats = free_port(), work / "stats"
    cases = list(requests(args.seed, args.requests))
    config = ["global", "  nbthread 1", f"  stats socket {stats} level admin", "  tune.bufsize 65536", "defaults",
              "  mode http", "  timeout client 5s", "  timeout server 5s", "  timeout connect 5s"]
    for name, line in TABLES.items():
        config += [f"backend {name}", f"  stick-table {line}"]
    config += ["frontend fe", f"  bind 127.0.0.1:{port}"]
    for i, (tracks, expressions) in enumerate(cases):
        for number, (key, table) in tracks.items():
            config.append(f"  http-request track-sc{number} {key} table {table} if {{ path /{i} }}")
        headers = " ".join(f'hdr r{j} "x%[{e}]"' for j, e in enumerate(expressions))
        config.append(f"  http-request return status 200 {headers} if {{ path /{i} }}")
    (work / "run.cfg").write_text("\n".join(config) + "\n")
    proxy = subprocess.Popen([args.ref, "-db", "-f", str(work / "run.cfg")], stdout=subprocess.DEVNULL,
                             stderr=subprocess.PIPE, cwd=work)
    out = [f"T {name} {line}" for name, line in TABLES.items()]
    try:
        for i, (tracks, expressions) in enumerate(cases):
            for _ in range(500):
                try:
                    s = socket.create_connection(("127.0.0.1", port), timeout=5)
                    break
                except OSError:
                    if proxy.poll() is not None:
                        raise SystemExit(proxy.stderr.read().decode()[:3000])
                    time.sleep(0.02)
            s.sendall(f"GET /{i} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".encode())
            data = b""
            while chunk := s.recv(65536):
                data += chunk
            s.close()
            got = dict(line.split(b":", 1) for line in data.split(b"\r\n")[1:] if line.startswith(b"r"))
            values = [got[f"r{j}".encode()].strip()[1:].decode("latin1") for j in range(len(expressions))]
            tracked = ";".join(f"{n}={k}@{t}" for n, (k, t) in tracks.items())
            out.append(S.join([f"R {tracked}", *expressions, *values]))
        for name in TABLES:
            s = socket.socket(socket.AF_UNIX)
            s.connect(str(stats))
            s.sendall(f"show table {name}\n".encode())
            dump = b""
            while chunk := s.recv(65536):
                dump += chunk
            s.close()
            lines = dump.decode("latin1").strip().split("\n")
            out.append(f"S {name} {lines[0]}")
            for line in lines[1:]:
                words = line.split(" ")[1:]
                out.append(f"S {name} " + " ".join(w for w in words if not w.startswith("exp=")))
    finally:
        proxy.kill()
        proxy.wait()
    args.out.write_text("\n".join(out) + "\n", encoding="latin1")


if __name__ == "__main__":
    main()
