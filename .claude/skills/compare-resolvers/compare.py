#!/usr/bin/env python3
"""Plays the same answers to the reference and to ours and compares, case by
case, the server, the counters of its resolvers section and its log lines.

    compare.py <reference> <ours> [--mode damaged|sequence|tcp] [--seed N]
               [--cases N] [--rounds N] [--jobs N]

Each case is a `resolvers` section and a backend of its own, so that what
differs is found. `--only N` runs case N of the seed alone and prints both
sides."""
import argparse, concurrent.futures, difflib, json, os, random, re, shutil, struct, sys, tempfile, threading, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dns import *
from run import Proxy

SRV_CASE = 4  # every so many cases is a server-template of an SRV name


def is_srv(case):
    return case % SRV_CASE == 0


def host(case):
    return ("_s%d._tcp.test" if is_srv(case) else "c%d.test") % case


def address(rng):
    return "127.%d.%d.%d" % (rng.randrange(2), rng.randrange(3), rng.randrange(1, 5))


def v6(rng):
    return rng.choice(["::1", "fd00::%x" % rng.randrange(1, 5), "::ffff:127.0.0.9"])


def odd_name(rng, name):
    """The name as a server might write it back."""
    r = rng.random()
    if r < 0.75:
        return struct.pack(">H", 0xC00C)
    if r < 0.85:
        return labels(name.upper())
    if r < 0.93:
        return labels(name)
    return labels(rng.choice(["other.test", name + ".x", "", name[1:]]))


def records(rng, query, mode):
    """A well formed answer: its three sections."""
    name, kind = query.name, query.kind
    answers, additional, authority = [], [], []
    ttl = rng.choice([0, 1, 30, 2**31, 2**32 - 1])
    if kind == SRV:
        for i in range(rng.choice([0, 1, 1, 2, 3, 4, 6])):
            target = "t%d.%s" % (rng.randrange(4), name.split(".", 1)[1])
            weight = rng.choice([0, 1, 10, 255, 256, 257, 511, 65280, 65535])
            port = rng.choice([0, 1, 80, 81, 65535])
            data = struct.pack(">HHH", rng.randrange(3), weight, port) + labels(target)
            answers.append(record(odd_name(rng, name), SRV, data, ttl))
            # In a sequence every target comes with its address: more than
            # one resolution of a case would race with each other.
            if mode == "sequence":
                additional.append(a(target, address(rng)))
            elif rng.random() < 0.4:
                extra = rng.choice([a(target, address(rng)), aaaa(target, v6(rng)),
                                    a("t9.test", address(rng))])
                additional.append(extra)
        if rng.random() < 0.15:
            additional.append(b"\0" + struct.pack(">HHIH", OPT, 4096, 0, 0))
    else:
        owner = name
        for i in range(rng.choice([0, 0, 0, 0, 1, 2, 5])):
            alias = "a%d.test" % i
            answers.append(record(owner, CNAME, labels(alias), ttl))
            owner = alias
        for i in range(rng.choice([0, 1, 1, 1, 2, 3, 5, 9])):
            at = owner if owner != name else odd_name(rng, name)
            family = kind if rng.random() < 0.9 else rng.choice([A, AAAA])
            if family == AAAA:
                data = socket.inet_pton(socket.AF_INET6, v6(rng))
            else:
                data = socket.inet_aton(address(rng))
            answers.append(record(at, family, data, ttl, 1 if rng.random() < 0.95 else 3))
        if rng.random() < 0.08:
            answers.append(record(name, rng.choice([TXT, 2, 6, 99]), b"\x03abc", ttl))
    if rng.random() < 0.1:
        authority.append(record("test", 2, labels("ns.test")))
    return answers, authority, additional


def damage(rng, message):
    message = bytearray(message)
    for _ in range(rng.choice([1, 1, 1, 2, 3, 6])):
        what = rng.randrange(8)
        if what == 0 and message:  # a byte
            message[rng.randrange(len(message))] ^= 1 << rng.randrange(8)
        elif what == 1 and message:
            message[rng.randrange(len(message))] = rng.choice(
                [0, 1, 2, 0x3f, 0x40, 0x80, 0xc0, 0xff, rng.randrange(256)])
        elif what == 2:  # cut
            del message[rng.randrange(len(message) + 1):]
        elif what == 3 and len(message) > 12:  # a count
            at = rng.choice([4, 6, 8, 10])
            value = rng.choice([0, 1, 2, 17, 255, 65535, int.from_bytes(message[at:at + 2], "big") + 1])
            message[at:at + 2] = struct.pack(">H", value & 0xffff)
        elif what == 4 and len(message) > 14:  # a pointer
            at = rng.randrange(12, len(message) - 1)
            # Never into the id, which is random.
            to = rng.choice([2, 12, at, at + 2, len(message), len(message) - 1,
                             rng.randrange(2, len(message) + 4), 0x3fff])
            message[at:at + 2] = struct.pack(">H", 0xC000 | to & 0x3fff)
        elif what == 5:  # a tail
            message += bytes(rng.randrange(256) for _ in range(rng.randrange(1, 30)))
        elif what == 6 and len(message) > 12:  # a slice twice
            at = rng.randrange(12, len(message))
            message[at:at] = message[at:at + rng.randrange(1, 40)]
        elif what == 7 and len(message) > 13:  # a slice less
            at = rng.randrange(12, len(message))
            del message[at:at + rng.randrange(1, 8)]
    return bytes(message)


def build(rng, query, mode):
    answers, authority, additional = records(rng, query, mode)
    flags, rcode, question, qdcount = 0x8180, 0, None, 1
    r = rng.random()
    if r < 0.06:
        rcode = rng.choice([1, 2, 3, 4, 5, 9, 15])
    elif r < 0.09:
        flags = rng.choice([0x8380, 0x0100, 0x8000, 0x8580, 0x8100, 0xffff & ~0x000f])
    elif r < 0.12:
        question = labels(rng.choice(["other.test", query.name.upper()])) + query.question[-4:]
    elif r < 0.13:
        qdcount = rng.choice([0, 2])
    message = reply(query, answers, authority, additional, rcode, flags, question, qdcount=qdcount)
    if rng.random() < (0.55 if mode == "damaged" else 0.1):
        message = damage(rng, message)
    # A pointer into the id would make the outcome a matter of chance.
    message = message[:2] + re.sub(rb"\xc0[\x00\x01]", b"\xc0\x02", message[2:])
    if rng.random() < 0.03 and message:
        message = bytes([message[0] ^ 1]) + message[1:]
    return message


def answering(seed, mode, transport):
    def answer(query, tcp, times):
        found = re.match(r"(?:_s|c)(\d+)(?:\._tcp)?\.test$", query.name.lower())
        if not found:
            # The hosts of records: one address, or none.
            rng = random.Random("%s %s %s" % (seed, query.name, query.kind))
            answers = []
            if query.kind == A and rng.random() < 0.7:
                answers = [a(query.name, address(rng))]
            return [(0, reply(query, answers))]
        case = int(found[1])
        # From the fourth query on the answer stays.
        turn = min(times, 3)
        rng = random.Random("%s %d %d %d %d" % (seed, case, query.kind, turn, tcp))
        if rng.random() < 0.05:
            return []
        message = build(rng, query, mode)
        if not tcp or transport != "tcp":
            return [(0, message)]
        r = rng.random()
        framed = len(message).to_bytes(2, "big") + message
        if r < 0.05:
            return [(0, None)]
        if r < 0.10:  # ends early
            return [(0, (framed[:rng.randrange(len(framed))],)), (0, None)]
        if r < 0.13:  # a length which is wrong
            size = rng.choice([0, 1, 11, len(message) - 1, len(message) + 1, 16384, 65535])
            return [(0, (size.to_bytes(2, "big") + message,))]
        if r < 0.45:  # in pieces
            cuts = sorted({rng.randrange(1, len(framed)) for _ in range(rng.choice([1, 1, 2, 8]))})
            return [(0.01, (framed[i:j],)) for i, j in zip([0] + cuts, cuts + [len(framed)])]
        return [(0, message)]
    return answer


def config(cases, port, mode, transport, extra=""):
    text = ["""global
    stats socket @cli@ level admin
    stats timeout 1m
    maxconn 1000
    %s
defaults
    mode http
    timeout client 5s
    timeout server 5s
    timeout connect 5s
""" % extra]
    prefix = "tcp@" if transport == "tcp" else ""
    for case in cases:
        rng = random.Random("config %d" % case)
        if mode == "sequence":
            times = ("    timeout resolve 300ms\n    timeout retry 200ms\n"
                     "    hold valid %dms\n    hold obsolete %s\n    hold nx %s\n    hold other %s\n") % (
                rng.choice([100, 1000]), rng.choice(["0", "0", "700ms"]),
                rng.choice(["0", "100ms", "1h"]), rng.choice(["0", "100ms", "1h"]))
        else:
            times = "    timeout resolve 30s\n    timeout retry 300ms\n"
        options = "resolvers r%d init-addr none" % case
        if rng.random() < 0.15:
            options += " resolve-prefer ipv4"
        if rng.random() < 0.1:
            options += " resolve-net 127.0.1.0/24,fd00::/64"
        if rng.random() < 0.1:
            options += " resolve-opts allow-dup-ip"
        if rng.random() < 0.05:
            options += " resolve-opts ignore-weight"
        text.append("resolvers r%d\n    nameserver ns %s127.0.0.1:%d\n    resolve_retries %d\n%s" % (
            case, prefix, port, rng.choice([1, 2, 3]), times))
        if rng.random() < 0.3:
            text.append("    accepted_payload_size %d\n" % rng.choice([512, 1232, 8192]))
        if is_srv(case):
            server = "    server-template t 3 %s %s\n" % (host(case), options)
        else:
            server = "    server s %s:80 %s\n" % (host(case), options)
            if rng.random() < 0.15:
                server += "    server s2 %s:80 %s\n" % (host(case), options)
        text.append("backend b%d\n%s" % (case, server))
    return "".join(text)


def normalize(proxy, cases):
    """What the proxy says of each case."""
    out = {case: [] for case in cases}
    for line in proxy.cli("show servers state").split("\n"):
        fields = line.split()
        if len(fields) > 20 and fields[1][1:].isdigit():
            # id, name, address, state, admin, weight, fqdn, port, record
            out[int(fields[1][1:])].append(
                "server " + " ".join(fields[i] for i in (3, 4, 5, 6, 7, 17, 18, 19)))
    resolvers = proxy.cli("show resolvers")
    case = None
    for line in resolvers.split("\n"):
        if line.startswith("Resolvers section"):
            found = re.fullmatch(r"Resolvers section r(\d+)", line)
            case = int(found[1]) if found else None
        elif case in out and line.startswith("  "):
            out[case].append(line)
    for line in proxy.errors().split("\n"):
        found = re.search(r"\b[bt](\d+)/|\br(\d+)/", line)
        if "WARNING" in line or "NOTICE" in line or "ALERT" in line:
            if found:
                case = int(found[1] or found[2])
                if case in out:
                    out[case].append(re.sub(r"^\[(\w+)\]\s+\(\d+\) : ", r"\1 ", line))
    return out


def side(binary, directory, cases, args, transport):
    server = Server(answering(args.seed, args.mode, transport))
    proxy = Proxy(binary, directory, config(cases, server.port, args.mode, transport, args.extra))
    time.sleep(args.wait)
    found = normalize(proxy, cases)
    alive = proxy.process.poll() is None
    if not alive:
        found["dead"] = ["the proxy ended with %s: %s" % (proxy.process.returncode, proxy.errors()[-600:])]
    proxy.stop()
    server.stop()
    if args.mode == "sequence":
        # How often a name was asked for depends on the clock.
        found = {c: [l for l in v if not l.startswith("  ")] for c, v in found.items()}
    return found


def compare(args, round_number, cases, directory):
    transport = "tcp" if args.mode == "tcp" else "udp"
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        sides = list(pool.map(lambda b: side(b[1], os.path.join(directory, "%s%d" % (b[0], round_number)),
                                             cases, args, transport),
                              [("r", args.reference), ("o", args.ours)]))
    differ = []
    for key in sorted(set(sides[0]) | set(sides[1]), key=str):
        if sides[0].get(key) != sides[1].get(key):
            differ.append((key, "\n".join(difflib.unified_diff(
                sides[0].get(key, []), sides[1].get(key, []), "reference", "ours", lineterm="", n=30))))
    return differ, sides


def main():
    # A thread for each TCP connection of 200 sections, several times.
    threading.stack_size(512 * 1024)
    p = argparse.ArgumentParser()
    p.add_argument("reference")
    p.add_argument("ours")
    p.add_argument("--mode", choices=["damaged", "sequence", "tcp"], default="damaged")
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--cases", type=int, default=200, help="per round")
    p.add_argument("--rounds", type=int, default=5)
    p.add_argument("--jobs", type=int, help="rounds at once; 5, and 1 over TCP")
    p.add_argument("--wait", type=float)
    p.add_argument("--only", type=int)
    p.add_argument("--extra", default="", help="a line of the global section")
    args = p.parse_args()
    # More sessions than one interpreter serves in time make outcomes chance.
    args.jobs = args.jobs or (1 if args.mode == "tcp" else 5)
    args.wait = args.wait or {"damaged": 3.0, "tcp": 4.0, "sequence": 5.0}[args.mode]
    directory = tempfile.mkdtemp(prefix="compare-resolvers-")
    try:
        if args.only is not None:
            differ, sides = compare(args, 0, [args.only], directory)
            for name, found in zip(("reference", "ours"), sides):
                print(name, *found.get(args.only, []), found.get("dead", ""), sep="\n")
            print("DIFFER" if differ else "same")
            return
        rounds = [list(range(i * args.cases, (i + 1) * args.cases)) for i in range(args.rounds)]
        total = []
        sample = {"cases": [], "reached": [], "differ": [], "crashed": []}
        with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
            for round_, (differ, sides) in enumerate(pool.map(lambda r: compare(args, r[0], r[1], directory), enumerate(rounds))):
                total += differ
                for case in rounds[round_]:
                    sample["cases"].append(case)
                    # The point: the reference counted an answer of its name server.
                    if any(re.search(r"(valid|update|cname|cname_error|any_err|nx|refused|other|invalid|too_big|truncated|outdated):\s+[1-9]", line)
                           for line in sides[0].get(case, [])):
                        sample["reached"].append(case)
                    if "dead" in sides[0]:
                        sample["crashed"].append(case)
                sample["differ"] += [key for key, _ in differ if key != "dead"]
        for key, text in total[:8]:
            print("== case", key)
            print(text)
        print("%d of %d cases differ: %s" % (len(total), args.cases * args.rounds,
                                             [k for k, _ in total][:40]))
        print("SAMPLE " + json.dumps(sample))
    finally:
        shutil.rmtree(directory, ignore_errors=True)


if __name__ == "__main__":
    main()
