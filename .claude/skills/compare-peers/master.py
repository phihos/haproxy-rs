#!/usr/bin/env python3
"""A master-worker reloaded again and again while entries are written: what the
last worker and the other peer hold, and what a worker which stays because of
an open stream shows of its peers and tables.

  master.py <reference haproxy> <our haproxy> [--reloads N]

Lines of one binary must read as those of the other, but for the counts of
keys, which go by speed.
"""
import argparse, os, re, shutil, socket, subprocess, sys, tempfile, threading, time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import peers  # noqa: E402


def master_cli(path, command):
    """The master answers until what was sent to it ends."""
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(10)
        s.connect(path)
        s.sendall(command.encode() + b"\n")
        out = b""
        try:
            if command != "reload":
                s.shutdown(socket.SHUT_WR)
            while x := s.recv(65536):
                out += x
        except OSError as e:
            out += f"<{e}>".encode()
    return out.decode("latin1")


def run(program, peer_program, reloads):
    d = tempfile.mkdtemp(prefix="peers-master-")
    la, lb, front = peers.free_port(), peers.free_port(), peers.free_port()
    silent = socket.socket()
    silent.bind(("127.0.0.1", 0))
    silent.listen(50)
    text = peers.config("A", f"{d}/a.sock", la, "B", lb, False).replace(
        "level admin", "level admin expose-fd listeners")
    text += (f"listen hold\n  bind 127.0.0.1:{front}\n"
             f"  server s 127.0.0.1:{silent.getsockname()[1]}\n")
    with open(f"{d}/A.cfg", "w") as f:
        f.write(text)
    with open(f"{d}/B.cfg", "w") as f:
        f.write(peers.config("B", f"{d}/b.sock", lb, "A", la, False))
    log = open(f"{d}/log", "w")
    other = subprocess.Popen([peer_program, "-db", "-L", "B", "-f", f"{d}/B.cfg"], stdout=log, stderr=log)
    master = subprocess.Popen([program, "-W", "-db", "-L", "A", "-S", f"unix@{d}/m.sock", "-f", f"{d}/A.cfg"],
                              stdout=log, stderr=log)
    written, stop, held = [], threading.Event(), []

    def writer():
        i = 0
        while not stop.is_set():
            try:
                if "Success" not in peers.cli(f"{d}/a.sock", f"set table str key k{i} data.gpc0 1") \
                        and f"key=k{i} " not in peers.cli(f"{d}/a.sock", f"show table str key k{i}"):
                    continue
                written.append(f"k{i}")
                i += 1
            except OSError:
                pass
            time.sleep(0.005)

    try:
        time.sleep(7)
        thread = threading.Thread(target=writer)
        thread.start()
        for _ in range(reloads):
            time.sleep(1)
            held.append(socket.create_connection(("127.0.0.1", front), 2))
            held[-1].sendall(b"x")
            time.sleep(0.2)
            answer = master_cli(f"{d}/m.sock", "reload")
            if "Success=1" not in answer:
                print("  reload:", answer[:300])
        time.sleep(1)
        stop.set()
        thread.join()
        time.sleep(7)
        new, remote = peers.table(f"{d}/a.sock", "str"), peers.table(f"{d}/b.sock", "str")
        print(f"  keys written {len(written)}: the new worker lacks {sum(k not in new for k in written)},"
              f" the other peer {sum(k not in remote for k in written)}")
        procs = master_cli(f"{d}/m.sock", "show proc")
        old = re.findall(r"^(\d+)\s+worker\s+[1-9]", procs, re.M)
        print(f"  old workers left: {len(old)} of {reloads}")
        if old:
            shown = master_cli(f"{d}/m.sock", f"@!{old[-1]} show peers p")
            print("  in an old worker:", sorted(set(re.findall(
                r"refcnt=\d+|disabled=\d+|st1=\d+|app_state=\w+|learn_state=\w+|last_status=\w+", shown))),
                re.findall(r"id=p disabled=\d flags=0x\w+", shown))
            print("  its table:", master_cli(f"{d}/m.sock", f"@!{old[-1]} show table str").split("\n")[0]
                  .split("used:")[-1] != "0", "(entries left)")
        for s in held:
            s.close()
        time.sleep(2)
        procs = master_cli(f"{d}/m.sock", "show proc")
        print(f"  old workers once the streams end: {len(re.findall(r'^[0-9]+ +worker +[1-9]', procs, re.M))}")
    finally:
        stop.set()
        for p in (master, other):
            p.terminate()
        for p in (master, other):
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()
        silent.close()
        shutil.rmtree(d, ignore_errors=True)


def main():
    a = argparse.ArgumentParser()
    a.add_argument("reference")
    a.add_argument("ours")
    a.add_argument("--reloads", type=int, default=5)
    args = a.parse_args()
    reference = os.path.abspath(args.reference)
    for name, program in (("C", reference), ("R", os.path.abspath(args.ours))):
        print(name)
        run(program, reference, args.reloads)


if __name__ == "__main__":
    main()
