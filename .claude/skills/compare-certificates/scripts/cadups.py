#!/usr/bin/env python3
"""Random CA files whose certificates and lists repeat, share subjects and differ in trust, as the reference and ours
keep them: what `-c` says, `show ssl ca-file` of files and a directory, and of files the CLI makes and adds to.

    cadups.py <reference> <ours> [seed [files]]
"""
import atexit, ctypes, difflib, os, random, shutil, signal, socket, subprocess, sys, tempfile, time


def tied():
    ctypes.CDLL(None).prctl(1, signal.SIGKILL)


def openssl(work, command):
    subprocess.run("openssl " + command, shell=True, cwd=work, check=True, capture_output=True)


def material(work):
    """The blocks files are made of. Subjects which OpenSSL takes for the same one are `a1` to `a5`."""
    names = {"a1": "/CN=a", "a2": "/CN=a", "a3": "/CN=A", "a4": "/CN=  a ", "a5": "/O=x/CN=a", "b": "/CN=b",
             "c": "/CN=c"}
    for name, subject in names.items():
        openssl(work, f"req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj '{subject}' "
                      f"-keyout {name}.key -out {name}.pem")
    openssl(work, "x509 -in a1.pem -addtrust serverAuth -trustout -out t1.pem")
    openssl(work, "x509 -in b.pem -addreject clientAuth -trustout -out t2.pem")
    with open(work + "/ca.cnf", "w") as f:
        f.write("[ca]\ndefault_ca=d\n[d]\ndatabase=index\ncrlnumber=number\ndefault_md=sha256\ndefault_crl_days=30\n")
    for name, key, number in (("l1", "a1", "01"), ("l2", "a1", "02"), ("l3", "a2", "01"), ("l4", "b", "01")):
        open(work + "/index", "w").close()
        with open(work + "/number", "w") as f:
            f.write(number + "\n")
        openssl(work, f"ca -config ca.cnf -gencrl -cert {key}.pem -keyfile {key}.key -out {name}.pem")
    pool = {n: open(f"{work}/{n}.pem").read() for n in list(names) + ["t1", "t2", "l1", "l2", "l3", "l4"]}
    openssl(work, "req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=a.test -keyout s.key -out s.crt")
    with open(work + "/s.pem", "w") as f:
        f.write(open(work + "/s.crt").read() + open(work + "/s.key").read())
    return pool


def blocks(r, pool):
    few = r.sample(list(pool), r.randint(1, 5))
    return "".join(pool[r.choice(few)] for _ in range(r.randint(1, 12)))


def ask(path, command):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(10)
    s.connect(path)
    s.sendall(command.encode() + b"\n")
    out = b""
    while True:
        piece = s.recv(65536)
        if not piece:
            break
        out += piece
    s.close()
    return out.decode(errors="replace")


def run(binary, work, files, edits):
    sock = work + "/cli.sock"
    config = [f"global\n stats socket {sock} level admin\n stats timeout 30s", "defaults\n mode http",
              " timeout client 1s\n timeout server 1s\n timeout connect 1s"]
    for i, path in enumerate(files):
        config.append(f"frontend f{i}\n bind abns@cadups-{os.getpid()}-{i} ssl crt {work}/s.pem ca-file {path} "
                      "verify optional")
    with open(work + "/c.cfg", "w") as f:
        f.write("\n".join(config) + "\n")
    said = {}
    checked = subprocess.run([binary, "-c", "-f", work + "/c.cfg"], capture_output=True, text=True, timeout=10)
    said["-c"] = f"{checked.returncode}\n{checked.stderr}{checked.stdout}"
    if os.path.exists(sock):
        os.unlink(sock)
    with open(work + "/err", "w") as err:
        proxy = subprocess.Popen([binary, "-db", "-f", work + "/c.cfg"], stdout=err, stderr=err, preexec_fn=tied)
    atexit.register(proxy.kill)
    try:
        for _ in range(100):
            if os.path.exists(sock):
                break
            time.sleep(0.05)
        said["list"] = ask(sock, "show ssl ca-file")

        def show(name, path):
            text = ask(sock, f"show ssl ca-file {path}")
            said[name] = text
            last = text.count("Certificate #")
            for index in sorted({1, 2, last}):
                said[f"{name}:{index}"] = ask(sock, f"show ssl ca-file {path}:{index}")

        for i, path in enumerate(files):
            show(f"file {i}", path)
        for i, (path, steps) in enumerate(edits):
            answers = []
            for command, payload in steps:
                if payload is None:
                    answers.append(ask(sock, f"{command} {path}"))
                else:
                    answers.append(ask(sock, f"{command} {path} <<\n{payload.rstrip()}\n"))
                answers.append(ask(sock, f"show ssl ca-file *{path}"))
            said[f"edit {i}"] = "".join(answers)
            show(f"edited {i}", path)
    finally:
        proxy.kill()
        proxy.wait()
    return said


def main():
    ref, ours = (os.path.abspath(p) for p in sys.argv[1:3])
    seed = int(sys.argv[3]) if len(sys.argv) > 3 else 1
    count = int(sys.argv[4]) if len(sys.argv) > 4 else 300
    work = tempfile.mkdtemp(prefix="cadups-")
    r = random.Random(seed)
    cases = differ = 0
    try:
        pool = material(work)
        for batch in range(0, count, 50):
            files = []
            for i in range(min(50, count - batch)):
                path = f"{work}/{batch}-{i}.pem"
                with open(path, "w") as f:
                    f.write(blocks(r, pool))
                files.append(path)
            directory = f"{work}/dir{batch}"
            os.mkdir(directory)
            for name in "abcd"[:r.randint(1, 4)]:
                with open(f"{directory}/{name}.pem", "w") as f:
                    f.write(blocks(r, pool))
            files.append(directory)
            edits = []
            for i in range(10):
                if r.random() < 0.5:
                    path = f"{work}/new{batch}-{i}"
                    steps = [("new ssl ca-file", None), ("set ssl ca-file", blocks(r, pool))]
                else:
                    path = files[i]
                    steps = [(r.choice(["set ssl ca-file", "add ssl ca-file"]), blocks(r, pool))]
                steps += [("add ssl ca-file", blocks(r, pool)) for _ in range(r.randint(0, 3))]
                steps.append(("commit ssl ca-file", None))
                if r.random() < 0.5:
                    steps.append(("add ssl ca-file", blocks(r, pool)))
                    steps.append(("commit ssl ca-file", None))
                edits.append((path, steps))
            a, b = run(ref, work, files, edits), run(ours, work, files, edits)
            for key in a:
                cases += 1
                if a[key] != b.get(key):
                    differ += 1
                    if differ <= 3:
                        print("differs:", batch, key)
                        print("\n".join(list(difflib.unified_diff(a[key].splitlines(), b.get(key, "").splitlines(),
                                                                  "reference", "ours", lineterm=""))[:40]))
        print(f"seed {seed}: {differ} of {cases} answers differ")
    finally:
        os.environ.get("KEEP") or shutil.rmtree(work, True)


main()
