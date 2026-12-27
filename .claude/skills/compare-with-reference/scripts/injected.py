#!/usr/bin/env python3
"""Messages which need a system call to fail or a start to be disturbed: the reference and ours side by side.

    python3 -B injected.py <reference binary> <our binary> [case...]

`strace -e inject=` fails a call in both, also in one which does not make it through the C library. Run as root."""
import os, re, shutil, signal, socket, subprocess, sys, tempfile, time

HEAD = "global\n maxconn 100\n nbthread 1\n{g}defaults\n mode http\n timeout client 2s\n timeout server 2s\n timeout connect 1s\n"
FRONT = HEAD + "frontend f\n bind 127.0.0.1:{p}\n"


# A line which needs a capability.
NEEDING = FRONT + "backend b\n server s 127.0.0.1:1 source 0.0.0.0 usesrc clientip\n"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def said(output, binary):
    """The warnings and alerts, without what differs between any two starts."""
    lines = []
    # One of C's lacks its line feed, and the next warning follows on its line.
    for line in re.sub(r"(Unable to preallocate[^\n]*?)\[WARNING\]", r"\1\n[WARNING]", output).replace(binary, "HAPROXY").split("\n"):
        if re.match(r"\[(ALERT|DIAG|WARNING|EMERG)\]", line) and "root user" not in line:
            line = re.sub(r"\(\d+\)", "(PID)", line)
            line = re.sub(r"(connection fd|sockpair@|Process) ?\d+", r"\1 N", line)
            lines.append(line)
    return lines


def inject(call, error, args=(), globals_="", config=FRONT, when="", user=()):
    """A start in which every `call` (or the `when`th) fails."""
    def run(binary, top):
        (open(f"{top}/c.cfg", "w")).write(config.format(g=globals_, p=free_port(), d=top))
        os.chmod(top, 0o755)
        os.chmod(f"{top}/c.cfg", 0o644)
        argv = ["timeout", "-s", "INT", "3", "strace", *user, "-f", "-o", "/dev/null", "-e", f"trace={call}", "-e",
                f"inject={call}:error={error}{when}", binary, *args, "-db", "-f", "c.cfg"]
        done = subprocess.run(argv, cwd=top, capture_output=True, text=True, timeout=20)
        lines = said(done.stdout + done.stderr, binary)
        # The watchdog of the reference is not ours.
        return [line for line in lines if "watchdog" not in line]
    return run


def master_killed(binary, top):
    """`-W -D`: the process which waits for the answer is gone when the master writes it."""
    open(f"{top}/c.cfg", "w").write(FRONT.format(g="", p=free_port(), d=top))
    with open(f"{top}/out", "w") as out:
        tracer = subprocess.Popen(["strace", "-f", "-o", "/dev/null", "-e", "trace=setsid", "-e",
                                   "inject=setsid:delay_enter=1500000", binary, "-W", "-D", "-f", "c.cfg"],
                                  cwd=top, stdout=out, stderr=out, start_new_session=True)
        time.sleep(0.8)
        launcher = int(open(f"/proc/{tracer.pid}/task/{tracer.pid}/children").read().split()[0])
        os.kill(launcher, signal.SIGKILL)
        time.sleep(1.5)
        try:
            os.killpg(tracer.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        tracer.wait()
    lines = said(open(f"{top}/out").read(), binary)
    # The daemon has a session of its own.
    subprocess.run(["pkill", "-9", "-f", f"^{binary} -W -D -f c.cfg"], check=False)
    return [line for line in lines if "pipe" in line]


def crowded(binary, top):
    """Every descriptor is taken but the `k` lowest: the first `k` with which a server socket is refused."""
    config = HEAD.replace("maxconn 100", "maxconn 5") + "frontend f\n bind 127.0.0.1:{p}\n default_backend b\nbackend b\n server s 127.0.0.1:{s}\n"
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen()
        for k in range(3, 24):
            port = free_port()
            open(f"{top}/c.cfg", "w").write(config.format(g="", p=port, s=server.getsockname()[1]))
            code = ("import os, sys\nfds = [os.open('/dev/null', 0) for _ in range(200)]\n"
                    "[os.set_inheritable(f, True) for f in fds]\n"
                    f"[os.close(f) for f in fds[:{k}]]\nos.execv(sys.argv[1], sys.argv[1:])")
            process = subprocess.Popen(["python3", "-c", code, binary, "-db", "-f", "c.cfg"], cwd=top, text=True,
                                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            answer = b""
            try:
                time.sleep(0.5)
                with socket.create_connection(("127.0.0.1", port), timeout=1) as client:
                    client.sendall(b"GET / HTTP/1.0\r\n\r\n")
                    answer = client.recv(12)
                    time.sleep(0.2)
            except OSError:
                pass
            finally:
                process.kill()
                lines = said(process.communicate()[0], binary)
            refused = [line for line in lines if "enough free sockets" in line]
            if refused and answer:
                return [answer.decode(), refused[0]]
    return ["never"]


def reexec_without_program(binary, top):
    """A reload of a master whose program file is gone."""
    program = f"{top}/gone"
    shutil.copy(binary, program)
    open(f"{top}/c.cfg", "w").write(FRONT.format(g="", p=free_port(), d=top))
    process = subprocess.Popen([program, "-W", "-db", "-f", "c.cfg"], cwd=top, text=True,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
    time.sleep(0.7)
    os.unlink(program)
    process.send_signal(signal.SIGUSR2)
    time.sleep(1)
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    return [re.sub(r"\[\d+\]", "[PID]", line) for line in said(process.communicate()[0], program)
            if "reexec" in line]


def logger_without_socket(binary, top):
    """The log line of one request."""
    port = free_port()
    config = FRONT.format(g=" log [::1]:514 local0\n", p=port, d=top).replace("frontend f\n", "frontend f\n log global\n")
    open(f"{top}/c.cfg", "w").write(config)
    process = subprocess.Popen([binary, "-db", "-f", "c.cfg"], cwd=top, text=True,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        time.sleep(0.5)
        with socket.create_connection(("127.0.0.1", port), timeout=1) as client:
            client.sendall(b"GET / HTTP/1.0\r\n\r\n")
            client.recv(100)
        time.sleep(0.3)
    finally:
        process.kill()
    return [line for line in said(process.communicate()[0], binary) if "logger" in line]


CAPS = " uid 65534\n gid 65534\n setcap cap_net_raw\n"
CASES = {
    "worker-cannot-send-its-socket": inject("sendmsg", "EPIPE", ("-W",)),
    "worker-cannot-say-ready": inject("sendto", "EPIPE", ("-W",)),
    "launcher-gone": master_killed,
    "server-socket-above-maxsock": crowded,
    "program-gone-at-reload": reexec_without_program,
    # linuxcap.c: each call of keeping a capability over `setuid()`.
    "capability-not-kept": inject("prctl", "EPERM", globals_=CAPS),
    # Said with `-dD` only, and where a line needs a capability.
    "capability-not-read": inject("capget", "EPERM", ("-dD",), " setcap cap_net_raw\n", config=NEEDING, user=("-u", "nobody")),
    "capability-not-preset": inject("capset", "EPERM", globals_=CAPS, when=":when=1"),
    "capability-not-set": inject("capset", "EPERM", globals_=CAPS, when=":when=2"),
    "setuid-capability-not-dropped": inject("capset", "EPERM", globals_=CAPS, when=":when=3"),
    "capability-not-set-from-permitted": inject("capset", "EPERM", ("-dD",), " setcap cap_net_raw\n", config=NEEDING,
                                                when=":when=1", user=("-u", "nobody")),
    "effective-user-not-set": inject("setresuid", "EPERM", globals_=CAPS, when=":when=1"),
    "descriptor-not-preallocated": inject("dup2,dup3", "EMFILE", globals_=" prealloc-fd\n"),
    # log.c: this machine has no IPv6 sockets, so the socket of this logger is never made.
    "logger-without-socket": logger_without_socket,
}


def main():
    binaries = [os.path.abspath(path) for path in sys.argv[1:3]]
    differ = 0
    for name, run in CASES.items():
        if sys.argv[3:] and name not in sys.argv[3:]:
            continue
        seen = []
        for binary in binaries:
            with tempfile.TemporaryDirectory(prefix="haproxy-injected.") as top:
                copy = f"{top}/haproxy"
                shutil.copy(binary, copy)
                subprocess.run(["strip", copy], check=True)
                seen.append(run(copy, top))
                seen[-1] = [line.replace(top, "DIR") for line in seen[-1]]
        same = seen[0] == seen[1] and seen[0] not in ([], ["never"])
        differ += not same
        print(name, "same" if same else "DIFF")
        if not same or os.environ.get("VERBOSE"):
            print("  reference", seen[0], "\n  ours     ", seen[1])
    print(differ, "differ")
    sys.exit(differ != 0)


if __name__ == "__main__":
    main()
