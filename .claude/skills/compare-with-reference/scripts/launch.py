#!/usr/bin/env python3
"""Compare what reference and ours say when only the way of starting them provokes it, which a case file cannot.

    python3 -B .claude/skills/compare-with-reference/scripts/launch.py <reference binary> <our binary>

Environment entries which execve() takes and no shell makes, a user without privileges (needs root and setpriv), and a
start without -W. Add a case here for a message of that kind, and name this script in port/unreachable-messages.toml.
"""
import ctypes
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

PROXY = "listen l\n mode http\n bind 127.0.0.1:8000\n timeout client 1s\n timeout server 1s\n timeout connect 1s\n"
NOBODY = ["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups"]

# name, global lines, command line, environment (None: ours), as nobody
CASES = [
    ("environ-no-equals", "resetenv PATH", ["-c"], [b"PATH=/bin", b"NOEQUALS"], False),
    ("environ-no-name", "resetenv", ["-c"], [b"=x"], False),
    ("environ-empty", "resetenv", ["-c"], [b"", b"A=1"], False),
    ("environ-equals-only", "resetenv PATH", ["-c"], [b"PATH=/bin", b"=", b"B=2"], False),
    ("renice", "tune.renice.startup -5", ["-c"], None, True),
    ("chroot-denied", "chroot @DIR@/locked/x", ["-c", "-dD", "-dq"], None, True),
    ("master-worker-without-W", "master-worker no-exit-on-failure", [], None, False),
    ("no-poller-for-own-tables", "expose-experimental-directives\n nbthread 4\n tune.fd.tables per-thread-group",
     ["-de", "-db"], None, False),
]

# The same, started in `hidden/in`, which nobody may stay in but not come back to: `hidden` cannot be searched.
HIDDEN = [
    ("cwd-gone-for-the-second-pass", "maxconn 10", ["-c"]),
    ("default-path-parent-denied", "default-path parent", ["-c"]),
    ("default-path-origin-denied", "default-path origin @DIR@/hidden", ["-c"]),
    ("default-path-current-denied", "default-path current", ["-c"]),
]


NO_NULL = ["unshare", "-m", "sh", "-c", 'mount -t tmpfs none /dev; exec "$0" "$@"']


def python(code):
    """A wrapper which prepares something in the process and becomes haproxy."""
    return ["python3", "-c", "import os, socket, sys\n" + code + "\nos.execv(sys.argv[1], sys.argv[1:])"]


# Every descriptor below 200 is taken, so that the sockets get numbers above `maxsock`.
CROWDED = "for _ in range(200): os.set_inheritable(os.open('/dev/null', 0), True)"
# A listening socket somebody else made, above `maxsock` too.
HIGH = "s = socket.socket(socket.AF_UNIX); s.bind('@DIR@/high.' + str(os.getpid())); s.listen(); os.dup2(s.fileno(), 300)"
CONNECTED = "a, b = socket.socketpair(); os.dup2(a.fileno(), 0); os.set_inheritable(b.fileno(), True)"
# Nothing under `/tmp` can be made, in a mount namespace of its own.
READ_ONLY_TMP = ["unshare", "-m", "sh", "-c", 'mount --bind /tmp /tmp && mount -o remount,ro,bind /tmp && exec "$0" "$@"']
# A process id of six digits, in a namespace of its own: `<path>.<pid>.tmp` does not fit a path of 97 bytes then.
LONG_PID = ["unshare", "-pf", "sh", "-c", 'echo 200000 > /proc/sys/kernel/ns_last_pid; "$0" "$@"; exit $?']


# A start which fails, or serves until `timeout` ends it: name, the whole configuration, command line, what starts it.
STARTS = [
    ("pidfile-directory-missing", "@PROXY@", ["-D", "-p", "@DIR@/no/pid"], []),
    ("pidfile-master-worker", "@PROXY@", ["-W", "-D", "-p", "@DIR@/no/pid"], []),
    ("old-socket-missing", "@PROXY@", ["-db", "-x", "@DIR@/nosuch.sock"], []),
    ("gid-as-nobody", "global\n gid 1\n@PROXY@", ["-db"], NOBODY),
    ("uid-as-nobody", "global\n uid 1\n@PROXY@", ["-db"], NOBODY),
    ("chroot-as-nobody", "global\n chroot /tmp\n@PROXY@", ["-db"], NOBODY),
    ("chroot-auto-as-nobody", "global\n chroot auto\n@PROXY@", ["-db"], NOBODY),
    # A directory which may be looked at and not listed.
    ("crt-directory-closed", "@PROXY@ bind 127.0.0.1:18935 ssl crt @DIR@/roots/closed\n", ["-c"], NOBODY),
    ("issuers-chain-path-closed", "global\n issuers-chain-path @DIR@/roots/closed\n@PROXY@", ["-c"], NOBODY),
    ("no-listener", "global\n maxconn 10\n", ["-db"], []),
    ("runtime-nice-as-nobody", "global\n tune.renice.runtime -5\n@PROXY@", ["-db"], NOBODY),
    ("transparent-source-and-uid", "global\n uid 65534\n@PROXY@ source 0.0.0.0 usesrc clientip\n", ["-db"], NOBODY),
    ("no-chroot-for-root", "@PROXY@", ["-db"], ["setpriv", "--bounding-set", "-sys_chroot"]),
    ("core-limit-as-nobody", "global\n set-dumpable\n@PROXY@", ["-db"], ["sh", "-c", 'ulimit -c 0; exec "$0" "$@"', *NOBODY]),
    ("address-in-use-in-the-background", "@PROXY@ bind @DIR@/no/socket\n", ["-D"], []),
    ("debug-and-quiet", "@PROXY@", ["-c", "-d", "-q", "-D"], []),
    ("file-size-limit-as-nobody", "global\n set-dumpable\n@PROXY@", ["-db"], ["sh", "-c", 'ulimit -f 100; exec "$0" "$@"', *NOBODY]),
    ("size-limits-not-strict", "global\n set-dumpable\n no strict-limits\n@PROXY@", ["-db"], ["sh", "-c", 'ulimit -c 0; ulimit -f 100; exec "$0" "$@"', *NOBODY]),
    ("descriptor-limit-as-nobody", "global\n maxconn 1000\n@PROXY@", ["-db"], ["sh", "-c", 'ulimit -n 100; exec "$0" "$@"', *NOBODY]),
    ("descriptor-limit-not-strict", "global\n maxconn 1000\n no strict-limits\n@PROXY@", ["-db"], ["sh", "-c", 'ulimit -n 100; exec "$0" "$@"', *NOBODY]),
    ("ulimit-n-too-low", "global\n ulimit-n 20\n maxconn 100\n@PROXY@", ["-db"], []),
    ("ulimit-n-too-low-not-strict", "global\n ulimit-n 20\n maxconn 100\n no strict-limits\n@PROXY@", ["-db"], []),
    ("memory-limit-as-nobody", "@PROXY@", ["-db", "-m", "2000"], ["sh", "-c", 'ulimit -d 1000000; exec "$0" "$@"', *NOBODY]),
    ("memory-limit-not-strict", "global\n no strict-limits\n@PROXY@", ["-db", "-m", "2000"], ["sh", "-c", 'ulimit -d 1000000; exec "$0" "$@"', *NOBODY]),
    ("memory-too-small-for-maxsslconn", "global\n maxsslconn 10000000\n@PROXY@ server s 127.0.0.1:1 ssl verify none\n", ["-db", "-m", "10"], []),
    ("memory-too-small-for-maxconn", "global\n maxconn 10000000\n@PROXY@ server s 127.0.0.1:1 ssl verify none\n", ["-db", "-m", "10"], []),
    ("transparent-as-nobody", "@PROXY@ bind 127.0.0.1:18933 transparent\n", ["-db"], NOBODY),
    ("interface-unknown", "@PROXY@ bind 127.0.0.1:18934 interface nosuchif\n", ["-db"], []),
    ("abstract-socket-twice", "@PROXY@ bind abns@launch-twice\n bind abns@launch-twice\n", ["-db"], []),
    ("unix-owner-as-nobody", "global\n unix-bind user root\n@PROXY@ bind @DIR@/nobodys/s\n", ["-db"], NOBODY),
    ("unix-directory-closed", "@PROXY@ bind @DIR@/roots/s\n", ["-db"], NOBODY),
    ("unix-previous-not-ours", "@PROXY@ bind @DIR@/roots/file\n", ["-db"], NOBODY),
    ("unix-onto-a-directory", "@PROXY@ bind @DIR@/nobodys/taken\n", ["-db"], NOBODY),
    # A file which may not grow: the backing file of a ring cannot be given its size.
    ("ring-backing-file-may-not-grow", "ring r\n backing-file @DIR@/ring.file\n@PROXY@", ["-c"], ["sh", "-c", 'trap "" XFSZ; ulimit -f 0; exec "$0" "$@"']),
    # A leftover of a socket which cannot be removed: the shell's process id stays with what it becomes.
    ("unix-temporary-is-a-directory", "@PROXY@ bind @DIR@/leftover/s\n", ["-db"], ["sh", "-c", 'mkdir "@DIR@/leftover/s.$$.tmp"; exec "$0" "$@"']),
    ("unix-backup-is-a-directory", "@PROXY@ bind @DIR@/leftover/s\n", ["-db"], ["sh", "-c", 'mkdir "@DIR@/leftover/s.$$.bak"; exec "$0" "$@"']),
    # An append-only directory: the socket is made there and cannot be renamed.
    ("unix-rename-refused", "@PROXY@ bind @DIR@/append/s\n", ["-db"], []),
    # A /dev without `null`, in a mount namespace of its own.
    ("no-dev-null", "@PROXY@", ["-db"], NO_NULL),
    ("no-dev-null-checking", "@PROXY@", ["-c"], NO_NULL),
    ("no-dev-null-daemon", "@PROXY@", ["-D"], NO_NULL),
    ("no-dev-null-master-worker", "@PROXY@", ["-W", "-db"], NO_NULL),
    ("no-dev-null-quiet", "@PROXY@", ["-q", "-db"], NO_NULL),
    # A line with a namespace and no `/proc` to find one's own in.
    ("no-proc-for-namespaces", "@PROXY@ bind 127.0.0.1:18937 namespace x\n", ["-db"], ["unshare", "-m", "sh", "-c",
     'mount -t tmpfs none /run && mkdir /run/netns && : > /run/netns/x && mount -t tmpfs none /proc; exec "$0" "$@"']),
    # An address the machine does not have: an error worth another try, which a master reports too.
    ("master-cli-address-not-local", "@PROXY@", ["-W", "-db", "-S", "192.0.2.1:18999"], []),
    # What `-S` says of its own words.
    ("master-cli-unknown-keyword", "@PROXY@", ["-W", "-db", "-S", "127.0.0.1:18999,frob"], []),
    ("master-cli-keyword-suggested", "@PROXY@", ["-W", "-db", "-S", "127.0.0.1:18999,by-thread"], []),
    ("master-cli-value-missing", "@PROXY@", ["-W", "-db", "-S", "127.0.0.1:18999,level"], []),
    ("master-cli-address-bad", "@PROXY@", ["-W", "-db", "-S", "127.0.0.1:x"], []),
    ("master-cli-no-directory", "@PROXY@", ["-W", "-db", "-S", "unix@@DIR@/no/socket"], []),
    ("chroot-missing", "global\n chroot /nonexistent\n@PROXY@", ["-db"], []),
    ("drop-groups-refused", "global\n gid 1\n@PROXY@", ["-db"], ["setpriv", "--reuid=65534", "--regid=65534", "--groups=1,2"]),
    # The first step of keeping capabilities over `setuid()` is refused.
    ("keep-capabilities-locked", "global\n uid 65534\n gid 65534\n setcap cap_net_raw\n@PROXY@", ["-db"], ["setpriv", "--securebits=+keep_caps_locked"]),
    ("chroot-auto-read-only-tmp", "global\n chroot auto\n@PROXY@", ["-db"], READ_ONLY_TMP),
    # Without the line, root is moved into an empty directory all the same, and told when that cannot be done.
    ("chroot-unasked-read-only-tmp", "@PROXY@", ["-db"], READ_ONLY_TMP),
    # `ulimit -u` is bash's; root is not held to it.
    ("fork-refused-daemon", "@PROXY@", ["-D"], [*NOBODY, "bash", "-c", 'ulimit -u 0; exec "$0" "$@"']),
    ("fork-refused-master-worker", "@PROXY@", ["-W", "-db"], [*NOBODY, "bash", "-c", 'ulimit -u 0; exec "$0" "$@"']),
    # A master is left with a child it did not make.
    ("inherited-child", "@PROXY@", ["-W", "-db"], ["bash", "-c", 'sleep 0.5 & exec "$0" "$@"']),
    ("master-process-list-damaged", "@PROXY@", ["-W", "-db"], ["env", "HAPROXY_MWORKER_REEXEC=1", "HAPROXY_PROCESSES=garbage|x=1"]),
    ("inherited-wrong-type", "global\n expose-experimental-directives\ndefaults\n mode http\nfrontend f\n bind fd@0\n", ["-c"], ["python3", "-c", "import os,socket,sys; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); os.dup2(s.fileno(), 0); os.execv(sys.argv[1], sys.argv[1:])"]),
    ("old-socket-without-path", "@PROXY@", ["-x"], []),
    ("condition-unhandled-error", "@PROXY@", ["-cc", '"$"'], []),
    # The value has a quote of its own, so that what the expansion leaves behind still closes.
    ("condition-line-too-long", "@PROXY@", ["-cc", '"${X}""${Y[*]}" ('], ["env", "-i", "X=\"'a  ,\"\\\\\\,", "Y=a b c"]),
    # Standard input is one end of a connected pair, on which `listen()` fails.
    ("inherited-not-listening", "@PROXY@ bind fd@0\n", ["-db"], python(CONNECTED)),
    # This machine has no IPv6 sockets, so `socket()` fails.
    ("ipv6-not-there", "@PROXY@ bind [::1]:18981\n", ["-db"], []),
    ("descriptors-above-maxsock", "global\n maxconn 5\n@PROXY@", ["-db"], python(CROWDED)),
    ("inherited-unix-above-maxsock", "global\n maxconn 5\n@PROXY@ bind fd@300\n", ["-db"], python(HIGH)),
    ("master-cli-keyword-fails-silently", "@PROXY@", ["-W", "-db", "-S", "unix@@DIR@/s,namespace,nosuch"], []),
    ("inherited-sockpair-above-maxsock", "global\n maxconn 5\n@PROXY@ bind sockpair@300\n", ["-db"], python(HIGH)),
    ("unix-name-too-long-for-the-process-id", "@PROXY@ bind @LONG@\n", ["-db"], LONG_PID),
    # None is left for a listener; without the settings the trial of the kernel would end the start first.
    ("no-descriptor-for-a-unix-socket", "global\n maxconn 5\n no strict-limits\n nbthread 1\n tune.quic.fe.sock-per-conn force-off\n"
     " tune.quic.fe.tx.udp-gso off\n tune.quic.be.tx.udp-gso off\n@PROXY@ bind @DIR@/nobodys/v\n", ["-db"], ["sh", "-c", 'ulimit -n 4; exec "$0" "$@"', *NOBODY]),
    # Not one descriptor is left for the socket with which every start tries the kernel.
    ("no-descriptor-for-a-socket", "global\n maxconn 5\n no strict-limits\n@PROXY@ bind @DIR@/nobodys/u\n", ["-db"], ["sh", "-c", 'ulimit -n 4; exec "$0" "$@"', *NOBODY]),
]


# Command lines of which the answer comes before or without the configuration, and those read after it (`-dt`): name,
# arguments, with `-c -f` after them.
LINES = [
    ("condition-unmatched-quote", ["-cc", '"a'], False),
    ("condition-bad-hexadecimal", ["-cc", "\\xzz"], False),
    ("condition-too-many-words", ["-cc", "a " * 70], False),
    ("condition-not-understood", ["-cc", "frob"], False),
    ("condition-unbalanced", ["-cc", "streq(a,b"], False),
    ("memory-debugging-unknown", ["-dMfail=x"], True),
    ("library-list-without-name", ["-dA"], True),
    ("library-list-cannot-be-written", ["-dA/dev/full"], True),
    # `-q` hides what `-d` says of it: only that there was a warning is told.
    ("debug-and-quiet-without-daemon", ["-d", "-q"], True),
    ("trace-help", ["-dthelp"], True),
    ("trace-unknown-source", ["-dtzz"], True),
    ("trace-unknown-level", ["-dt", "h1:zz"], True),
    ("trace-unknown-verbosity", ["-dt", "h1:user:zz"], True),
    ("trace-verbosity-without-source", ["-dt", ":user:clean"], True),
    ("trace-too-many-colons", ["-dt", "h1:user:clean:zz"], True),
    ("change-directory-missing", ["-C", "nosuch"], True),
    ("old-socket-twice", ["-x", "a", "-x", "b"], True),
    ("old-pid-not-a-number", ["-sf", "1x"], True),
    ("old-pid-too-large", ["-sf", "99999999999999999999"], True),
    ("file-missing", ["-f", "nosuch.cfg"], True),
    # A configuration with errors is reported first; the first `-dt` which is not taken ends the process.
    ("trace-help-and-bad-configuration", ["-dt", "help", "-c", "-f", "bad.cfg"], False),
    ("trace-unknown-source-and-bad-configuration", ["-dtzz", "-c", "-f", "bad.cfg"], False),
    ("trace-good-then-unknown", ["-dth1", "-dtzz"], True),
]


def command_lines(binaries, top):
    """(name, what each side says) for the cases of `LINES`."""
    (top / "line.cfg").write_text(PROXY)
    (top / "bad.cfg").write_text("global\n foo\n")
    for name, args, check in LINES:
        seen = []
        for binary in binaries.values():
            status, output = launch([str(binary), *args, *(["-c", "-f", "line.cfg"] if check else [])], top, None)
            seen.append((status, re.sub(rb"\(\d+\)", b"(PID)", output.replace(str(binary).encode(), b"HAPROXY"))))
        yield name, seen


def starts(binaries, top):
    """(name, what each side says) for the cases of `STARTS`."""
    # One directory `nobody` may write in, with a directory where a socket is wanted, and one it may not, with a file.
    for name, mode in (("nobodys", 0o777), ("roots", 0o755)):
        (top / name).mkdir()
        (top / name).chmod(mode)
    (top / "nobodys/taken").mkdir()
    (top / "roots/file").write_text("")
    (top / "roots/closed").mkdir(0o700)
    (top / "leftover").mkdir()
    (top / "append").mkdir()
    subprocess.run(["chattr", "+a", top / "append"], check=True)
    for name, config, args, wrapper in STARTS:
        # A port of its own: another program may hold the one of the cases above, which only check.
        proxy = PROXY.replace(":8000", f":{free_port()}")
        long = f"{top}/" + "a" * (96 - len(str(top)))
        (top / "start.cfg").write_text(config.replace("@PROXY@", proxy).replace("@DIR@", str(top)).replace("@LONG@", long))
        seen = []
        for binary in binaries.values():
            words = [w.replace("@DIR@", str(top)) for w in args]
            before = [w.replace("@DIR@", str(top)) for w in wrapper]
            argv = ["timeout", "--preserve-status", "1", *before, str(binary), *words, "-f", "start.cfg"]
            status, output = launch(argv, top, None)
            output = output.replace(str(binary).encode(), b"HAPROXY")
            output = re.sub(rb"(?<=/tmp/haproxy\.)\w{6}", b"XXXXXX", output)
            if name == "inherited-child":
                # Master and worker write at the same time: only what is said of the stranger is compared.
                output = b"\n".join(l for l in output.split(b"\n") if b"Process" in l)
            if name.startswith("master-cli-"):
                # What the worker still says when its master has gone is a race.
                output = b"\n".join(l for l in output.split(b"\n") if l.startswith(b"[ALERT]") and len(l) > 30 and b"Cannot transfer" not in l)
            seen.append((status, re.sub(rb"\(\d+\)|(?<=Process )\d+", b"(PID)", output)))
        yield name, seen
    subprocess.run(["chattr", "-a", top / "append"], check=True)


def dangling_entry(binaries, top):
    """A configuration directory with a link which leads nowhere."""
    directory = top / "dangling.d"
    directory.mkdir()
    (directory / "a.cfg").write_text(PROXY)
    (directory / "b.cfg").symlink_to("nosuch")
    seen = []
    for binary in binaries.values():
        status, output = launch([str(binary), "-c", "-f", "dangling.d"], top, None)
        seen.append((status, re.sub(rb"\(\d+\)", b"(PID)", output.replace(str(binary).encode(), b"HAPROXY"))))
    return ("config-directory-dangling-entry", seen)


def reload_with_environment(binaries, top):
    """A master and its worker with an entry which `setenv()` refuses to restore, over one reload."""
    seen = []
    for binary in binaries.values():
        (top / "reload.cfg").write_text(PROXY.replace(":8000", f":{free_port()}"))
        read, write = os.pipe()
        child = os.fork()
        if child == 0:
            os.chdir(top)
            os.dup2(write, 1)
            os.dup2(write, 2)
            argv = [str(binary), "-W", "-db", "-f", "reload.cfg"]
            words = (ctypes.c_char_p * (len(argv) + 1))(*[a.encode() for a in argv], None)
            entries = (ctypes.c_char_p * 3)(b"=x", b"A=1", None)
            ctypes.CDLL(None).execve(argv[0].encode(), words, entries)
            os._exit(99)
        os.close(write)
        for number in (signal.SIGUSR2, signal.SIGTERM):
            time.sleep(1)
            os.kill(child, number)
        output = b""
        while chunk := os.read(read, 65536):
            output += chunk
        os.close(read)
        status = os.waitstatus_to_exitcode(os.waitpid(child, 0)[1])
        # Master and worker write at the same time: only the lines about the environment have an order.
        lines = [line for line in output.split(b"\n") if b"env" in line]
        seen.append((status, re.sub(rb"\(\d+\)", b"(PID)", b"\n".join(lines))))
    return ("environ-no-name-master-worker", seen)


def signalled(binaries, top):
    """A server state dump, then a pause, an address somebody else takes meanwhile and a resume."""
    seen = []
    for binary in binaries.values():
        name = f"launch-resume-{os.getpid()}"
        (top / "signals.cfg").write_text(PROXY.replace("bind :8000", f"bind abnsz@{name}") +
                                         "backend b\n server s 127.0.0.1:1\n server t 127.0.0.1:1 backup disabled\n")
        process = subprocess.Popen([str(binary), "-db", "-f", "signals.cfg"], cwd=top,
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        with socket.socket(socket.AF_UNIX) as other:
            try:
                for number in (signal.SIGHUP, signal.SIGTTOU, signal.SIGTTIN):
                    time.sleep(0.5)
                    if number == signal.SIGTTIN:
                        other.bind(f"\0{name}")
                        other.listen()
                    process.send_signal(number)
                time.sleep(0.5)
            finally:
                process.kill()
                output = process.communicate()[0]
        output = output.replace(str(binary).encode(), b"HAPROXY")
        seen.append((0, re.sub(rb"\(\d+\)", b"(PID)", output)))
    return ("state-dump-and-resume-refused", seen)


def lowered_limit(binaries, top):
    """A master whose hard descriptor limit has been lowered from outside cannot restore it for its successor."""
    os.chmod(top, 0o755)
    config = os.path.join(top, "lowered.cfg")
    with open(config, "w") as out:
        out.write(f"global\n maxconn 100\ndefaults\n mode http\nfrontend f\n bind 127.0.0.1:{free_port()}\n")
    said = []
    for binary in binaries.values():
        master = subprocess.Popen([*NOBODY, binary, "-W", "-db", "-f", config], stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, start_new_session=True)
        time.sleep(1)
        subprocess.run([*NOBODY, "prlimit", "--pid", str(master.pid), "--nofile=300:300"], timeout=10)
        master.send_signal(signal.SIGUSR2)
        time.sleep(1.2)
        master.send_signal(signal.SIGTERM)
        try:
            output = master.communicate(timeout=5)[0]
        except subprocess.TimeoutExpired:
            os.killpg(master.pid, signal.SIGKILL)
            output = master.communicate()[0]
        lines = [line for line in output.split(b"\n") if b"FD limits" in line]
        said.append((master.returncode, re.sub(rb"\(\d+\)", b"(PID)", b"\n".join(lines))))
    return "master-descriptor-limit-lowered", said


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def paths_of_starts(top):
    """A configuration directory which cannot be listed."""
    closed = top / "closed.d"
    closed.mkdir(mode=0o711)
    return ("config-directory-unlisted", [*NOBODY], ["-c", "-f", str(closed)])


def launch(argv, cwd, environment):
    """(status, output). `execve()` itself, for entries subprocess cannot express."""
    if environment is None:
        done = subprocess.run(argv, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10)
        return done.returncode, done.stdout
    read, write = os.pipe()
    child = os.fork()
    if child == 0:
        os.chdir(cwd)
        os.dup2(write, 1)
        os.dup2(write, 2)
        os.close(read)
        words = (ctypes.c_char_p * (len(argv) + 1))(*[a.encode() for a in argv], None)
        entries = (ctypes.c_char_p * (len(environment) + 1))(*environment, None)
        ctypes.CDLL(None).execve(argv[0].encode(), words, entries)
        os._exit(99)
    os.close(write)
    output = b""
    while chunk := os.read(read, 65536):
        output += chunk
    os.close(read)
    return os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]), output


def hidden(binaries, top):
    """(name, what each side says) for the cases of `HIDDEN`."""
    inside = top / "hidden/in"
    inside.mkdir(parents=True)
    (top / "hidden").chmod(0o700)
    for name, lines, args in HIDDEN:
        (inside / "case.cfg").write_text(f"global\n {lines}\n{PROXY}".replace("@DIR@", str(top)))
        seen = []
        for binary in binaries.values():
            status, output = launch([*NOBODY, str(binary), *args, "-f", "case.cfg"], inside, None)
            output = output.replace(str(binary).encode(), b"HAPROXY")
            seen.append((status, re.sub(rb"\(\d+\)", b"(PID)", output)))
        yield name, seen


def paths(binaries, top):
    """A configuration which cannot be opened or named, and a working directory which is gone."""
    gone, long = top / "gone", top / "long"
    long.mkdir()
    for directory, mode in ((long, "parent"), (top, "config")):
        (directory / ("p" if mode == "parent" else "p.cfg")).write_text(f"global\n default-path {mode}\n{PROXY}")
    (top / "closed.cfg").write_text(PROXY)
    (top / "closed.cfg").chmod(0o000)
    # 4095 bytes, the longest a path can be: with "/.." the directory no longer fits.
    for name, cwd, path, words in (
        ("default-path-parent-long", long, "./" * 2046 + "//p", []),
        ("config-unreadable", top, "closed.cfg", NOBODY),
        ("cwd-removed", gone, str(top / "p.cfg"), []),
    ):
        seen = []
        for binary in binaries.values():
            gone.mkdir(exist_ok=True)
            # The shell stands in a directory which is removed under it.
            leave = ["sh", "-c", 'rmdir "$PWD" && exec "$0" "$@"'] if name == "cwd-removed" else []
            status, output = launch([*words, *leave, str(binary), "-c", "-f", path], cwd, None)
            output = output.replace(str(binary).encode(), b"HAPROXY")
            seen.append((status, re.sub(rb"\(\d+\)", b"(PID)", output)))
        yield name, seen


def report(name, seen):
    """Whether the two differ."""
    same = seen[0] == seen[1]
    # A case both binaries accept without a word compares nothing.
    print(name, "same" if same else "DIFF", f"exit={seen[0][0]}", *[x.decode(errors="replace")[-200:] for x in seen[0][1].split(b"config : ")[1:2]])
    if not same:
        print("--- reference", seen[0][1].decode(errors="replace")[-600:], sep="\n")
        print("--- ours", seen[1][1].decode(errors="replace")[-600:], sep="\n")
    elif os.environ.get("VERBOSE"):
        # What the reference says, for whoever checks what a case reaches.
        print(seen[0][1].decode(errors="replace"))
    return not same


def main():
    # Not below a home or a session directory: nobody has to reach it.
    top = Path(tempfile.mkdtemp(prefix="haproxy-launch."))
    differ = 0
    try:
        top.chmod(0o755)
        (top / "locked").mkdir(mode=0o700)
        binaries = {}
        for side, source in zip(("ref", "ours"), sys.argv[1:3]):
            (top / side).mkdir()
            binaries[side] = top / side / "haproxy"
            shutil.copy(source, binaries[side])
            subprocess.run(["strip", binaries[side]], check=True)
        for name, lines, args, environment, nobody in CASES:
            (top / "case.cfg").write_text(f"global\n {lines}\n{PROXY}".replace("@DIR@", str(top)))
            seen = []
            for side, binary in binaries.items():
                argv = [*(NOBODY if nobody else []), str(binary), *args, "-f", "case.cfg"]
                if environment is not None:
                    argv = [str(binary), *args, "-f", "case.cfg"]
                status, output = launch(argv, top, environment)
                output = output.replace(str(binary).encode(), b"HAPROXY")
                seen.append((status, re.sub(rb"\(\d+\)", b"(PID)", output)))
            differ += report(name, seen)
        name, wrapper, words = paths_of_starts(top)
        seen = []
        for binary in binaries.values():
            status, output = launch([*wrapper, str(binary), *words], top, None)
            seen.append((status, re.sub(rb"\(\d+\)", b"(PID)", output.replace(str(binary).encode(), b"HAPROXY"))))
        differ += report(name, seen)
        for name, seen in [*hidden(binaries, top), *paths(binaries, top), *starts(binaries, top), dangling_entry(binaries, top), reload_with_environment(binaries, top), signalled(binaries, top), lowered_limit(binaries, top), *command_lines(binaries, top)]:
            differ += report(name, seen)
    finally:
        shutil.rmtree(top, ignore_errors=True)
    print(differ, "differ")
    sys.exit(differ != 0)


if __name__ == "__main__":
    main()
