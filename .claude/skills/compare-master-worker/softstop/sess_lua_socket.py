# `show sess` lists a script's socket, `shutdown session` ends it
import re
import time


def ask(command):
    s = connect_cli()
    s.sendall(command.encode() + b"\n")
    got = b""
    while True:
        more = s.recv(4000)
        if not more:
            break
        got += more
    s.close()
    return got.decode()


line = ask("show sess").splitlines()[0]
identity = line.split(":")[0]
print(re.sub(r"0x\w+: (proto=\S+) .*(scf=\[8,).*(scb=\[8,).*", r"\1 \2 \3", line))
full = ask("show sess " + identity)
print([re.sub(r" addr=\S+", " addr=A", line) for line in full.splitlines() if re.match("  (frontend|backend|server)=", line)])
print(repr(ask("shutdown session " + identity)))
time.sleep(0.3)
print([line for line in ask("show info").splitlines() if line.startswith(("Jobs", "CurrStreams"))])
