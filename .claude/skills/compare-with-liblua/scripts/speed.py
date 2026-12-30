"""speed.py LUA_RUN[,LUA_RUN..] script.lua..: CPU time of whole scripts in liblua with a count hook (hooked.py)
and in one or more builds of `lua-run`, taken in turns, the least of N runs (environment, default 5), less that
of an empty script. Prints the milliseconds and each build's factor over liblua."""
import os, resource, subprocess, sys, tempfile

HOOKED = os.path.join(os.path.dirname(os.path.abspath(__file__)), "hooked.py")


def cpu(command):
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    run = subprocess.run(command, capture_output=True, timeout=120)
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    if run.returncode != 0:
        sys.exit(f"{command}: {run.returncode} {run.stdout[-500:]} {run.stderr[-500:]}")
    return (after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime) * 1000


def main():
    builds = sys.argv[1].split(",")
    runs = int(os.environ.get("N", "5"))
    commands = [["python3", "-I", HOOKED]] + [[build] for build in builds]
    with tempfile.NamedTemporaryFile(suffix=".lua") as empty:
        base = [min(cpu(c + [empty.name]) for _ in range(runs)) for c in commands]
    print(f"{'script':12}  liblua  " + "  ".join(f"{os.path.basename(b):>13}" for b in builds))
    for script in sys.argv[2:]:
        times = [[] for _ in commands]
        for _ in range(runs):
            for taken, command in zip(times, commands):
                taken.append(cpu(command + [script]))
        least = [min(t) - b for t, b in zip(times, base)]
        name = os.path.basename(script).removesuffix(".lua")
        print(f"{name:12}  {least[0]:6.0f}  " + "  ".join(f"{t:6.0f} {t / least[0]:6.2f}" for t in least[1:]))


if __name__ == "__main__":
    main()
