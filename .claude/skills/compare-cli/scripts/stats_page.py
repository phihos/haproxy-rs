"""Fetches the statistics page from the reference and from ours and diffs the two, one tag a line.

    python3 -I stats_page.py <reference haproxy> <our haproxy> <config> [-r SCRIPT] [PATH...]

The configuration binds `127.0.0.1:$PORT` (and `$FE`, `$TCP` if it needs more): each process gets its own. SCRIPT is run
once for each process before the fetches, with PORT, FE, TCP and SOCK (the admin socket, if the configuration says
`stats socket $SOCK level admin`) in its environment: the traffic and the server states to look at. PATHs default to
`/stats`; they may carry curl options, such as "-u a:b /stats;csv". What depends on the moment is masked; the rates and
connection counts of requests still under way differ now and then, run again before reading much into them.
"""
import os
import re
import subprocess
import sys
import tempfile
import time

MASKS = [
    (rb"pid \d+", b"pid N"), (rb"<b>pid = </b> \d+", b"<b>pid = </b> N"),
    (rb"worker-id = </b> [0-9a-f-]+", b"worker-id = </b> W"), (rb"uptime = </b> [^;]*;", b"uptime = </b> U;"),
    (rb"Running tasks: [^<]*", b"Running tasks: T"), (rb"bit rate = [0-9.]+ .bps", b"bit rate = B"),
    (rb"\d+[dhms](\d+[hms])? (UP|DOWN|OPEN|MAINT|NOLB|DRAIN)", rb"D \2"), (rb"<td>\d+[dhms](\d+[hms])?</td>", rb"<td>D</td>"),
    (rb" in \d+ms", b" in Xms"), (rb"\r\ndate: [^\r]*", b""),
]


def masked(page):
    for pattern, text in MASKS:
        page = re.sub(pattern, text, page)
    return page.replace(b"><", b">\n<")


def main():
    args = sys.argv[1:]
    script = None
    if "-r" in args:
        at = args.index("-r")
        script = os.path.abspath(args[at + 1])
        del args[at:at + 2]
    binaries, config, paths = args[:2], os.path.abspath(args[2]), args[3:] or ["/stats"]
    work = tempfile.mkdtemp(prefix="stats-page-")
    processes, environments = [], []
    for number, binary in enumerate(binaries):
        env = dict(os.environ, PORT=str(18001 + number), FE=str(18011 + number), TCP=str(18021 + number),
                   SOCK=f"{work}/sock{number}")
        log = open(f"{work}/log{number}", "wb")
        processes.append(subprocess.Popen([os.path.abspath(binary), "-f", config], env=env, stdout=log, stderr=log))
        environments.append(env)
    try:
        time.sleep(0.5)
        for number, process in enumerate(processes):
            if process.poll() is not None:
                sys.exit(open(f"{work}/log{number}").read())
        if script:
            for env in environments:
                subprocess.run(["sh", script], env=env, check=True, stdout=subprocess.DEVNULL)
        for path in paths:
            *options, path = path.split(" ")
            pages = []
            for env in environments:
                url = f"http://127.0.0.1:{env['PORT']}{path}"
                pages.append(masked(subprocess.run(["curl", "-s", "-i", "-m", "10", *options, url],
                                                   capture_output=True).stdout))
            if pages[0] == pages[1]:
                print("same" if pages[0] else "NO ANSWER from either (does the configuration bind 127.0.0.1:$PORT?)", path, len(pages[0]), "bytes")
                continue
            print("DIFF", path)
            for number, page in enumerate(pages):
                open(f"{work}/page{number}", "wb").write(page)
            print(subprocess.run(["diff", f"{work}/page0", f"{work}/page1"], capture_output=True).stdout.decode(
                errors="replace")[:3000])
    finally:
        for process in processes:
            process.kill()


main()
