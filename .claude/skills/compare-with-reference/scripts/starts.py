#!/usr/bin/env python3
"""Which settings are valid in the reference and refused by ours at a start?

    python3 -B starts.py <reference binary> <our binary> [word...]

Starts ours with one small configuration for each setting which `-c` of the reference accepts, for half a second, and prints
what it says when it does not run. With words, only settings which contain one of them. Every line it prints is a feature
that somebody has to have in a work item. Add settings to the lists below when a section or keyword is new.
"""
import re
import subprocess
import sys
import tempfile

TIMES = " timeout client 1s\n timeout server 1s\n timeout connect 1s\n"
HEAD = "global\n maxconn 100\ndefaults d\n mode http\n" + TIMES
PORT = 28700

OPTIONS = """
forwardfor; originalto; forwarded; httplog; httpslog; tcplog; dontlognull; log-separate-errors; logasap
socket-stats; splice-auto; clitcpka; tcp-smart-accept; independent-streams; contstats; disable-h2-upgrade
http-restrict-req-hdr-names delete; http-no-delay; h1-case-adjust-bogus-client
"""
ACTIONS = """
use-service prometheus-exporter; sc-inc-gpc0(0); sc-set-gpt0(0) 1; set-nice 1; set-tos 1; set-mark 1
set-fc-tos 1; set-bc-tos 1; set-src src; set-dst dst; normalize-uri path-merge-slashes; wait-for-handshake
tarpit; silent-drop; reject; pause 1; set-retries 3; do-log; replace-path a b; set-log-level err
"""
GLOBAL = """
set-var proc.a int(1); set-var-fmt proc.a x; setenv A b; insecure-fork-wanted; node x; description y
log 127.0.0.1:9 local0; spread-checks 3; busy-polling; localpeer x; crt-base /tmp; h1-case-adjust a A
anonkey 3; stats timeout 3s; stats maxconn 3; ssl-load-extra-files none; default-path origin /tmp
tune.bufsize 20000; close-spread-time 1s; grace 1s; cluster-secret x; external-check; tune.stick-counters 4
fd-hard-limit 1000; thread-groups 1; dns-accept-family auto; httpclient.retries 3; ocsp-update.mode off
shm-stats-file /x
"""
PROXY = """
email-alert mailers m; fullconn 3; hash-type consistent; http-error status 400; log-tag x
max-keep-alive-queue 3; monitor-net 1.1.1.1; monitor-uri /x; rate-limit sessions 3; retry-on none
stats uri /; stick on src; tcp-check connect; timeout tarpit 1s; unique-id-header X; http-send-name-header X
option tcp-check; option httpchk; option checkcache; option srvtcpka; filter trace; cookie x insert
source 127.0.0.1; balance leastconn; use-server s if TRUE; force-persist if TRUE
"""
SERVER = """
check; backup; disabled; weight 3; maxconn 3; minconn 1 maxconn 3; send-proxy; proto h2; ws h1
agent-check agent-port 3; tfo; tcp-ut 1s; init-addr none; log-proto octet-count; redir /x; observe layer4
rise 3; id 7; cookie a; pool-low-conn 3; tcp-md5sig x; cc cubic; hash-key id; guid x; slowstart 1s
log-bufsize 9; ssl verify none; socks4 127.0.0.1:1; source 127.0.0.2
"""
BIND = """
tfo; transparent; interface lo; mss 1000; backlog 3; nice 3; name x; id 3; maxconn 3; defer-accept
tcp-ut 1s; thread 1; proto h1; proto h2; shards 2; level admin; idle-ping 3s; label x; cc cubic; tcp-ss 1
tcp-md5sig x
"""


def items(text):
    return [i.strip() for i in text.replace("\n", ";").split(";") if i.strip()]


def cases():
    bind = f" bind 127.0.0.1:{PORT}"
    for o in items(OPTIONS):
        yield "option " + o, f"{HEAD}frontend f\n{bind}\n option {o}\n"
    for a in items(ACTIONS):
        yield "http-request " + a, f"{HEAD}frontend f\n{bind}\n http-request {a}\n"
    for g in items(GLOBAL):
        yield "global " + g, f"global\n {g}\ndefaults d\n mode http\n{TIMES}frontend f\n{bind}\n"
    for p in items(PROXY):
        yield p, f"{HEAD}listen f\n{bind}\n {p}\n server s 127.0.0.1:1\n"
    for s in items(SERVER):
        yield "server " + s, f"{HEAD}listen f\n{bind}\n server s 127.0.0.1:1 {s}\n"
    for b in items(BIND):
        yield "bind " + b, f"{HEAD}frontend f\n{bind} {b}\n"


def main():
    reference, ours, words = sys.argv[1], sys.argv[2], sys.argv[3:]
    tried = refused = 0
    with tempfile.NamedTemporaryFile("w+", suffix=".cfg") as file:
        for name, text in cases():
            if words and not any(w in name for w in words):
                continue
            file.seek(0)
            file.truncate()
            file.write(text)
            file.flush()
            if subprocess.run([reference, "-c", "-f", file.name], capture_output=True).returncode:
                continue
            tried += 1
            try:
                said = subprocess.run([ours, "-f", file.name], capture_output=True, text=True, timeout=0.5).stderr
            except subprocess.TimeoutExpired:
                continue
            refused += 1
            lines = re.findall(r"[^\n]*(?:not served|unknown|ALERT)[^\n]*", said) or [said[-80:]]
            print(f"{name}: {lines[0].split('.cfg:')[-1][:110]}")
    print(f"{refused} of {tried} settings refused")


main()
