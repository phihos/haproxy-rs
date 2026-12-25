# Soft stop (SIGUSR1) with HTTP/2 connections idle, busy and uploading, and
# the two keep-alive timers.
from h2frames import *

exec(open(__file__.replace("_stop", "")).read().split("CASES = [")[0])

TIMED = CONFIG.replace("    timeout client 1s\n", "    timeout client 3s\n    timeout http-request 1s\n    timeout http-keep-alive 2s\n")
HI = [("wait", 0.15), ACKS]
SLOW = [REQ, 0.7, RESP, REQ, RESP]
CASES = [
    c("idle", HI + ["USR1", ("wait", 2.0)], after=0.3),
    c("after-request", HI + [GET, W, "USR1", ("wait", 2.0)], [REQ, RESP], after=0.3),
    c("busy", HI + [GET, 0.2, "USR1", ("wait", 2.0)], SLOW, after=0.3),
    c("busy-then-new", HI + [GET, 0.2, "USR1", 0.2, headers(3), ("wait", 2.0)], SLOW, after=0.3),
    c("uploading", HI + [POST, 0.2, "USR1", 0.2, data(1, b"x", es=True), ("wait", 2.0)], SLOW, after=0.3),
    c("idle-then-ping", HI + ["USR1", ("wait", 0.3), ping(), ("wait", 2.0)], after=0.3),
    c("ka-timer", HI + [GET, ("wait", 2.5)], [REQ, RESP], listen=TIMED),
    c("request-timer", HI + [("wait", 1.5)], listen=TIMED),
    c("ping-does-not-renew", HI + [GET, W, 0.5, ping(), 0.5, ping(), 0.5, ping(), ("wait", 1.0)], [REQ, RESP], listen=TIMED),
    c("half-header", HI + [frame(HEADERS, ES, 1, block()[:5]), ("wait", 1.5)], listen=TIMED),
]

# close-spread-time: with "infinite" the client is left to close; a window so
# short that every draw falls in it closes as without one.
for name, value in (("spread-infinite", "infinite"), ("spread-short", "1ms")):
    spread = TIMED.replace("    nbthread 1\n", "    nbthread 1\n    close-spread-time %s\n" % value)
    CASES += [
        c(name + "-idle", HI + ["USR1", ("wait", 1.5)], listen=spread, after=2.0),
        c(name + "-busy", HI + [GET, 0.2, "USR1", ("wait", 1.5)], SLOW, listen=spread, after=2.0),
    ]
