# Interim responses with every kind of length field before the final one, and
# 204 and 304 which declare a length (h2backend.py). A refused interim response
# with another HEADERS right behind it ends the request by `timeout server`, so
# cases which hang on how the frames are read can differ now and then.
from h2backend import *

HEAD = b"HEAD / HTTP/1.1\r\nHost: a\r\n\r\n"


def c(name, serve, **kw):
    return {"name": name, "serve": serve, **kw}


def cl(*values):
    return [("content-length", v) for v in values]


INTERIM = {
    "none": [],
    "cl0": cl("0"),
    "cl5": cl("5"),
    "cl2": cl("2"),
    "cl-twice": cl("0", "0"),
    "cl-differ": cl("0", "1"),
    "cl-junk": cl("abc"),
    "te": [("transfer-encoding", "chunked")],
}
FINAL = {
    "cl2": [both(r(200, cl("2")), d())],
    "nocl": [both(r(200), d())],
    "cl0-es": [r(200, cl("0"), es=True)],
    "cl4-short": [both(r(200, cl("4")), d())],
    "cl1-long": [both(r(200, cl("1")), d())],
    "es": [r(200, es=True)],
    "trailers": [r(200), 0.1, d(es=False), 0.1, trailers()],
}

CASES = []
for i, fields in INTERIM.items():
    for f, rest in FINAL.items():
        for status in (100, 103):
            if status == 100 and (i, f) not in [("cl0", "cl2"), ("cl5", "nocl"), ("cl2", "cl2")]:
                continue
            CASES.append(c(f"{status}-{i}-{f}", [[REQ, r(status, fields), *rest]]))
    CASES.append(c(f"two-103-{i}-cl2", [[REQ, r(103, fields), r(103, cl("0")), *FINAL["cl2"]]]))
    CASES.append(c(f"head-103-{i}", [[REQ, r(103, fields), r(200, cl("7"), es=True)]], clients=[[HEAD]]))
for status in (204, 304):
    for v in ("0", "4"):
        CASES.append(c(f"{status}-cl{v}-es", [[REQ, r(status, cl(v), es=True)]]))
        CASES.append(c(f"{status}-cl{v}-data", [[REQ, both(r(status, cl(v)), d())]]))
        CASES.append(c(f"{status}-cl{v}-empty-data", [[REQ, r(status, cl(v)), d(b"")]]))
CASES.append(c("h2-client-103-cl0", [[REQ, r(103, cl("0")), *FINAL["cl2"]]], h2=True,
               clients=[[PREFACE + settings(), ("wait", 0.2), settings(ack=True), headers(1)]]))
