# Bad trailers behind a body, all in one write and apart: what the server gets.
from h2frames import *

ACKS = settings(ack=True)
P = headers(1, method="POST", es=False)
CASES = []
for name, fields in (("length", field("content-length", "3")), ("te", field("transfer-encoding", "chunked")),
                     ("upper", field("X", "1")), ("space", field("a b", "1"))):
    for how, steps in (("at-once", [P + data(1, b"hello") + headers(1, fields)]),
                       ("apart", [P, data(1, b"hello"), 0.3, headers(1, fields)])):
        CASES.append(dict(name=name + "-" + how, client=[("wait", 0.15), ACKS] + steps + [("wait", 0.5)],
                          serve=[REQ, 1.0]))
