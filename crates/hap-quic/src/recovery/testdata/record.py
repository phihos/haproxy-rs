#!/usr/bin/env python3
"""Sequences of operations on one QUIC path, answered by C's own functions.

    record.py HARNESS OUT [--seed N] [--cases N] [--ops N]

HARNESS is a program linked with the reference's objects (see the skill
compare-with-c-internals) which includes quic_cc_cubic.c, quic_cc_newreno.c,
quic_cc_bbr.c, quic_tx.c (for qc_send_ppkts()) and quic_rx.c (for
qc_parse_pkt_frms()) each in a translation unit of their own, and wraps
ha_random64 (so that BBR's choices are those of the test), qc_snd_buf and the
task wakeups. It keeps one quic_conn, reads an operation per line and writes
the state after it, then a line ".". OUT gets operation, state, ".", where
lines of the state which did not change are left out; replay it
with `HAP_QUIC_RECOVERY=OUT cargo test -p hap-quic the_answers_of_c`.

The operations (all but N begin with now_ms now_ns):
  N back algorithm ipv4 max_window initial_rtt reorder_ratio cubic_min_losses
    hystart tx_mem_max max_frame_loss pacing now_ms now_ns       a new path
  F validated amplification state(0..2) max_ack_delay
  S count (space len flags(1 eliciting, 2 padded) n (id losses)*n)*count
  A space ranges delay_field (low high)*ranges, highest first
  T may_send initial_keys handshake_keys     the timer expires
  D space                                    discard
  P space datagrams may_send(-1)             qc_prep_fast_retrans()
  H may_send(-1)                             qc_prep_hdshk_fast_retrans()
  C loop_us datagrams                        pacing: reload, send
"""

import argparse
import random
import subprocess


class Path:
    """Sends, loses and acknowledges packets so that the states are reached."""

    def __init__(self, r, proc, out):
        self.r, self.proc, self.out = r, proc, out

    def ask(self, line):
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()
        answer = []
        while True:
            got = self.proc.stdout.readline()
            if not got:
                raise SystemExit("the harness died at: " + line)
            got = got.rstrip("\n")
            if got == ".":
                break
            answer.append(got)
        # A line of the state which is as it was is left out.
        if line.startswith("N "):
            self.last = {}
        kept = []
        for a in answer:
            key = a.split(None, 1)[0]
            if key in ("lost", "pick", "pace", "probe", "ackerr"):
                kept.append(a)
            elif self.last.get(key) != a:
                self.last[key] = a
                kept.append(a)
        self.out.write(line + "\n" + "".join(a + "\n" for a in kept) + ".\n")
        return answer

    def state(self, answer):
        spaces = {}
        for a in answer:
            if a[:1] == "s" and a[1:2].isdigit():
                head, pns = a.split(":")
                f = head.split()
                spaces[int(a[1])] = ([int(p) for p in pns.split()], int(f[6]))
            elif a.startswith("path "):
                f = a.split()
                self.cwnd, self.in_flight = int(f[1]), int(f[4])
            elif a.startswith("loss "):
                t = a.split()[9]
                self.woken = t == "now"
                self.timer = 0 if self.woken else int(t)
        self.spaces = spaces

    def bulk(self, rounds):
        """A transfer in the application space: a window of packets out, ACKs
        which follow them in order, a round trip time which drifts and a loss
        now and then. It reaches HyStart++ and the later states of BBR."""
        r = self.r
        algo = r.choice([1, 2])
        self.now, self.ns, self.woken, self.timer, self.ids = 1000, 10**9, False, 0, 0
        window = r.choice([30000, 491520, 4 * 2**20])
        self.state(self.ask(
            f"N {r.randrange(2)} {algo} 1 {window} {r.choice([20, 333])} 50 {r.choice([0, 3])} 1 0 1000 1 "
            f"{self.now} {self.ns}"))
        self.head("F", "1 0 2 25")
        self.head("D", "0")
        self.head("D", "1")
        rtt = r.choice([10, 50, 200])
        loss = r.choice([0, 0, 0.001, 0.02, 0.1])
        drift = r.random() < 0.6
        sent = []
        acked_up_to = 0
        for _ in range(rounds):
            burst = r.choice([1, 4, 10, 20, 0])
            if not burst:
                # as much as the window takes, which only pacing notices
                burst = min(max((self.cwnd - self.in_flight) // 1252 + 1, 1), 60)
            for _ in range(burst):
                pn = self.spaces[2][1]
                self.ids += 1
                self.head("S", f"1 2 {r.choice([1252, 1252, 600])} 1 1 {self.ids} 0")
                sent.append((self.now, pn))
                self.ns += r.randrange(1000, 200000)
            if r.random() < 0.3:
                self.head("C", f"{r.choice([0, 1000])} {r.choice([0, 1, 100])}")
            if drift:
                rtt = max(1, rtt + r.choice([-3, -1, 0, 0, 0, 1, 3, 8]))
            if drift and r.random() < 0.02:
                rtt = r.choice([5, 50, 300])
            # acknowledge what is a round trip old, a packet or a few at a time
            self.now = max(self.now + 1, sent[0][0] + rtt) if sent else self.now + rtt
            self.ns = max(self.ns + 1000, self.now * 10**6)
            keep = r.choice([0, 12, 24, 40])
            while len(sent) > keep and sent[0][0] + rtt <= self.now:
                step = r.choice([1, 1, 2, 5])
                group, sent = sent[:step], sent[step:]
                low, high = group[0][1], group[-1][1]
                if r.random() < loss:
                    continue
                ans = self.head("A", f"2 1 {r.choice([0, 100, 3000])} {low} {high}")
                acked_up_to = high
                if any(a.startswith("ackerr") for a in ans):
                    return
                self.ns += r.randrange(1000, 100000)
            if self.woken:
                ans = self.head("T", "5000 0 0")
                if any(a.endswith("close 1") for a in ans):
                    return
            if r.random() < 0.01:
                # an idle time, which ProbeRTT waits for
                self.now += r.choice([300, 5100, 11000])
                self.ns = self.now * 10**6

    def case(self, ops):
        r = self.r
        back = r.randrange(2)
        algo = r.choice([0, 1, 1, 2, 2, 2, 3])
        start = r.choice([1000, 1000, 2**31 - 3000, 2**32 - 3000, r.randrange(1, 2**32)])
        self.now = start
        self.ns = r.choice([10**9, r.randrange(1, 10**15)])
        self.loss_rate = r.choice([0, 0.02, 0.1, 0.4])
        self.rtt = r.choice([1, 5, 30, 100, 600])
        self.steady = r.random() < 0.5
        window = r.choice([10240, 30000, 491520, 4 * 2**20, 2**30])
        mem = r.choice([0, 0, 0, 20000, 10**6])
        self.ids = 0
        self.handshake = r.random() < 0.4
        ans = self.ask(
            f"N {back} {algo} {r.randrange(2)} {window} {r.choice([1, 20, 333, 1000])} "
            f"{r.choice([0, 50, 50, 100, 300])} {r.choice([0, 0, 1, 5])} {r.randrange(2)} {mem} "
            f"{r.choice([2, 10, 1000, 1000])} 1 {self.now} {self.ns}"
        )
        self.state(ans)
        if not self.handshake:
            self.head("F", "1 0 2 %d" % r.choice([0, 25, 100]))
            self.head("D", "0")
            self.head("D", "1")
        self.back = back
        self.dead = [not self.handshake, not self.handshake, False]
        for _ in range(ops):
            if not self.step():
                break

    def tick(self):
        r = self.r
        if self.steady:
            d = r.choice([0, 0, 1, 1, 2, max(self.rtt // 8, 1)])
        else:
            d = r.choice([0, 0, 1, 2, 7, self.rtt, self.rtt, 3 * self.rtt, 200, 1100, 5200, 11000])
        self.now = (self.now + d) % 2**32 or 1
        self.ns += d * 10**6 + r.randrange(1000, 900000)

    def head(self, op, rest):
        ans = self.ask(f"{op} {self.now} {self.ns} {rest}")
        self.state(ans)
        return ans

    def timeout(self):
        r = self.r
        ans = self.head("T", f"{r.choice([0, 100, 1200, 5000])} {r.randrange(2)} {r.randrange(2)}")
        return not any(a.endswith("close 1") for a in ans)

    def space(self):
        live = [s for s in range(3) if not self.dead[s]]
        return self.r.choice(live)

    def packet(self, s):
        r = self.r
        n = r.choice([0, 1, 1, 1, 2])
        flags = 1 if r.random() < 0.85 else r.choice([0, 2])
        if not flags & 1:
            n = 0
        length = r.choice([1252, 1252, 1200, 40, r.randrange(30, 1253)])
        frames = []
        for _ in range(n):
            self.ids += 1
            frames.append(f"{self.ids} {r.choice([0, 0, 0, 1])}")
        return f"{s} {length} {flags} {n} {' '.join(frames)}".strip()

    def send(self):
        r = self.r
        if not self.dead[0] and not self.dead[1] and r.random() < 0.3:
            self.head("S", f"2 {self.packet(0)} {self.packet(1)}")
            self.sent_handshake()
        else:
            s = self.space()
            self.head("S", f"1 {self.packet(s)}")
            if s == 1:
                self.sent_handshake()

    def sent_handshake(self):
        if self.back:
            self.dead[0] = True

    def ack(self):
        r = self.r
        s = self.space()
        pns, next_pn = self.spaces[s]
        if not pns:
            return self.send()
        if r.random() < 0.005:
            top = next_pn + r.randrange(3)
        else:
            # mostly the newest or one a little older
            top = pns[-1] if r.random() < 0.6 else r.choice(pns)
            if r.random() < 0.1:
                top = r.randrange(next_pn)
        ranges = []
        high = top
        while high >= 0 and len(ranges) < r.choice([1, 2, 3, 8]):
            low = high
            while low > 0 and r.random() > self.loss_rate and r.random() < 0.9:
                low -= 1
            ranges.append((low, high))
            high = low - 2 - (r.randrange(3) if r.random() < 0.3 else 0)
        delay = r.choice([0, 0, 10, 1000, 5000, 125000])
        text = " ".join(f"{a} {b}" for a, b in ranges)
        ans = self.head("A", f"{s} {len(ranges)} {delay} {text}")
        return not any(a.startswith("ackerr") for a in ans)

    def step(self):
        r = self.r
        if self.woken:
            return self.timeout()
        self.tick()
        k = r.random()
        if k < 0.42:
            for _ in range(r.choice([1, 1, 2, 5, 12])):
                self.send()
                if self.steady:
                    self.ns += r.randrange(1000, 100000)
        elif k < 0.75:
            return self.ack() is not False
        elif k < 0.84:
            if not self.timer:
                return True
            if (self.timer - self.now) % 2**32 < 2**31:
                self.ns += ((self.timer - self.now) % 2**32) * 10**6
                self.now = self.timer
            return self.timeout()
        elif k < 0.90:
            self.head("C", f"{r.choice([0, 100, 999, 1000, 5000, 80000])} {r.choice([0, 0, 1, 2, 100, 100])}")
        elif k < 0.93 and self.handshake:
            self.head("F", f"{r.randrange(2)} {r.randrange(2)} {r.randrange(3)} {r.choice([0, 25, 100])}")
        elif k < 0.945 and self.handshake:
            s = r.choice([0, 1])
            if not self.dead[s]:
                self.head("D", str(s))
                self.dead[s] = True
        elif k < 0.97:
            s = 1 if not self.dead[1] and r.random() < 0.5 else 2
            may = r.choice([-1, -1, 0, 50, 1204, 1256, 5000])
            self.head("P", f"{s} {r.choice([1, 2]) if s == 2 else 1} {may}")
        elif self.handshake and not self.dead[0] and not self.dead[1]:
            self.head("H", str(r.choice([-1, -1, 0, 100, 1199, 1200, 2000, 5000])))
        return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("harness")
    ap.add_argument("out")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--cases", type=int, default=100)
    ap.add_argument("--ops", type=int, default=100)
    args = ap.parse_args()
    r = random.Random(args.seed)
    proc = subprocess.Popen([args.harness], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    with open(args.out, "w") as out:
        path = Path(r, proc, out)
        for i in range(args.cases):
            if i % 10 == 9:
                path.bulk(args.ops // 2)
            else:
                path.case(args.ops)
    proc.stdin.close()
    proc.wait()


if __name__ == "__main__":
    main()
