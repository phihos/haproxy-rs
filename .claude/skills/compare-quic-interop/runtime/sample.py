#!/usr/bin/env python3
# Sampling profiler without perf: perf_event_open (cpu-clock) per thread.
# usage: sample.py PID SECONDS [TOP]   -> self time, kernel time per system call, per object
# STACKS=1: also inclusive time and who calls into libc (build with RUSTFLAGS="-C force-frame-pointers=yes").
# FAULTS=1: sample page faults instead of time.
import ctypes, os, struct, sys, mmap, time, select, subprocess, bisect, collections
libc = ctypes.CDLL(None, use_errno=True)
PAGES = 128
def open_ev(tid):
    # type SOFTWARE, config CPU_CLOCK, period 250us, sample IP|CALLCHAIN
    fault = os.environ.get('FAULTS')
    attr = struct.pack('IIQQQQQII', 1, 112, 2 if fault else 0, 1 if fault else 250000, 1 | 0x20, 0, 0, 1, 0).ljust(112, b'\0')
    fd = libc.syscall(298, ctypes.create_string_buffer(attr), tid, -1, -1, 0)
    if fd < 0: raise OSError(ctypes.get_errno(), "perf_event_open")
    return fd, mmap.mmap(fd, (PAGES + 1) * 4096)
def drain(m, out):
    head = struct.unpack_from('Q', m, 1024)[0]; tail = struct.unpack_from('Q', m, 1032)[0]
    size = PAGES * 4096
    def read(at, n):
        at %= size
        d = m[4096 + at:4096 + min(at + n, size)]
        return d + m[4096:4096 + n - len(d)] if len(d) < n else d
    while tail < head:
        typ, misc, n = struct.unpack('IHH', read(tail, 8))
        if n == 0: break
        if typ == 9:
            body = read(tail + 8, n - 8)
            ip, nr = struct.unpack_from('QQ', body, 0)
            out.append((ip, struct.unpack_from('%dQ' % nr, body, 16)))
        tail += n
    struct.pack_into('Q', m, 1032, tail)
class Syms:
    def __init__(self, pid):
        self.maps = []
        for l in open(f"/proc/{pid}/maps"):
            f = l.split()
            if 'x' in f[1] and len(f) > 5:
                a, b = (int(x, 16) for x in f[0].split('-'))
                self.maps.append((a, b, int(f[2], 16), f[5]))
        self.tables = {}
        k = [l.split()[:3] for l in open('/proc/kallsyms')]
        k = sorted((int(a, 16), n) for a, t, n in k if t in 'tTwW')
        self.kaddr = [a for a, _ in k]; self.kname = [n for _, n in k]
    def table(self, path):
        if path not in self.tables:
            syms = []
            for extra in ([], ['-D']):
                p = subprocess.run(['nm', '-nC', '--defined-only'] + extra + [path], capture_output=True, text=True)
                for l in p.stdout.splitlines():
                    f = l.split(' ', 2)
                    if len(f) == 3 and f[1] in 'tTwWiu': syms.append((int(f[0], 16), f[2]))
                if len(syms) > 100: break
            if os.path.basename(path).startswith('libc'):
                # glibc's string routines are chosen at load time and have no symbol of their own
                me = ctypes.CDLL(None)
                base = min(int(l.split('-')[0], 16) for l in open('/proc/self/maps') if 'libc.so' in l)
                for f in ('memcpy', 'memmove', 'memset', 'memcmp', 'bcmp', 'memchr', 'strlen'):
                    syms.append((ctypes.cast(getattr(me, f), ctypes.c_void_p).value - base, f + '*'))
            syms.sort()
            # PT_LOAD: file offset -> virtual address
            segs = []
            p = subprocess.run(['readelf', '-lW', path], capture_output=True, text=True)
            for l in p.stdout.splitlines():
                f = l.split()
                if f and f[0] == 'LOAD': segs.append((int(f[1], 16), int(f[2], 16), int(f[4], 16)))
            self.tables[path] = ([a for a, _ in syms], [n for _, n in syms], segs)
        return self.tables[path]
    def name(self, ip):
        if ip > 0xffff800000000000:
            i = bisect.bisect(self.kaddr, ip) - 1
            return 'kernel', self.kname[i] if i >= 0 else '?'
        for a, b, off, path in self.maps:
            if a <= ip < b:
                base = os.path.basename(path)
                if not os.path.exists(path): return base, base
                addr, names, segs = self.table(path)
                fo = ip - a + off
                va = next((v + fo - o for o, v, sz in segs if o <= fo < o + sz), fo)
                i = bisect.bisect(addr, va) - 1
                return base, names[i] if i >= 0 else '?'
        return '?', '?'
def main():
    pid = int(sys.argv[1]); secs = float(sys.argv[2]); top = int(sys.argv[3]) if len(sys.argv) > 3 else 30
    evs = [open_ev(int(t)) for t in os.listdir(f"/proc/{pid}/task")]
    syms = Syms(pid); samples = []
    end = time.time() + secs
    while time.time() < end:
        time.sleep(0.05)
        for _, m in evs: drain(m, samples)
    total = len(samples) or 1
    self_t = collections.Counter(); calls = collections.Counter(); obj = collections.Counter()
    for ip, chain in samples:
        o, n = syms.name(ip)
        obj[o] += 1; self_t[(o, n)] += 1
        entry = None
        for c in chain:
            if 0xffff800000000000 < c < 0xfffffffffffff000:
                nm = syms.name(c)[1]
                if nm.startswith('__x64_sys_') or nm.startswith('asm_'): entry = nm
        if o == 'kernel':
            if not entry:
                ks = [syms.name(c)[1] for c in chain if 0xffff800000000000 < c < 0xfffffffffffff000]
                entry = '<' .join(ks[-4:]) or 'other'
            calls[entry] += 1
    print("samples", total, "cpu %.2fs" % (total * 250e-6))
    for k, v in obj.most_common(6): print("  %5.1f%% %s" % (100 * v / total, k))
    print("kernel time by entry:")
    for k, v in calls.most_common(12): print("  %5.1f%% %s" % (100 * v / total, k))
    if os.environ.get('STACKS'):
        incl = collections.Counter(); sites = collections.Counter()
        for ip, chain in samples:
            names = []
            for c in chain:
                if c >= 0xffff800000000000: continue
                o, n = syms.name(c)
                if o not in ('?',): names.append(n[:110])
            for n in set(names): incl[n] += 1
            o, n = syms.name(ip)
            if o == 'libc.so.6' or n.startswith('__x64') :
                ours = [x for x in names[1:] if 'hap_' in x][:2]
                sites[(n[:20], ' < '.join(ours))] += 1
        print("inclusive:")
        for n, v in incl.most_common(70):
            if 'hap_' in n or 'tokio' not in n: print("  %5.1f%% %s" % (100*v/total, n))
        print("libc leaves by caller:")
        for (l, c), v in sites.most_common(45): print("  %5.1f%% %s <- %s" % (100*v/total, l, c))
    print("self:")
    for (o, n), v in self_t.most_common(top): print("  %5.1f%% %s:%s" % (100 * v / total, o[:8], n[:150]))
main()
