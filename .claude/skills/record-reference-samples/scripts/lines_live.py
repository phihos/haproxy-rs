#!/usr/bin/env python3
"""lines_live.py REF OURS SEED COUNT: the random log formats of record.py's `--lines`, each logged by two running
proxies, the reference first, then ours on the same ports, and the lines compared byte for byte. Unlike the replay of
`tests/reference.rs` this covers what the runtime gives the format and the header around it. 3000 formats: 3 min."""
import sys, os, random, tempfile, importlib.util, concurrent.futures
sys.dont_write_bytecode = True
RECORD = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../../../crates/hap-sample/tests/data/record.py")
spec = importlib.util.spec_from_file_location("record", RECORD)
record = importlib.util.module_from_spec(spec); spec.loader.exec_module(record)
ref_bin, ours_bin, seed, count = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
random.seed(seed)
cases = record.line_cases(count)
with tempfile.TemporaryDirectory() as work, tempfile.TemporaryDirectory() as work2:
    ref = record.Reference(ref_bin, work)
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        ok = list(pool.map(lambda c: ref.refusal(c[0], [' log-format ' + record.quote(c[1])]) == 'OK', enumerate(cases)))
    cases = [c for c, fine in zip(cases, ok) if fine]
    bases = [23000 + (seed % 900)] * 2
    out = []
    for n, (binary, d) in enumerate(((ref_bin, work), (ours_bin, work2))):
        side = record.Reference(binary, d)
        record.free_range = lambda count, n=n: bases[n]
        out.append(record.record_lines(side, cases))
    differ = 0
    for a, b in zip(*out):
        # case, frontend, port, request id, sent, host, line
        x, y = bytes.fromhex(a[6]), bytes.fromhex(b[6])
        if x != y:
            differ += 1
            if differ <= 6:
                print("DIFF", a[0][:200], "\n  ref ", x[:300], "\n  ours", y[:300])
    print("seed", seed, "cases", len(out[0]), "differ", differ)
