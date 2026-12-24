"""Turn a serial log of the measurement firmware into result tables.
Usage: python3 hardware/parse_log.py <log file> [--selftest]
Lines may carry any prefix (for example the time stamp and node name of the IoT-LAB serial aggregator)."""
import csv, os, re, statistics as st, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config
from qpki import model as M

EXPECT = {"encaps512": 100, "encaps768": 100, "encaps1024": 100, "verify65": 100, "sign65": 1000, "sequence768": 100}
REF = {"encaps512": "kem:ML-KEM-512:encaps", "encaps768": "kem:ML-KEM-768:encaps", "encaps1024": "kem:ML-KEM-1024:encaps",
       "verify65": "dsa:ML-DSA-65:verify", "sign65": "dsa:ML-DSA-65:sign"}


def main(path, selftest=False):
    txt = open(path, errors="replace").read()
    heads = re.findall(r"QPKI-BENCH,v1,platform=([\w-]+),clock_hz=(\d+)", txt)
    if len(heads) != 1:
        sys.exit("log must contain exactly one start line, found %d (reset the board once and record one full run)" % len(heads))
    plat, hz = heads[0][0], int(heads[0][1])
    if "not-a-measurement" in plat and not selftest:
        sys.exit("this log comes from the emulator, not from a board: refused")
    done = re.search(r"QPKI-BENCH,done,errors=(\d+)", txt)
    if not done:
        sys.exit("incomplete log: the final 'done' line is missing")
    if int(done.group(1)):
        sys.exit("the firmware reported %s functional errors: do not use this run" % done.group(1))
    data = {}
    for op, i, c in re.findall(r"R,(\w+),(\d+),(\d+)", txt):
        data.setdefault(op, {})[int(i)] = int(c)
    if not selftest:
        for op, n in EXPECT.items():
            if len(data.get(op, {})) != n:
                sys.exit("%s: expected %d runs, found %d (serial data lost)" % (op, n, len(data.get(op, {}))))
    rows = []
    for op in EXPECT:
        v = list(data[op].values()); m = st.mean(v)
        ref = M.cycles(REF[op]) if op in REF else sum(M.cycles(o) for o in M.device_ops("ML-KEM-768"))
        rows.append([plat, op, len(v), round(m), round(st.stdev(v)), min(v), max(v), round(m / hz * 1e3, 2),
                     round(m / 168e6 * 1e3, 2), round(ref), round(100 * (m - ref) / ref, 2)])
    head = ["platform", "operation", "runs", "cycles_mean", "cycles_std", "cycles_min", "cycles_max", "ms_at_board_clock",
            "ms_rescaled_168MHz", "pqm4_mean_cycles", "difference_from_pqm4_pct"]
    if not selftest:
        out = os.path.join(config.RESULTS, "hardware"); os.makedirs(out, exist_ok=True)
        with open(os.path.join(out, "measured_cycles.csv"), "w", newline="") as f:
            w = csv.writer(f); w.writerow(head); w.writerows(rows)
        open(os.path.join(out, "raw_log.txt"), "w").write(txt)
        print("written to", out)
    for r in [head] + rows:
        print(*r, sep=",")


if __name__ == "__main__":
    a = [x for x in sys.argv[1:] if x != "--selftest"]
    main(a[0], "--selftest" in sys.argv)
