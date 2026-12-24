"""exp5: summarise the emulated Cortex-M4 execution (QEMU mps2-an386) of the device-side primitives.
The firmware is the unmodified pqm4 code built by experiments/run_qemu_m4.sh. QEMU is functionally
accurate but not cycle-accurate: stack usage and functional results are exact, timing is not. The
'instruction' column is the QEMU -icount virtual clock (1 ns per executed instruction) read through
the 25 MHz SysTick used by the pqm4 HAL, i.e. reported ticks x 40; it is a proxy, not a cycle count."""
import csv, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config
from qpki import model as M

TICK_TO_INSTR = 40
D = os.path.join(config.RESULTS, "qemu_m4")
SCHEMES = [("ML-KEM-512", "crypto_kem_ml-kem-512_m4fspeed", "kem"), ("ML-KEM-768", "crypto_kem_ml-kem-768_m4fspeed", "kem"),
           ("ML-KEM-1024", "crypto_kem_ml-kem-1024_m4fspeed", "kem"), ("ML-DSA-65", "crypto_sign_ml-dsa-65_m4f", "dsa")]


def nums(path):
    txt = open(path, errors="replace").read()
    return [int(x) for x in re.findall(r"^\s*(\d+)\s*$", txt, flags=re.M)], txt


def main():
    if not os.path.exists(os.path.join(D, "done.flag")):
        print("emulated run not present; run experiments/run_qemu_m4.sh first"); return None
    rows = []
    cross = open(os.path.join(D, "testvector_crosscheck.txt")).read()
    for name, stem, kind in SCHEMES:
        st, _ = nums(os.path.join(D, stem + "_stack.txt"))
        ic, _ = nums(os.path.join(D, stem + "_speed_icount.txt"))
        _, t = nums(os.path.join(D, stem + "_test.txt"))
        ok = t.count("OK KEYS") if kind == "kem" else t.count("OK")
        bad = t.count("ERROR")
        ops = ("keygen", "encaps", "decaps") if kind == "kem" else ("keygen", "sign", "verify")
        ident = "identical" if (name.lower() + " ") in cross and "IDENTICAL" in [l for l in cross.splitlines() if l.startswith(name.lower())][0] else "differs"
        for i, op in enumerate(ops):
            pq_stack = M.stack_bytes(f"{kind}:{name}:{op}")
            # the emulated signing run uses the HAL's deterministic RNG and accepts on its first
            # rejection-sampling iteration, so it is compared with the pqm4 minimum, not the mean
            pq_cyc = M.cycles(f"{kind}:{name}:{op}", "min" if op == "sign" else "mean")
            instr = ic[i] * TICK_TO_INSTR
            rows.append([name, op, st[i], pq_stack, "yes" if st[i] == pq_stack else "no", instr, round(pq_cyc),
                         round(pq_cyc / instr, 2), ok, bad, ident])
    with open(os.path.join(config.RESULTS, "emulated_m4_summary.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["scheme", "operation", "stack_B_emulated", "stack_B_pqm4_published", "stack_matches",
                    "instructions_emulated_approx", "cycles_pqm4_published_(mean;_sign:_min)", "cycles_per_instruction",
                    "functional_checks_passed", "functional_errors", "optimised_vs_reference_testvectors"])
        w.writerows(rows)
    return rows


if __name__ == "__main__":
    for r in main() or []:
        print(r)
