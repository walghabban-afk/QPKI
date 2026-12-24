"""exp3: primary energy / latency / memory tables derived from pqm4 cycle counts, the STM32F429ZI
datasheet power and the air-time model. Certificate wire sizes are read from exp1 output."""
import csv, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config
from qpki import model as M
from qpki.handshake import wire_bytes

R = config.RESULTS
P = [int(p) for p in config.RADIO_MW]


def read_csv(name):
    with open(os.path.join(R, name), newline="") as f:
        return list(csv.DictReader(f))


def write(name, header, rows):
    with open(os.path.join(R, name), "w", newline="") as f:
        w = csv.writer(f); w.writerow(header); w.writerows(rows)


def cert_wire(profile="realistic", method="Cross-position delta (this work)"):
    for r in read_csv("compression_comparison.csv"):
        if r["profile"] == profile and r["method"] == method:
            return int(r["size_B"])
    raise KeyError(method)


def variant(ops, msgs):
    comp_ms = sum(M.ms(o) for o in ops)
    comp_mj = comp_ms * config.P_MCU_MW / 1e3
    air = M.air_time_ms(msgs)
    return comp_ms, comp_mj, air, [comp_mj + air * p / 1e3 for p in config.RADIO_MW]


def main():
    out = {}
    cw = cert_wire()
    per = {t: M.handshake(t, cw) for t in config.MIX}
    out["per"] = per
    # --- per-configuration table -----------------------------------------------------------------
    rows = []
    for t in config.MIX:
        h = per[t]
        rows.append([t, round(h["keygen_gateway_mj"], 3), round(h["encaps_mj"], 3), round(h["verify_mj"], 3),
                     round(h["sign_mj"], 3), round(h["comp_mj"], 2), round(h["comp_ms"], 2), h["wire_B"],
                     round(h["air_ms"], 1)] + [round(h[f"radio_mj_{p}"], 2) for p in P] + [round(h[f"total_mj_{p}"], 2) for p in P])
    write("energy_per_configuration.csv",
          ["theta", "keygen_gateway_mJ", "encaps_mJ", "verify_mJ", "sign_mJ", "device_comp_mJ", "device_comp_ms",
           "wire_B", "air_time_ms"] + [f"radio_mJ_{p}mW" for p in P] + [f"device_total_mJ_{p}mW" for p in P], rows)
    # --- weighted mix, scheduler saving, false-threat overhead -----------------------------------
    rows = []
    summ = {}
    for p in P:
        k = f"total_mj_{p}"
        w = M.weighted(per, k)
        f768, f512, f1024 = per["ML-KEM-768"][k], per["ML-KEM-512"][k], per["ML-KEM-1024"][k]
        summ[p] = dict(weighted=w, f512=f512, f768=f768, f1024=f1024,
                       saving_vs_768=100 * (f768 - w) / f768, saving_vs_1024=100 * (f1024 - w) / f1024,
                       false_threat_vs_weighted=100 * (f1024 - w) / w, false_threat_vs_512=100 * (f1024 - f512) / f512,
                       daily=config.HANDSHAKES_PER_DAY * w, daily_false=config.HANDSHAKES_PER_DAY * f1024)
        s = summ[p]
        rows.append([p] + [round(s[x], 3) for x in ("weighted", "f512", "f768", "f1024", "saving_vs_768",
                                                    "saving_vs_1024", "false_threat_vs_weighted",
                                                    "false_threat_vs_512", "daily", "daily_false")])
    write("scheduler_summary.csv", ["radio_mW", "weighted_mJ", "fixed512_mJ", "fixed768_mJ", "fixed1024_mJ",
                                    "saving_vs_fixed768_pct", "saving_vs_fixed1024_pct",
                                    "false_threat_overhead_vs_weighted_pct", "false_threat_overhead_vs_512_pct",
                                    "daily_weighted_mJ", "daily_all_1024_mJ"], rows)
    out["summ"] = summ
    out["weighted_comp_ms"] = M.weighted(per, "comp_ms")
    out["weighted_comp_mj"] = M.weighted(per, "comp_mj")
    # --- latency decomposition and signing variability -------------------------------------------
    h = per["ML-KEM-768"]
    lat = [["ML-KEM-768 Encaps (device)", round(M.cycles("kem:ML-KEM-768:encaps")), round(h["encaps_ms"], 2), round(h["encaps_mj"], 3)],
           ["ML-DSA-65 Verify (device)", round(M.cycles("dsa:ML-DSA-65:verify")), round(h["verify_ms"], 2), round(h["verify_mj"], 3)],
           ["ML-DSA-65 Sign, mean (device)", round(M.cycles("dsa:ML-DSA-65:sign")), round(h["sign_ms"], 2), round(h["sign_mj"], 3)],
           ["ML-DSA-65 Sign, minimum", round(M.cycles("dsa:ML-DSA-65:sign", "min")), round(M.ms("dsa:ML-DSA-65:sign", "min"), 2), round(M.mj("dsa:ML-DSA-65:sign", "min"), 3)],
           ["ML-DSA-65 Sign, maximum", round(M.cycles("dsa:ML-DSA-65:sign", "max")), round(M.ms("dsa:ML-DSA-65:sign", "max"), 2), round(M.mj("dsa:ML-DSA-65:sign", "max"), 3)],
           ["ML-KEM-768 KeyGen (gateway)", round(M.cycles("kem:ML-KEM-768:keygen")), round(h["keygen_gateway_ms"], 2), round(h["keygen_gateway_mj"], 3)],
           ["ML-KEM-768 Decaps (gateway)", round(M.cycles("kem:ML-KEM-768:decaps")), round(h["decaps_gateway_ms"], 2), round(M.mj("kem:ML-KEM-768:decaps"), 3)],
           ["Device total, mean signing", "", round(h["comp_ms"], 2), round(h["comp_mj"], 3)],
           ["Device total, fastest signing", "", round(M.handshake("ML-KEM-768", cw, "min")["comp_ms"], 2), round(M.handshake("ML-KEM-768", cw, "min")["comp_mj"], 3)],
           ["Device total, slowest signing", "", round(M.handshake("ML-KEM-768", cw, "max")["comp_ms"], 2), round(M.handshake("ML-KEM-768", cw, "max")["comp_mj"], 3)],
           ["Air time (three messages)", "", round(h["air_ms"], 1), ""],
           ["Device computation + air time", "", round(h["comp_ms"] + h["air_ms"], 1), ""]]
    write("latency_decomposition.csv", ["component", "pqm4_cycles", "ms_at_168MHz", "mJ_at_293.7mW"], lat)
    out["lat768"] = dict(comp=h["comp_ms"], air=h["air_ms"], total=h["comp_ms"] + h["air_ms"],
                         comp_min=M.handshake("ML-KEM-768", cw, "min")["comp_ms"],
                         comp_max=M.handshake("ML-KEM-768", cw, "max")["comp_ms"])
    # --- same-model compression variants (Security Level 3) --------------------------------------
    rows = []
    cmp_rows = [r for r in read_csv("compression_comparison.csv") if r["profile"] == "realistic"]
    label = {"Full DER (real signed certificate)": "Fixed ML-KEM-768 + ML-DSA-65, no compression"}
    for r in cmp_rows:
        size = int(r["size_B"])
        hh = M.handshake("ML-KEM-768", size)
        rows.append([label.get(r["method"], r["method"]), size, round(hh["comp_mj"], 2), round(hh["air_ms"], 1)] +
                    [round(hh[f"total_mj_{p}"], 2) for p in P])
    write("same_model_compression_variants.csv", ["variant", "cert_wire_B", "device_comp_mJ", "air_time_ms"] +
          [f"total_mJ_{p}mW" for p in P], rows)
    # --- same-model protocol variants ------------------------------------------------------------
    ek, ct = config.KEM_SIZES["ML-KEM-768"]; sig = config.DSA_SIZES["ML-DSA-65"][1]; n = config.NONCE_B
    full = cert_wire(method="Full DER (real signed certificate)")
    certs_rows = {r["certificate"]: r for r in read_csv("cert_sizes.csv") if r["profile"] == "realistic"}
    inter_full = int(certs_rows["inter"]["full_der_B"])
    gw_cert = full            # the gateway holds an ML-DSA-65 end-entity certificate of the same profile
    prot = [
        ("QPKI-SmartHome steady state (adaptive mix)", None, None),
        ("QPKI-SmartHome steady state, ML-KEM-768", M.device_ops("ML-KEM-768"), list(wire_bytes("ML-KEM-768", cw))),
        ("QPKI-SmartHome enrolment handshake (first contact, gateway chain verified)",
         ["kem:ML-KEM-768:encaps", "dsa:ML-DSA-65:verify", "dsa:ML-DSA-65:verify", "dsa:ML-DSA-87:verify", "dsa:ML-DSA-65:sign"],
         [1 + 1 + cw + n, 1 + gw_cert + inter_full + ek + n + sig, 1 + ct + sig]),
        ("PQ-TLS-style, uncompressed chain every handshake (same-model analogue of PQ-TLS-IoT)",
         ["kem:ML-KEM-768:encaps", "dsa:ML-DSA-65:verify", "dsa:ML-DSA-65:verify", "dsa:ML-DSA-87:verify", "dsa:ML-DSA-65:sign"],
         [1 + 1 + full + inter_full + n, 1 + gw_cert + inter_full + ek + n + sig, 1 + ct + sig]),
        ("KEMTLS-style (static gateway KEM key, device signs once)",
         ["kem:ML-KEM-768:encaps", "dsa:ML-DSA-65:sign"], [1 + 1 + cw + n, 1 + n + 32, 1 + ct + sig]),
        ("KEM-only, unauthenticated (same-model analogue of Kyber-Raw)",
         ["kem:ML-KEM-768:encaps"], [1 + n, 1 + ek + n, 1 + ct]),
    ]
    rows = []
    for name, ops, msgs in prot:
        if ops is None:
            rows.append([name, "Encaps + Verify + Sign", round(M.weighted(per, "wire_B")), round(M.weighted(per, "comp_ms"), 2),
                         round(M.weighted(per, "comp_mj"), 2), round(M.weighted(per, "air_ms"), 1)] +
                        [round(M.weighted(per, f"total_mj_{p}"), 2) for p in P] + ["mutual, signature"])
            continue
        c_ms, c_mj, air, tot = variant(ops, msgs)
        auth = "none" if "unauthenticated" in name else ("gateway implicit (KEM), device signature" if "KEMTLS" in name else "mutual, signature")
        rows.append([name, " + ".join(o.split(":")[1] + "." + o.split(":")[2] for o in ops), sum(msgs), round(c_ms, 2),
                     round(c_mj, 2), round(air, 1)] + [round(x, 2) for x in tot] + [auth])
    write("same_model_protocol_variants.csv", ["variant", "device_operations", "wire_B", "device_comp_ms", "device_comp_mJ",
                                               "air_time_ms"] + [f"total_mJ_{p}mW" for p in P] + ["authentication"], rows)
    out["prot"] = rows
    # --- beacon ------------------------------------------------------------------------------------
    b = M.beacon()
    write("beacon_cost.csv", ["quantity", "value"],
          [["beacon frame payload (B)", b["beacon_B"]], ["verification latency (ms)", round(b["verify_ms"], 2)],
           ["verification energy (mJ)", round(b["verify_mj"], 3)], ["reception air time (ms)", round(b["air_ms"], 1)]] +
          [[f"reception energy @{p} mW (mJ)", round(b[f"rx_mj_{p}"], 3)] for p in P] +
          [[f"energy per beacon @{p} mW (mJ)", round(b[f"total_mj_{p}"], 3)] for p in P] +
          [["beacons per day", config.BEACONS_PER_DAY]] +
          [[f"daily beacon energy @{p} mW (mJ)", round(b[f"daily_mj_{p}"], 1)] for p in P] +
          [["daily beacon energy, verification only (mJ)", round(b["daily_verify_only_mj"], 1)]] +
          [[f"share of daily handshake budget @{p} mW (%)", round(100 * b[f"daily_mj_{p}"] / summ[p]["daily"], 2)] for p in P])
    out["beacon"] = b
    # --- RAM budget and time-memory trade-off ----------------------------------------------------
    rows = []
    for t in config.MIX:
        for impl in ("m4f", "m4fstack"):
            ph = M.ram_budget(t, impl)
            sign_c = M.pqm4()["speed"][("ml-dsa-65", impl)]["b"][0]; ver_c = M.pqm4()["speed"][("ml-dsa-65", impl)]["c"][0]
            comp = (M.cycles(f"kem:{t}:encaps") + sign_c + ver_c) / config.F_CLK_HZ * 1e3
            rows.append([t, impl] + [ph[k] for k in ph] + [max(ph.values()), round(max(ph.values()) / 1024, 1),
                                                         round(100 * max(ph.values()) / (256 * 1024), 1), round(comp, 2)])
    write("ram_budget.csv", ["theta", "ml_dsa_65_implementation", "verify_phase_B", "encaps_phase_B", "sign_phase_B",
                             "peak_B", "peak_KiB", "share_of_256KiB_pct", "device_comp_ms"], rows)
    out["ram"] = rows
    # --- sensitivity: pqm4 legacy table vs pqm4 reproduced run (Nucleo-L4R5ZI, 20 MHz, GCC 15.3.1) ----
    repro = {"kem:ML-KEM-512:encaps": 390121, "kem:ML-KEM-768:encaps": 655155, "kem:ML-KEM-1024:encaps": 1029420,
             "dsa:ML-DSA-65:verify": 2415782, "dsa:ML-DSA-65:sign": 6312633}
    rows = []
    for op, c2 in repro.items():
        c1 = M.cycles(op)
        rows.append([op, round(c1), c2, round(100 * (c2 - c1) / c1, 2)])
    comp1 = sum(M.cycles(o) for o in M.device_ops("ML-KEM-768")); comp2 = sum(repro[o] for o in M.device_ops("ML-KEM-768"))
    rows.append(["device total ML-KEM-768 (cycles)", round(comp1), comp2, round(100 * (comp2 - comp1) / comp1, 2)])
    rows.append(["device total ML-KEM-768 (ms at 168 MHz)", round(comp1 / 168e3, 2), round(comp2 / 168e3, 2), round(100 * (comp2 - comp1) / comp1, 2)])
    write("pqm4_source_sensitivity.csv", ["operation", "benchmarks_csv_cycles", "reproduced_run_cycles", "difference_pct"], rows)
    out["sens"] = rows
    return out


if __name__ == "__main__":
    o = main()
    for name in ("energy_per_configuration.csv", "scheduler_summary.csv", "latency_decomposition.csv",
                 "same_model_compression_variants.csv", "same_model_protocol_variants.csv", "beacon_cost.csv",
                 "ram_budget.csv", "pqm4_source_sensitivity.csv"):
        print("==", name); print(open(os.path.join(R, name)).read())
