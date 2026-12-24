"""exp1: issue real ML-DSA certificate chains (toy and realistic profile), run the delta codec and
every comparator on the same certificates, and write DER files, hashes and CSV tables."""
import csv, hashlib, os, statistics, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config
from qpki import certs, delta, comparators as C

N_FLEET = 50


def main():
    out = os.path.join(config.RESULTS, "certs"); os.makedirs(out, exist_ok=True)
    rows_sizes, rows_cmp, rows_fleet, hashes = [], [], [], []
    summary = {}
    for prof in ("toy", "realistic"):
        ch = certs.issue_chain(prof)
        for k in ("root", "inter", "dev65", "dev44"):
            p = os.path.join(out, f"real_cert_{prof}_{k}.der")
            open(p, "wb").write(ch[k])
            hashes.append((os.path.basename(p), hashlib.sha256(ch[k]).hexdigest(), len(ch[k])))
        refs = {"inter": ch["root"], "dev65": ch["inter"], "dev44": ch["inter"]}
        algs = {"root": ("ML-DSA-87", "ML-DSA-87"), "inter": ("ML-DSA-65", "ML-DSA-87"),
                "dev65": ("ML-DSA-65", "ML-DSA-65"), "dev44": ("ML-DSA-44", "ML-DSA-65")}
        sizes = {}
        for k in ("root", "inter", "dev65", "dev44"):
            full = len(ch[k]); floor = certs.floor_bytes(*algs[k])
            if k == "root":
                pos = cross = full          # trust anchor is pre-installed and never delta-encoded
            else:
                dp = delta.encode(ch[k], refs[k], False); dc = delta.encode(ch[k], refs[k], True)
                assert hashlib.sha256(delta.decode(dp, refs[k])).digest() == hashlib.sha256(ch[k]).digest()
                assert hashlib.sha256(delta.decode(dc, refs[k])).digest() == hashlib.sha256(ch[k]).digest()
                pos, cross = len(dp), len(dc)
                open(os.path.join(out, f"delta_{prof}_{k}.bin"), "wb").write(dc)
            sizes[k] = (full, pos, cross, floor)
            rows_sizes.append([prof, k, algs[k][0], algs[k][1], full, pos, cross, floor,
                               round(100 * (1 - pos / full), 2), round(100 * (1 - cross / full), 2)])
        for name, keys in (("chain_dev65", ("root", "inter", "dev65")), ("chain_dev44", ("root", "inter", "dev44"))):
            full = sum(sizes[k][0] for k in keys); pos = sum(sizes[k][1] for k in keys)
            cross = sum(sizes[k][2] for k in keys); floor = sum(sizes[k][3] for k in keys)
            rows_sizes.append([prof, name, "-", "-", full, pos, cross, floor,
                               round(100 * (1 - pos / full), 2), round(100 * (1 - cross / full), 2)])
            sizes[name] = (full, pos, cross, floor)
        # comparators on the ML-DSA-65 device certificate
        dev, inter = ch["dev65"], ch["inter"]
        fleet = certs.issue_fleet(prof, ch["keys"]["inter"], N_FLEET)
        dic = C.train_dictionary(fleet)
        full = len(dev)
        methods = [
            ("Full DER (real signed certificate)", full, "no dictionary, no reference"),
            ("Positional delta (this work)", sizes["dev65"][1], "issuer certificate as reference"),
            ("Cross-position delta (this work)", sizes["dev65"][2], "issuer certificate as reference"),
            ("RFC 8879 Zstandard, generic", len(C.zstd_generic(dev)), "level 22, no dictionary"),
            ("RFC 8879 Zstandard, issuer certificate as raw dictionary", len(C.zstd_issuer_prefix(dev, inter)),
             "level 22, issuer certificate as raw-content dictionary"),
            ("RFC 8879 Zstandard, trained dictionary", len(C.zstd_trained(dev, dic)),
             f"level 22, {len(dic.as_bytes())} B dictionary trained on {N_FLEET} certificates"),
            ("C509-style CBOR re-encoding", len(C.c509_style(dev)), "integer identifiers, no reference"),
            ("Cross-position delta + Zstandard", len(C.delta_then_zstd(dev, inter)), "delta stream then level 22"),
        ]
        for m, size, note in methods:
            rows_cmp.append([prof, m, size, round(100 * (1 - size / full), 2), size - sizes["dev65"][3], note])
        # repetition over the fleet: 50 independently keyed device certificates
        red_pos, red_cross, red_zg, red_zi, red_zt, red_c5, dl = [], [], [], [], [], [], []
        folds = [list(range(j, N_FLEET, 5)) for j in range(5)]          # 5-fold: test certificates never in training
        fold_dict = {}
        for j, idx in enumerate(folds):
            train = [c for i, c in enumerate(fleet) if i not in idx]
            d_j = C.train_dictionary(train)
            for i in idx:
                fold_dict[i] = d_j
        for i, cert in enumerate(fleet):
            dic_cv = fold_dict[i]
            n = len(cert)
            d = delta.encode(cert, inter, True); assert delta.decode(d, inter) == cert
            dl.append(len(d))
            red_pos.append(100 * (1 - len(delta.encode(cert, inter, False)) / n))
            red_cross.append(100 * (1 - len(d) / n))
            red_zg.append(100 * (1 - len(C.zstd_generic(cert)) / n))
            red_zi.append(100 * (1 - len(C.zstd_issuer_prefix(cert, inter)) / n))
            red_zt.append(100 * (1 - len(C.zstd_trained(cert, dic_cv)) / n))
            red_c5.append(100 * (1 - len(C.c509_style(cert)) / n))
        for m, v in (("Positional delta (this work)", red_pos), ("Cross-position delta (this work)", red_cross),
                     ("RFC 8879 Zstandard, generic", red_zg),
                     ("RFC 8879 Zstandard, issuer certificate as raw dictionary", red_zi),
                     ("RFC 8879 Zstandard, trained dictionary", red_zt), ("C509-style CBOR re-encoding", red_c5)):
            rows_fleet.append([prof, m, N_FLEET, round(statistics.mean(v), 5), round(statistics.stdev(v), 5),
                               round(min(v), 3), round(max(v), 3)])
        census = delta.token_census(dev, inter, True)
        summary[prof] = dict(sizes=sizes, census=census, fleet_delta_mean=statistics.mean(dl))
        with open(os.path.join(out, f"token_census_{prof}.txt"), "w") as f:
            f.write(str(census) + "\n")
    with open(os.path.join(config.RESULTS, "cert_sizes.csv"), "w", newline="") as f:
        w = csv.writer(f); w.writerow(["profile", "certificate", "subject_alg", "issuer_alg", "full_der_B",
                                       "positional_delta_B", "cross_position_delta_B", "floor_B",
                                       "positional_reduction_pct", "cross_position_reduction_pct"]); w.writerows(rows_sizes)
    with open(os.path.join(config.RESULTS, "compression_comparison.csv"), "w", newline="") as f:
        w = csv.writer(f); w.writerow(["profile", "method", "size_B", "reduction_pct", "bytes_above_floor", "notes"]); w.writerows(rows_cmp)
    with open(os.path.join(config.RESULTS, "compression_fleet_stats.csv"), "w", newline="") as f:
        w = csv.writer(f); w.writerow(["profile", "method", "n_certificates", "mean_reduction_pct", "std_pct", "min_pct", "max_pct"]); w.writerows(rows_fleet)
    with open(os.path.join(out, "real_ml_dsa_hashes.txt"), "w") as f:
        for name, h, n in hashes:
            f.write(f"{h}  {name}  {n} B\n")
    return summary


if __name__ == "__main__":
    s = main()
    for k, v in s.items():
        print(k, v)
