"""Regenerate every results figure of the manuscript from the CSV files in results/.
One graph per figure, no in-figure title, legend below the axis, Times-compatible font, 800 dpi."""
import csv, os, sys
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch
import numpy as np
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config
from qpki import model as M
from experiments.exp3_energy_latency import cert_wire

plt.rcParams.update({"font.family": "serif", "font.serif": ["Times New Roman", "Liberation Serif", "DejaVu Serif"],
                     "font.size": 9, "axes.labelsize": 9, "xtick.labelsize": 8, "ytick.labelsize": 8,
                     "legend.fontsize": 8, "axes.linewidth": 0.6, "mathtext.fontset": "stix"})
DPI = 800
W = 7.0
C = {"navy": "#1F4E79", "blue": "#4F81BD", "light": "#A6C8E8", "green": "#5B9E6F", "orange": "#D98C3F",
     "red": "#B03A2E", "grey": "#8C8C8C", "pale": "#DCE6F1", "gold": "#E3B448"}
R, F = config.RESULTS, config.FIGURES


def rows(name):
    with open(os.path.join(R, name), newline="") as f:
        return list(csv.DictReader(f))


def save(fig, name):
    os.makedirs(F, exist_ok=True)
    fig.savefig(os.path.join(F, name), dpi=DPI, bbox_inches="tight", pad_inches=0.04, facecolor="white")
    plt.close(fig)


def box(ax, x, y, w, h, text, fc, ec="#333333", fs=8, bold=False):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.01,rounding_size=0.08", fc=fc, ec=ec, lw=0.7, zorder=3))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=fs, fontweight="bold" if bold else "normal", zorder=4)


def arrow(ax, p0, p1, style="-|>", ls="-", color="#333333", lw=0.8):
    ax.add_patch(FancyArrowPatch(p0, p1, arrowstyle=style, mutation_scale=8, lw=lw, ls=ls, color=color,
                                 shrinkA=0, shrinkB=0))


def fig2_architecture():
    cw = cert_wire()
    fig, ax = plt.subplots(figsize=(W, 3.7)); ax.set_xlim(0, 14); ax.set_ylim(0, 7); ax.axis("off")
    for y, lab, fc in ((5.0, "Cloud tier", "#EEF3F9"), (2.6, "Edge tier", "#F1F6EE"), (0.2, "Device tier", "#FBF4E8")):
        ax.add_patch(FancyBboxPatch((0.1, y), 13.8, 1.9, boxstyle="round,pad=0.01,rounding_size=0.1", fc=fc, ec="none"))
        ax.text(0.25, y + 1.8, lab, fontsize=7.5, fontweight="bold", va="top")
    X = (0.9, 5.3, 9.7); BW = 3.9; BH = 1.05; fs = 6.8
    box(ax, X[0], 5.2, BW, BH, "Root CA (ML-DSA-87)\nIntermediate CA (ML-DSA-65)", C["pale"], fs=fs)
    box(ax, X[1], 5.2, BW, BH, "Module 1: Hierarchical PQ\ncertificate architecture", C["light"], fs=fs, bold=True)
    box(ax, X[2], 5.2, BW, BH, "Module 4: Cloud PKI orchestrator\nrenew, revoke, rotate (specified only)", "#F2F2F2", fs=fs)
    box(ax, X[0], 2.8, BW, BH, "Edge gateway\nreference certificate cache", C["pale"], fs=fs)
    box(ax, X[1], 2.8, BW, BH, "Module 2: Delta decoder\npositional and cross-position rule", C["light"], fs=fs, bold=True)
    box(ax, X[2], 2.8, BW, BH, "Chain verification (ML-DSA.Verify)\nML-KEM KeyGen and Decaps", C["pale"], fs=fs)
    box(ax, X[0], 0.4, BW, BH, "MCU-class device\nCortex-M4, 256 KB SRAM", C["pale"], fs=fs)
    box(ax, X[1], 0.4, BW, BH, "Module 3: Energy-aware scheduler\nbattery and threat level select \u03b8*", C["light"], fs=fs, bold=True)
    box(ax, X[2], 0.4, BW, BH, "ML-DSA.Verify, ML-KEM.Encaps,\nML-DSA.Sign", C["pale"], fs=fs)
    arrow(ax, (2.85, 5.2), (2.85, 3.85)); ax.text(2.97, 4.5, "certificates,\ndelta-CRL", fontsize=6.5, va="center")
    arrow(ax, (11.65, 5.2), (11.65, 3.85)); ax.text(11.77, 4.5, "lifecycle\nactions", fontsize=6.5, va="center")
    arrow(ax, (2.85, 1.45), (2.85, 2.8)); ax.text(2.97, 2.12, f"ClientHello: \u03b8*,\ndelta certificate ({cw:,} B), nonce", fontsize=6.5, va="center")
    arrow(ax, (7.25, 2.8), (7.25, 1.45)); ax.text(7.37, 2.12, "ServerHello: ephemeral key,\nnonce, signature", fontsize=6.5, va="center")
    arrow(ax, (11.65, 1.45), (11.65, 2.8)); ax.text(11.77, 2.12, "KeyExchange:\nciphertext, signature", fontsize=6.5, va="center")
    for yy in (5.72, 3.32, 0.92):
        arrow(ax, (X[0] + BW, yy), (X[1], yy)); arrow(ax, (X[1] + BW, yy), (X[2], yy), style="<|-|>" if yy > 5 else "-|>")
    save(fig, "fig2_architecture.png")


def fig3_handshake():
    cw = cert_wire()
    m1, m2, m3 = M.handshake("ML-KEM-768", cw)["m1_B"], M.handshake("ML-KEM-768", cw)["m2_B"], M.handshake("ML-KEM-768", cw)["m3_B"]
    fig, ax = plt.subplots(figsize=(W, 3.6)); ax.set_xlim(0, 14); ax.set_ylim(0, 8); ax.axis("off")
    box(ax, 0.6, 7.0, 4.0, 0.8, "Device d$_i$ (MCU)", C["light"], bold=True)
    box(ax, 9.4, 7.0, 4.0, 0.8, "Edge gateway g$_j$", C["light"], bold=True)
    ax.plot([2.6, 2.6], [0.3, 7.0], color="#555555", lw=0.6, ls="--", zorder=1); ax.plot([11.4, 11.4], [0.3, 7.0], color="#555555", lw=0.6, ls="--", zorder=1)
    def local(x, y, t, fc):
        box(ax, x, y, 5.4, 0.72, t, fc, fs=6.8)
    local(0.2, 6.0, "Steps 1-3: measure battery, threat level; select \u03b8*", "#FBF4E8")
    arrow(ax, (2.6, 5.55), (11.4, 5.55)); ax.text(7.0, 5.68, f"M1 ClientHello: \u03b8*, delta certificate, nonce$_c$  ({m1:,} B)", ha="center", fontsize=7.5)
    local(8.4, 4.5, "Steps 4-9: rebuild certificate, verify chain,\nML-KEM.KeyGen(\u03b8*), sign transcript", "#F1F6EE")
    arrow(ax, (11.4, 4.05), (2.6, 4.05)); ax.text(7.0, 4.18, f"M2 ServerHello: pk$_{{eph}}$, nonce$_s$, \u03c3$_{{eph}}$  ({m2:,} B)", ha="center", fontsize=7.5)
    local(0.2, 3.0, "Steps 11-13: verify \u03c3$_{eph}$ (pinned key),\nML-KEM.Encaps, sign c || H(transcript)", "#FBF4E8")
    arrow(ax, (2.6, 2.55), (11.4, 2.55)); ax.text(7.0, 2.68, f"M3 KeyExchange: ciphertext c, \u03c3$_{{d_i}}$  ({m3:,} B)", ha="center", fontsize=7.5)
    local(8.4, 1.5, "Steps 15-16: verify \u03c3$_{d_i}$, ML-KEM.Decaps", "#F1F6EE")
    box(ax, 2.9, 0.3, 8.2, 0.72, "Step 17: K$_{session}$ = HKDF-SHA256(K, nonce$_c$ || nonce$_s$) on both sides", C["pale"], fs=7.5)
    save(fig, "fig3_handshake.png")


def fig4_latency():
    cw = cert_wire()
    fig, ax = plt.subplots(figsize=(W, 2.9))
    sets = list(config.MIX)
    y = np.arange(len(sets))[::-1]
    enc = [M.ms(f"kem:{t}:encaps") for t in sets]; ver = [M.ms("dsa:ML-DSA-65:verify")] * 3; sig = [M.ms("dsa:ML-DSA-65:sign")] * 3
    ax.barh(y, ver, 0.5, color=C["blue"], label="ML-DSA-65 Verify (gateway signature)")
    ax.barh(y, enc, 0.5, left=ver, color=C["green"], label="ML-KEM Encaps")
    ax.barh(y, sig, 0.5, left=np.add(ver, enc), color=C["navy"], label="ML-DSA-65 Sign (mean of 1000 runs)")
    for i, t in enumerate(sets):
        tot = ver[i] + enc[i] + sig[i]
        lo = M.handshake(t, cw, "min")["comp_ms"]; hi = M.handshake(t, cw, "max")["comp_ms"]
        ax.plot([lo, hi], [y[i] - 0.36, y[i] - 0.36], color=C["red"], lw=1.0, marker="|", ms=6,
                label="range over fastest / slowest signing run" if i == 0 else None)
        ax.text(tot + 2, y[i] + 0.02, f"{tot:.2f} ms", va="center", fontsize=8)
        ax.text(hi + 2, y[i] - 0.36, f"{lo:.1f} to {hi:.1f} ms", va="center", fontsize=7, color=C["red"])
    ax.set_yticks(y); ax.set_yticklabels(sets); ax.set_xlabel("Device computation latency at 168 MHz (ms)")
    ax.set_xlim(0, 215); ax.set_ylim(-0.75, 2.5)
    ax.grid(axis="x", lw=0.3, color="#CCCCCC"); ax.set_axisbelow(True)
    for s in ("top", "right"): ax.spines[s].set_visible(False)
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.20), ncol=2, frameon=False)
    save(fig, "fig4_latency.png")


def fig5_energy():
    per = rows("energy_per_configuration.csv"); sch = rows("scheduler_summary.csv")
    fig, ax = plt.subplots(figsize=(W, 3.0))
    labels = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "Adaptive mix"]
    cols = [C["light"], C["blue"], C["navy"], C["orange"]]
    x = np.arange(3); wd = 0.19
    comp = [float(r["device_comp_mJ"]) for r in per]
    wcomp = sum(config.MIX[t] * c for t, c in zip(config.MIX, comp))
    for j, lab in enumerate(labels):
        tot = [float(per[j][f"device_total_mJ_{p}mW"]) if j < 3 else float(sch[i]["weighted_mJ"]) for i, p in enumerate((30, 45, 60))]
        cmp_ = comp[j] if j < 3 else wcomp
        xs = x + (j - 1.5) * wd
        ax.bar(xs, [cmp_] * 3, wd * 0.92, color=cols[j], edgecolor="white", lw=0.3, label=lab)
        ax.bar(xs, [t - cmp_ for t in tot], wd * 0.92, bottom=[cmp_] * 3, color=cols[j], edgecolor="white", lw=0.3, hatch="////", alpha=0.75)
        for xx, t in zip(xs, tot):
            ax.text(xx, t + 0.6, f"{t:.1f}", ha="center", va="bottom", fontsize=7)
    ax.bar([0], [0], color="white", edgecolor="#555555", lw=0.4, label="solid: MCU computation")
    ax.bar([0], [0], color="white", edgecolor="#555555", lw=0.4, hatch="////", label="hatched: radio air time")
    ax.set_xticks(x); ax.set_xticklabels(["30 mW radio", "45 mW radio", "60 mW radio"])
    ax.set_ylabel("Device energy per handshake (mJ)"); ax.set_ylim(0, 56)
    ax.grid(axis="y", lw=0.3, color="#CCCCCC"); ax.set_axisbelow(True)
    for s in ("top", "right"): ax.spines[s].set_visible(False)
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.10), ncol=3, frameon=False)
    save(fig, "fig5_energy.png")


def fig6_compression():
    cmp_ = rows("compression_comparison.csv"); fl = {(r["profile"], r["method"]): r for r in rows("compression_fleet_stats.csv")}
    order = ["RFC 8879 Zstandard, generic", "C509-style CBOR re-encoding", "Positional delta (this work)",
             "Cross-position delta (this work)", "RFC 8879 Zstandard, issuer certificate as raw dictionary",
             "RFC 8879 Zstandard, trained dictionary"]
    short = ["Zstandard\ngeneric", "C509-style\nCBOR", "Positional delta\n(this work)", "Cross-position delta\n(this work)",
             "Zstandard, issuer\ncert. as dictionary", "Zstandard, trained\ndictionary"]
    fig, ax = plt.subplots(figsize=(W, 3.0))
    x = np.arange(len(order)); wd = 0.38
    for k, (prof, col, lab) in enumerate((("toy", C["light"], "Minimal field profile"), ("realistic", C["navy"], "Realistic field profile"))):
        mean = [float(fl[(prof, m)]["mean_reduction_pct"]) for m in order]
        sd = [float(fl[(prof, m)]["std_pct"]) for m in order]
        xs = x + (k - 0.5) * wd
        ax.bar(xs, mean, wd * 0.94, color=col, yerr=sd, error_kw=dict(lw=0.6, capsize=2, ecolor="#333333"), label=lab + " (mean of 50 certificates, bar: one standard deviation)")
        for xx, m_, s_ in zip(xs, mean, sd):
            ax.text(xx, m_ + s_ + 0.12, f"{m_:.2f}", ha="center", va="bottom", fontsize=7)
    ax.set_xticks(x); ax.set_xticklabels(short, fontsize=7.5)
    ax.set_ylabel("Size reduction of ML-DSA-65\ndevice certificate (%)"); ax.set_ylim(0, 7.6)
    ax.grid(axis="y", lw=0.3, color="#CCCCCC"); ax.set_axisbelow(True)
    for s in ("top", "right"): ax.spines[s].set_visible(False)
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.22), ncol=1, frameon=False)
    save(fig, "fig6_compression.png")


def fig7_ram():
    fig, ax = plt.subplots(figsize=(W, 2.8))
    st = M.pqm4()["stack"]
    rowsd = []
    for impl, lab in (("m4f", "speed-optimised ML-DSA-65 (m4f)"), ("m4fstack", "stack-optimised ML-DSA-65 (m4fstack)")):
        ph = M.ram_budget("ML-KEM-768", impl)
        stack = [st[("ml-dsa-65", impl)][2], st[("ml-kem-768", config.KEM_IMPL)][1], st[("ml-dsa-65", impl)][1]]
        for (name, total), s in zip(ph.items(), stack):
            rowsd.append((lab, name, s / 1024, (total - s) / 1024))
    y = np.arange(len(rowsd))[::-1]
    ax.barh(y, [r[2] for r in rowsd], 0.6, color=C["navy"], label="stack usage (pqm4, reproduced on emulated Cortex-M4)")
    ax.barh(y, [r[3] for r in rowsd], 0.6, left=[r[2] for r in rowsd], color=C["gold"], label="live key, message and hash buffers")
    for yy, r in zip(y, rowsd):
        ax.text(r[2] + r[3] + 1.5, yy, f"{r[2] + r[3]:.1f} KiB", va="center", fontsize=7.5)
    ax.set_yticks(y); ax.set_yticklabels([f"{r[1]}\n{r[0].split(' (')[1][:-1]}" for r in rowsd], fontsize=7)
    ax.axvline(256, color=C["red"], ls="--", lw=0.9, label="256 KiB device SRAM")
    ax.set_xlabel("Peak device RAM per handshake phase, ML-KEM-768 (KiB)"); ax.set_xlim(0, 275)
    ax.grid(axis="x", lw=0.3, color="#CCCCCC"); ax.set_axisbelow(True)
    for s in ("top", "right"): ax.spines[s].set_visible(False)
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.20), ncol=2, frameon=False)
    save(fig, "fig7_ram.png")


def fig8_battery():
    tr = rows("battery_trajectory.csv")
    fig, ax = plt.subplots(figsize=(W, 3.0))
    cols = [C["navy"], C["blue"], C["orange"]]
    for r, col in zip(tr, cols):
        p = r["radio_mW"]
        d1 = float(r["daily_mJ_with_beacons"]); d0 = float(r["daily_mJ_handshakes_only"])
        t = np.linspace(0, 700, 701)
        fd = int(r["floor_day_with_beacons"])
        ax.plot(t, np.clip(100 - 100 * d1 * t / config.BATTERY_MJ, 0, 100), color=col, lw=1.3, label=f"{p} mW radio, handshakes + signed beacons (floor on day {fd})")
        f0 = int(r["floor_day_handshakes_only"])
        ax.plot(t, np.clip(100 - 100 * d0 * t / config.BATTERY_MJ, 0, 100), color=col, lw=0.8, ls=":", label=f"{p} mW radio, handshakes only (floor on day {f0})")
        ax.plot([fd], [20], marker="o", ms=3.5, color=col)
    ax.axhline(20, color=C["red"], ls="--", lw=0.8, label="20 % floor: ML-KEM-512 admitted at threat level 0")
    ax.set_xlabel("Days since enrolment (100 handshakes and 48 beacons per day, 2.0 kJ battery)"); ax.set_ylabel("Residual battery (%)")
    ax.set_xlim(0, 700); ax.set_ylim(0, 100)
    ax.grid(lw=0.3, color="#CCCCCC"); ax.set_axisbelow(True)
    for s in ("top", "right"): ax.spines[s].set_visible(False)
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.20), ncol=2, frameon=False)
    save(fig, "fig8_battery.png")


if __name__ == "__main__":
    for fn in (fig2_architecture, fig3_handshake, fig4_latency, fig5_energy, fig6_compression, fig7_ram, fig8_battery):
        fn(); print("ok", fn.__name__)
