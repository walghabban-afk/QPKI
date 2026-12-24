"""exp4: battery trajectory of the energy-aware scheduler including signed-beacon cost, and a
seeded Monte-Carlo comparison of the adaptive policy against fixed policies.

Declared threat process per handshake: P(TL=0)=0.60, P(TL in {1,2})=0.35, P(TL=3)=0.05. Over a full
battery life this reproduces the declared 0.12 / 0.83 / 0.05 operating mix (ML-KEM-512 is admitted
only below the 20 % battery floor at threat level 0)."""
import csv, os, sys
import numpy as np
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config
from qpki import model as M
from experiments.exp3_energy_latency import cert_wire, write

P_TL0, P_TL12, P_TL3 = 0.60, 0.35, 0.05
N_SEEDS = 30
POLICIES = ("adaptive", "fixed-512", "fixed-768", "fixed-1024")


def energies(p_radio):
    cw = cert_wire()
    return {t: M.handshake(t, cw)[f"total_mj_{int(p_radio)}"] for t in config.MIX}


def deterministic_days(p_radio, beacons_per_day=config.BEACONS_PER_DAY, with_beacons=True):
    """Day on which the battery crosses the 20 % floor / is depleted under the weighted-mix draw."""
    cw = cert_wire()
    per = {t: M.handshake(t, cw) for t in config.MIX}
    w = M.weighted(per, f"total_mj_{int(p_radio)}")
    b = M.beacon()[f"total_mj_{int(p_radio)}"] * beacons_per_day if with_beacons else 0.0
    daily = config.HANDSHAKES_PER_DAY * w + b
    floor_day = config.BATTERY_MJ * (1 - config.BATTERY_FLOOR) / daily
    dead_day = config.BATTERY_MJ / daily
    return daily, floor_day, dead_day


def simulate(policy, p_radio, seed, floor=config.BATTERY_FLOOR):
    rng = np.random.default_rng(seed)
    e = energies(p_radio)
    beacon_daily = M.beacon()[f"total_mj_{int(p_radio)}"] * config.BEACONS_PER_DAY
    battery = config.BATTERY_MJ
    n = config.HANDSHAKES_PER_DAY
    day, floor_day = 0, None
    count = {t: 0 for t in config.MIX}
    tl3_total = tl3_l5 = 0
    used = 0.0
    while True:
        n3 = rng.binomial(n, P_TL3)
        n0 = rng.binomial(n - n3, P_TL0 / (P_TL0 + P_TL12))
        n12 = n - n3 - n0
        below = battery / config.BATTERY_MJ < floor
        if policy == "adaptive":
            c = {"ML-KEM-1024": n3, "ML-KEM-512": n0 if below else 0, "ML-KEM-768": n12 + (0 if below else n0)}
        else:
            t = {"fixed-512": "ML-KEM-512", "fixed-768": "ML-KEM-768", "fixed-1024": "ML-KEM-1024"}[policy]
            c = {k: (n if k == t else 0) for k in config.MIX}
        need = sum(c[t] * e[t] for t in c) + beacon_daily
        if need > battery:
            # last (partial) day: serve handshakes one at a time until the battery is exhausted
            order = rng.permutation(np.repeat(list(c.keys()), list(c.values())))
            for t in order:
                if e[t] > battery:
                    break
                battery -= e[t]; used += e[t]; count[t] += 1
            break
        battery -= need; used += need - beacon_daily
        for t in c:
            count[t] += c[t]
        tl3_total += n3; tl3_l5 += n3 if policy in ("adaptive", "fixed-1024") else 0
        day += 1
        if floor_day is None and battery / config.BATTERY_MJ < floor:
            floor_day = day
    total = sum(count.values())
    return dict(days=day, floor_day=floor_day, handshakes=total, mj_per_handshake=used / total,
                share512=count["ML-KEM-512"] / total, share768=count["ML-KEM-768"] / total,
                share1024=count["ML-KEM-1024"] / total, tl3_level5=tl3_l5 / max(1, tl3_total))


def main():
    out = {}
    rows = []
    for p in config.RADIO_MW:
        d0 = deterministic_days(p, with_beacons=False); d1 = deterministic_days(p)
        rows.append([int(p), round(d0[0], 1), int(d0[1]), int(d0[2]), round(d1[0], 1), int(d1[1]), int(d1[2])])
        out[int(p)] = dict(no_beacon=d0, beacon=d1)
    write("battery_trajectory.csv", ["radio_mW", "daily_mJ_handshakes_only", "floor_day_handshakes_only",
                                     "depletion_day_handshakes_only", "daily_mJ_with_beacons",
                                     "floor_day_with_beacons", "depletion_day_with_beacons"], rows)
    rows = []
    for cadence_min in (15, 30, 60, 120):
        bpd = 24 * 60 // cadence_min
        for p in config.RADIO_MW:
            d = deterministic_days(p, bpd)
            rows.append([cadence_min, bpd, int(p), round(M.beacon()[f"total_mj_{int(p)}"] * bpd, 1), int(d[1]), int(d[2])])
    write("beacon_cadence_sensitivity.csv", ["T_beacon_min", "beacons_per_day", "radio_mW", "daily_beacon_mJ",
                                             "floor_day", "depletion_day"], rows)
    rows, mc = [], {}
    for p in config.RADIO_MW:
        for pol in POLICIES:
            runs = [simulate(pol, p, config.SEED + s) for s in range(N_SEEDS)]
            def ms_(k):
                v = np.array([r[k] for r in runs], dtype=float)
                return v.mean(), v.std(ddof=1)
            mc[(int(p), pol)] = {k: ms_(k) for k in runs[0]}
            m = mc[(int(p), pol)]
            rows.append([int(p), pol, N_SEEDS] + [round(x, 3) for k in ("days", "floor_day", "handshakes", "mj_per_handshake")
                                                  for x in m[k]] +
                        [round(100 * m["share512"][0], 2), round(100 * m["share768"][0], 2),
                         round(100 * m["share1024"][0], 2), round(100 * m["tl3_level5"][0], 1)])
    write("scheduler_monte_carlo.csv", ["radio_mW", "policy", "seeds", "lifetime_days_mean", "lifetime_days_std",
                                        "floor_day_mean", "floor_day_std", "handshakes_mean", "handshakes_std",
                                        "mJ_per_handshake_mean", "mJ_per_handshake_std", "share_512_pct",
                                        "share_768_pct", "share_1024_pct", "threat3_served_at_level5_pct"], rows)
    out["mc"] = mc
    rows = []
    for fl in (0.10, 0.20, 0.30, 0.40):
        for p in config.RADIO_MW:
            runs = [simulate("adaptive", p, config.SEED + s, fl) for s in range(N_SEEDS)]
            d = np.array([r["days"] for r in runs], float); s5 = np.mean([r["share512"] for r in runs])
            rows.append([int(100 * fl), int(p), round(d.mean(), 2), round(d.std(ddof=1), 2), round(100 * s5, 2)])
    write("scheduler_floor_sensitivity.csv", ["battery_floor_pct", "radio_mW", "lifetime_days_mean",
                                              "lifetime_days_std", "share_512_pct"], rows)
    return out


if __name__ == "__main__":
    main()
    for n in ("battery_trajectory.csv", "beacon_cadence_sensitivity.csv", "scheduler_monte_carlo.csv", "scheduler_floor_sensitivity.csv"):
        print("==", n); print(open(os.path.join(config.RESULTS, n)).read())
