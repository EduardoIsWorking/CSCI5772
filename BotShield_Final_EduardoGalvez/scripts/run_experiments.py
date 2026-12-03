"""Reproduce every number and table in the final report.

    python scripts/run_experiments.py              # full run, 5 evaluation seeds (~6 min on 2 cores)
    python scripts/run_experiments.py --quick      # 2 seeds, fewer sweep points (~2 min)

Seeds: calibration 101-105, learned-weight training 201-203, evaluation 1-5.
All are disjoint, so no threshold or weight is fit on the data it is scored on.

Outputs in evidence/:
  thresholds.json              calibrated thresholds per score-based detector
  results_runs.csv             one row per (scenario, defense, seed) enforcement run
  results_summary.csv          mean (and std of bot share) over seeds
  roc_points.csv               AUC and detection at 1/2/5% benign FPR (monitor mode)
  roc_curves.csv               pooled ROC curves for the phone-farm / mimicry scenarios
  account_scores.csv           per-account D, B, R (seed 1, monitor mode)
  lr_loao.csv                  learned vs hand-set weights, leave-one-attack-out
  learned_weights.json         logistic-regression weights trained on all attacks
  sweep_attack_strength.csv    attacker account count 10..100
  sweep_solver.csv             CAPTCHA-solver pass rate 0..1
  sweep_inventory.csv          inventory 50..500 units
  sweep_benign_shift.csv       more fast shoppers / more new phones than calibrated for
  sweep_outage.csv             attestation-service outage rate x fail-open/soft/closed policy
  costs.csv                    latency, throughput and memory vs number of accounts
  client_payload.json          bytes the app SDK adds per request
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import os
import statistics
import sys
import time
from multiprocessing import Pool

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from botshield.calibrate import thresholds_from_scores   # noqa: E402
from botshield.scenarios import SCENARIOS                 # noqa: E402
from botshield.sim import DEFENSES, run                   # noqa: E402

EVID = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "evidence")
DETECTORS = ["device_only", "behavior_only", "botshield_v1", "botshield"]
ATTACKS = [s for s in SCENARIOS if s != "benign_only"]
CAL_SEEDS = (101, 102, 103, 104, 105)
TRAIN_SEEDS = (201, 202, 203)
FPR_POINTS = (0.01, 0.02, 0.05)


# ------------------------------------------------------------------ helpers
def _job(kw):
    keep = kw.pop("_keep", False)
    tag = kw.pop("_tag", None)
    r = run(**kw)
    if not keep:
        r.pop("_scores", None)
        r.pop("_comps", None)
    if tag:
        r.update(tag)
    return r


def pmap(pool, jobs):
    return pool.map(_job, jobs, chunksize=1)


def write_csv(name, rows, keys=None):
    keys = keys or list(rows[0].keys())
    with open(os.path.join(EVID, name), "w", newline="") as f:
        w = csv.DictWriter(f, keys, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)


def mean(xs):
    xs = [x for x in xs if not (isinstance(x, float) and math.isnan(x))]
    return statistics.fmean(xs) if xs else float("nan")


def auc(pos, neg):
    """P(random bot outranks random benign account), ties count 1/2."""
    import bisect
    neg = sorted(neg)
    tot = 0.0
    for p in pos:
        lo, hi = bisect.bisect_left(neg, p), bisect.bisect_right(neg, p)
        tot += lo + 0.5 * (hi - lo)
    return tot / (len(pos) * len(neg))


def tpr_at_fpr(pos, neg, fpr):
    """Detection rate with the threshold set so at most `fpr` of benign accounts are flagged."""
    neg_sorted = sorted(neg, reverse=True)
    k = int(math.floor(fpr * len(neg_sorted)))
    thr = neg_sorted[k] if k < len(neg_sorted) else -1
    return sum(p > thr for p in pos) / len(pos)


def roc_curve(pos, neg, n_points=60):
    cuts = sorted(set(pos) | set(neg), reverse=True)
    step = max(1, len(cuts) // n_points)
    pts = [(0.0, 0.0)]
    for c in cuts[::step] + [-1]:
        pts.append((sum(x >= c for x in neg) / len(neg), sum(x >= c for x in pos) / len(pos)))
    return pts


def summarize(rows, keys, group):
    out = []
    groups = {}
    for r in rows:
        groups.setdefault(tuple(r[g] for g in group), []).append(r)
    for gk, grp in groups.items():
        o = dict(zip(group, gk))
        for k in keys:
            o[k] = round(mean([r[k] for r in grp]), 4)
        o["bot_share_std"] = round(statistics.pstdev([r["bot_share"] for r in grp]), 4) if "bot_share" in keys else ""
        o["n_seeds"] = len(grp)
        out.append(o)
    return out


# ------------------------------------------------------------------ phases
def phase_calibrate(pool):
    jobs = [dict(scenario="benign_only", defense_name=d, seed=s, _keep=True) for d in DETECTORS for s in CAL_SEEDS]
    res = pmap(pool, jobs)
    th = {}
    for d in DETECTORS:
        scores = [v[0] for r in res if r["defense"] == d for v in r["_scores"].values()]
        th[d] = thresholds_from_scores(scores)
    json.dump(th, open(os.path.join(EVID, "thresholds.json"), "w"), indent=2)
    return th


def phase_main(pool, th, seeds):
    jobs = [dict(scenario=sc, defense_name=d, seed=s, thresholds=th.get(d))
            for sc in SCENARIOS for d in DEFENSES for s in seeds]
    rows = pmap(pool, jobs)
    write_csv("results_runs.csv", rows)
    keys = ["n_bots", "requests", "inventory", "bot_units", "human_units", "bot_share", "detection_rate",
            "false_positive_rate", "benign_challenged", "benign_blocked", "benign_throttled",
            "benign_rate_limited", "latency_us_mean", "latency_us_p95", "latency_us_p99",
            "ttd_median_s", "flagged_before_drop"]
    write_csv("results_summary.csv", summarize(rows, keys, ["scenario", "defense"]))
    return rows


def phase_roc(pool, seeds):
    jobs = [dict(scenario=sc, defense_name=d, seed=s, _keep=True) for sc in ATTACKS for d in DETECTORS for s in seeds]
    res = pmap(pool, jobs)
    roc, curves, acc_rows, comps = [], [], [], []
    for sc in ATTACKS:
        for d in DETECTORS:
            pos, neg = [], []
            for r in (x for x in res if x["scenario"] == sc and x["defense"] == d):
                for acct, (score, D, B, is_bot) in r["_scores"].items():
                    (pos if is_bot else neg).append(score)
                    if d == "botshield" and r["seed"] == seeds[0]:
                        acc_rows.append({"scenario": sc, "account": acct, "is_bot": int(is_bot),
                                         "R": round(score, 4), "D": round(D, 4), "B": round(B, 4)})
                if d == "botshield":
                    comps += [(sc, r["seed"], c, b) for c, b in r["_comps"].values()]
            row = {"scenario": sc, "detector": d, "auc": round(auc(pos, neg), 4)}
            for fp in FPR_POINTS:
                row[f"tpr_at_fpr_{int(fp * 100)}pct"] = round(tpr_at_fpr(pos, neg, fp), 4)
            roc.append(row)
            if sc in ("timing_mimicry", "phone_farm_scripted", "phone_farm_mimicry", "adaptive_farm"):
                curves += [{"scenario": sc, "detector": d, "fpr": round(f, 4), "tpr": round(t, 4)}
                           for f, t in roc_curve(pos, neg)]
    write_csv("roc_points.csv", roc)
    write_csv("roc_curves.csv", curves)
    write_csv("account_scores.csv", acc_rows)
    return comps


def phase_learned(pool, eval_comps):
    try:
        import numpy as np
        from botshield.learn import FEATURES, fit_logreg, handset_score, predict, to_matrix
    except ImportError:
        print("  numpy not installed: skipping learned-weight analysis")
        return
    jobs = [dict(scenario=sc, defense_name="botshield", seed=s, _keep=True) for sc in SCENARIOS for s in TRAIN_SEEDS]
    res = pmap(pool, jobs)
    train = [(r["scenario"], c, b) for r in res for c, b in r["_comps"].values()]

    def rows_for(data, include):
        # benign accounts from every run, bot accounts only from the included attacks
        return [(c, b) for sc, c, b in data if (not b) or sc in include]

    out = []
    for held in ATTACKS:
        Xtr, ytr = to_matrix(rows_for(train, set(ATTACKS) - {held}))
        w, b0 = fit_logreg(Xtr, ytr)
        test = [(c, b) for sc, _, c, b in eval_comps if sc == held]
        Xte, yte = to_matrix(test)
        pos_mask = yte == 1
        for name, s in (("hand-set v2", handset_score(Xte)), ("learned (LOAO)", predict(w, b0, Xte))):
            pos, neg = list(s[pos_mask]), list(s[~pos_mask])
            out.append({"held_out_attack": held, "model": name, "auc": round(auc(pos, neg), 4),
                        "tpr_at_fpr_2pct": round(tpr_at_fpr(pos, neg, 0.02), 4)})
    write_csv("lr_loao.csv", out)
    X, y = to_matrix(rows_for(train, set(ATTACKS)))
    w, b0 = fit_logreg(X, y)
    json.dump({"bias": round(float(b0), 4), "weights": {f: round(float(v), 4) for f, v in zip(FEATURES, w)}},
              open(os.path.join(EVID, "learned_weights.json"), "w"), indent=2)


def phase_sweeps(pool, th, seeds):
    jobs = []
    for sc in ("timing_mimicry", "phone_farm_scripted", "phone_farm_mimicry"):
        for scale in (1 / 3, 1, 2, 10 / 3):
            for d in ("rate_limit", "attest_gate", "botshield_v1", "botshield"):
                for s in seeds:
                    jobs.append(dict(scenario=sc, defense_name=d, seed=s, thresholds=th.get(d),
                                     pop_kw={"bot_scale": scale}, _tag={"sweep": "attack_strength",
                                                                        "x": round(30 * scale)}))
    for sc in ("phone_farm_scripted", "phone_farm_mimicry"):
        for sp in (0.0, 0.3, 0.6, 0.9, 1.0):
            for d in ("captcha_all", "botshield_v1", "botshield"):
                for s in seeds:
                    jobs.append(dict(scenario=sc, defense_name=d, seed=s, thresholds=th.get(d),
                                     pop_kw={"solver_p": sp}, _tag={"sweep": "solver", "x": sp}))
    for sc in ("timing_mimicry", "phone_farm_mimicry"):
        for inv in (1 / 3, 1, 10 / 3):
            for d in ("rate_limit", "botshield"):
                for s in seeds:
                    jobs.append(dict(scenario=sc, defense_name=d, seed=s, thresholds=th.get(d),
                                     inventory_scale=inv, _tag={"sweep": "inventory", "x": round(150 * inv)}))
    for ep in (0.2, 0.4, 0.6):
        for npp in (0.1, 0.3):
            for d in DETECTORS:
                for s in seeds:
                    jobs.append(dict(scenario="benign_only", defense_name=d, seed=s, thresholds=th.get(d),
                                     pop_kw={"enthusiast_p": ep, "new_phone_p": npp},
                                     _tag={"sweep": "benign_shift", "x": f"{ep}/{npp}",
                                           "enthusiast_p": ep, "new_phone_p": npp}))
    for p in (0.0, 0.1, 0.3, 0.6):
        for pol in ("open", "soft", "closed"):
            for sc in ("benign_only", "timing_mimicry"):
                for s in seeds:
                    jobs.append(dict(scenario=sc, defense_name="botshield", seed=s, thresholds=th["botshield"],
                                     outage_p=p, outage_policy=pol,
                                     _tag={"sweep": "outage", "x": p, "policy": pol}))
    res = pmap(pool, jobs)
    keys = ["bot_share", "bot_units", "detection_rate", "false_positive_rate", "benign_challenged", "benign_blocked"]
    for name, group in (("attack_strength", ["scenario", "defense", "x"]), ("solver", ["scenario", "defense", "x"]),
                        ("inventory", ["scenario", "defense", "x"]),
                        ("benign_shift", ["defense", "enthusiast_p", "new_phone_p"]),
                        ("outage", ["scenario", "policy", "x"])):
        rows = [r for r in res if r["sweep"] == name]
        write_csv(f"sweep_{name}.csv", summarize(rows, keys, group))


def phase_costs(th):
    rows = []
    for mult in (1, 2.5, 5):
        for d in ("rate_limit", "botshield"):
            kw = dict(scenario="phone_farm_mimicry", defense_name=d, seed=1, thresholds=th.get(d),
                      pop_kw={"n_rushers": int(250 * mult), "n_regular": int(150 * mult), "bot_scale": mult})
            r = run(**kw)                                  # latency without tracemalloc overhead
            m = run(**kw, measure_memory=True)             # defense state size
            rows.append({"defense": d, "accounts": m["accounts"], "requests": r["requests"],
                         "latency_us_mean": round(r["latency_us_mean"], 2),
                         "latency_us_p95": round(r["latency_us_p95"], 2),
                         "latency_us_p99": round(r["latency_us_p99"], 2),
                         "throughput_req_per_s_one_core": int(1e6 / r["latency_us_mean"]),
                         "defense_state_kb": round(m["defense_state_kb"], 1),
                         "bytes_per_account": int(1024 * m["defense_state_kb"] / m["accounts"])})
    write_csv("costs.csv", rows)
    # what the app SDK adds to each request, excluding the platform attestation token
    sample = {"t": 1764720000.123, "touches": 3, "impulses": 3, "accel_var": 0.0512}
    json.dump({"telemetry_json_bytes": len(json.dumps(sample, separators=(",", ":"))),
               "fields": list(sample)}, open(os.path.join(EVID, "client_payload.json"), "w"), indent=2)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true", help="2 seeds (faster, noisier)")
    ap.add_argument("--workers", type=int, default=os.cpu_count())
    a = ap.parse_args()
    seeds = (1, 2) if a.quick else (1, 2, 3, 4, 5)
    os.makedirs(EVID, exist_ok=True)
    t0 = time.time()
    with Pool(a.workers) as pool:
        print("[1/6] calibrating thresholds on benign traffic (seeds 101-105)")
        th = phase_calibrate(pool)
        print(json.dumps(th, indent=1))
        print(f"[2/6] main comparison: {len(SCENARIOS)} scenarios x {len(DEFENSES)} defenses x {len(seeds)} seeds "
              f"({time.time() - t0:.0f}s)")
        phase_main(pool, th, seeds)
        print(f"[3/6] ROC analysis in monitor mode ({time.time() - t0:.0f}s)")
        comps = phase_roc(pool, seeds)
        print(f"[4/6] learned weights, leave-one-attack-out ({time.time() - t0:.0f}s)")
        phase_learned(pool, comps)
        print(f"[5/6] stress sweeps ({time.time() - t0:.0f}s)")
        phase_sweeps(pool, th, seeds[:3])
    print(f"[6/6] cost measurements ({time.time() - t0:.0f}s)")
    phase_costs(th)
    print(f"Done in {time.time() - t0:.0f}s. Results in evidence/")


if __name__ == "__main__":
    main()
