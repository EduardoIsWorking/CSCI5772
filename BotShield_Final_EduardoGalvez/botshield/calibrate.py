"""Calibrate each detector's thresholds on benign-only traffic.

No attacker labels are used: thresholds are the score quantiles of benign
accounts (drop-time rushers, enthusiasts, shared household phones, carrier
NAT, campus networks, rooted and brand-new phones) at fixed false-positive
budgets.  Calibration seeds are disjoint from evaluation seeds.
"""
from __future__ import annotations

import json

from .sim import run

CAL_SEEDS = (101, 102, 103)
BUDGET = {"throttle": 0.95, "challenge": 0.98}   # benign quantiles (FP budgets)
BLOCK_MARGIN = 0.05   # hard block only above every benign calibration score + margin


def _q(xs, q):
    """Smallest threshold t with  #(benign scores >= t) <= (1-q)*n.

    Scores take few distinct values (components are coarse), so a plain quantile
    can land on a tie and flag far more than the budget.  This keeps the
    calibration-set false-positive rate at or below the budget.
    """
    xs = sorted(xs, reverse=True)
    allowed = (1 - q) * len(xs)
    thr = xs[0] + 1e-6
    i = 0
    while i < len(xs):
        v = xs[i]
        j = i
        while j < len(xs) and xs[j] == v:
            j += 1
        if j > allowed:          # including this value would exceed the budget
            return v + 1e-6
        thr = v
        i = j
    return thr


def thresholds_from_scores(scores) -> dict:
    """Turn a list of benign max-scores into throttle/challenge/block thresholds."""
    th = {k: round(_q(scores, q), 6) for k, q in BUDGET.items()}
    th["block"] = round(max(scores) + BLOCK_MARGIN, 6)
    return th


def calibrate(defenses=("device_only", "behavior_only", "botshield_v1", "botshield"), seeds=CAL_SEEDS) -> dict:
    out = {}
    for d in defenses:
        scores = []
        for s in seeds:
            r = run("benign_only", d, s)        # thresholds = inf -> monitor only
            scores += [v[0] for v in r["_scores"].values()]
        out[d] = thresholds_from_scores(scores)
    return out


if __name__ == "__main__":
    print(json.dumps(calibrate(), indent=2))
