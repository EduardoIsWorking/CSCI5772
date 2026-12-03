"""Turn evidence/*.csv into the figures used in the report and the notebook.

    python scripts/make_plots.py
"""
from __future__ import annotations

import csv
import json
import os
import textwrap

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt   # noqa: E402
import numpy as np                # noqa: E402

EVID = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "evidence")
FIG = os.path.join(EVID, "figures")

COL = {"none": "#8a8984", "rate_limit": "#eb6834", "captcha_all": "#e87ba4", "attest_gate": "#6250d6",
       "device_only": "#1baf7a", "behavior_only": "#eda100", "botshield_v1": "#86b6ef", "botshield": "#2a78d6"}
LABEL = {"none": "No defense", "rate_limit": "Rate limit", "captcha_all": "CAPTCHA on every checkout",
         "attest_gate": "Attestation gate", "device_only": "Device-only (D)", "behavior_only": "Behavior-only (B)",
         "botshield_v1": "BotShield v1 (progress)", "botshield": "BotShield (final)"}
SHORT = {"single_bot": "S1 single script", "multi_acct_same_device": "S2 many accts, 1 emulator",
         "rotating_ids": "S3 rotated/spoofed IDs", "high_freq_monitor": "S4 0.1 s polling",
         "parallel_checkout": "S5 parallel checkout", "timing_mimicry": "S6 emulators, human timing",
         "phone_farm_rotation": "S7 phone farm, ID rotation", "phone_farm_scripted": "S8 mixed phones, scripted",
         "phone_farm_mimicry": "S9 identical phones, human timing",
         "adaptive_farm": "S10 adaptive farm (robot taps)"}
INK, INK2, GRID, SURF = "#0b0b0b", "#52514e", "#e4e3df", "#fcfcfb"

plt.rcParams.update({"font.size": 9, "axes.edgecolor": GRID, "axes.labelcolor": INK2, "xtick.color": INK2,
                     "ytick.color": INK2, "axes.spines.top": False, "axes.spines.right": False,
                     "figure.facecolor": SURF, "axes.facecolor": SURF, "savefig.facecolor": SURF,
                     "axes.titlecolor": INK, "axes.titlesize": 10, "axes.titlelocation": "left"})


def load(name):
    return list(csv.DictReader(open(os.path.join(EVID, name))))


def f(x):
    try:
        return float(x)
    except (TypeError, ValueError):
        return float("nan")


def xlab(s):
    """Two-line tick label: 'S6' then the wrapped description."""
    sid, desc = SHORT[s].split(" ", 1)
    return sid + "\n" + textwrap.fill(desc, 15)


def save(fig, name):
    fig.tight_layout()
    fig.savefig(os.path.join(FIG, name), dpi=160)
    plt.close(fig)


def grid(ax, axis="y"):
    for a in (("x", "y") if axis == "both" else (axis,)):
        getattr(ax, f"{a}axis").grid(True, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)


# ---------------------------------------------------------------- 1. heatmap of the main result
def fig_heatmap():
    rows = load("results_summary.csv")
    defs = ["none", "rate_limit", "captcha_all", "attest_gate", "device_only", "behavior_only",
            "botshield_v1", "botshield"]
    scs = list(SHORT)
    M = np.array([[100 * f(next(r["bot_share"] for r in rows if r["scenario"] == s and r["defense"] == d))
                   for d in defs] for s in scs])
    fig, ax = plt.subplots(figsize=(10, 5.2))
    cmap = matplotlib.colors.LinearSegmentedColormap.from_list("blue", ["#f4f8fd", "#86b6ef", "#2a78d6", "#0d366b"])
    im = ax.imshow(M, cmap=cmap, vmin=0, vmax=45, aspect="auto")
    for i in range(len(scs)):
        for j in range(len(defs)):
            v = M[i, j]
            ax.text(j, i, f"{v:.0f}%", ha="center", va="center", fontsize=8,
                    color="white" if v > 25 else INK)
    ax.set_xticks(range(len(defs)), [LABEL[d].replace(" (", "\n(").replace("CAPTCHA on every", "CAPTCHA on\nevery")
                                     for d in defs], fontsize=8)
    ax.set_yticks(range(len(scs)), [SHORT[s] for s in scs], fontsize=8)
    ax.tick_params(length=0)
    for sp in ax.spines.values():
        sp.set_visible(False)
    ax.set_title("Share of the 150 units bought by bots (mean of 5 seeds; lower is better)")
    cb = fig.colorbar(im, ax=ax, fraction=0.025, pad=0.01)
    cb.outline.set_visible(False)
    cb.ax.tick_params(colors=INK2, labelsize=7)
    save(fig, "fig1_bot_share_heatmap.png")


# ---------------------------------------------------------------- 2. ablation at matched FPR
def fig_ablation():
    rows = load("roc_points.csv")
    dets = ["device_only", "behavior_only", "botshield_v1", "botshield"]
    scs = list(SHORT)
    x = np.arange(len(scs))
    w = 0.8 / len(dets)
    fig, ax = plt.subplots(figsize=(11, 4.1))
    for i, d in enumerate(dets):
        v = [100 * f(next(r["tpr_at_fpr_2pct"] for r in rows if r["scenario"] == s and r["detector"] == d))
             for s in scs]
        ax.bar(x + (i - 1.5) * w, v, w - 0.02, color=COL[d], label=LABEL[d], edgecolor=SURF, linewidth=1)
    ax.set_xticks(x, [xlab(s) for s in scs], fontsize=7)
    ax.set_ylabel("Bot accounts detected (%)")
    ax.set_ylim(0, 112)
    grid(ax)
    ax.legend(ncol=4, frameon=False, fontsize=8, loc="upper left", bbox_to_anchor=(0, 1.12))
    ax.set_title("Detection at a fixed 2% benign false-positive rate (monitor mode, 5 seeds)", pad=22)
    save(fig, "fig2_ablation_detection.png")


# ---------------------------------------------------------------- 3. ROC curves
def fig_roc():
    rows = load("roc_curves.csv")
    scs = ["timing_mimicry", "phone_farm_scripted", "phone_farm_mimicry", "adaptive_farm"]
    fig, axes = plt.subplots(1, 4, figsize=(11.5, 3.2), sharey=True)
    for ax, s in zip(axes, scs):
        for d in ["device_only", "behavior_only", "botshield_v1", "botshield"]:
            pts = [(f(r["fpr"]), f(r["tpr"])) for r in rows if r["scenario"] == s and r["detector"] == d]
            pts.sort()
            ax.plot([p[0] for p in pts], [p[1] for p in pts], color=COL[d], lw=2 if d == "botshield" else 1.4,
                    label=LABEL[d])
        ax.axvline(0.02, color=INK2, lw=0.8, ls=":")
        ax.set_xscale("symlog", linthresh=0.01)
        ax.set_xlim(0, 1)
        ax.set_xticks([0, 0.01, 0.02, 0.05, 0.2, 1], ["0", "1%", "2%", "5%", "20%", "100%"], fontsize=7)
        ax.set_title(SHORT[s], fontsize=9)
        ax.set_xlabel("Benign accounts flagged")
        grid(ax, "both")
    axes[0].set_ylabel("Bot accounts detected")
    axes[0].legend(frameon=False, fontsize=7, loc="lower right")
    save(fig, "fig3_roc_curves.png")


# ---------------------------------------------------------------- 4. cost to legitimate users
def fig_benign_cost():
    rows = load("results_summary.csv")
    defs = ["rate_limit", "captcha_all", "attest_gate", "device_only", "behavior_only", "botshield_v1", "botshield"]
    ben = {r["defense"]: r for r in rows if r["scenario"] == "benign_only"}
    metrics = [("benign_throttled", "Slowed down"), ("benign_challenged", "Challenged at checkout"),
               ("benign_blocked", "Blocked"), ("benign_rate_limited", "Rate-limited (429)")]
    fig, ax = plt.subplots(figsize=(9, 3.4))
    x = np.arange(len(metrics))
    w = 0.84 / len(defs)
    for i, d in enumerate(defs):
        v = [100 * f(ben[d][m]) for m, _ in metrics]
        bars = ax.bar(x + (i - (len(defs) - 1) / 2) * w, v, w - 0.015, color=COL[d], label=LABEL[d], edgecolor=SURF)
        if d in ("captcha_all", "botshield"):
            for b_, val in zip(bars, v):
                ax.text(b_.get_x() + b_.get_width() / 2, val + 1, f"{val:.1f}", ha="center", fontsize=7, color=INK2)
    ax.set_xticks(x, [l for _, l in metrics])
    ax.set_ylabel("% of 400 legitimate shoppers")
    grid(ax)
    ax.set_title("Friction for legitimate shoppers during a drop with no attacker (5 seeds)")
    ax.legend(frameon=False, fontsize=7, ncol=2)
    save(fig, "fig4_benign_cost.png")


# ---------------------------------------------------------------- 5. attack strength / solver / inventory
def fig_sweeps():
    fig, axes = plt.subplots(1, 3, figsize=(11.5, 3.4))
    st = load("sweep_attack_strength.csv")
    ax = axes[0]
    for d, lw, lab in (("rate_limit", 4, "Rate limit"), ("attest_gate", 1.5, "Attestation gate (same as rate limit)"),
                       ("botshield_v1", 1.5, LABEL["botshield_v1"]), ("botshield", 1.5, LABEL["botshield"])):
        pts = sorted((f(r["x"]), 100 * f(r["bot_share"])) for r in st
                     if r["scenario"] == "phone_farm_mimicry" and r["defense"] == d)
        ax.plot(*zip(*pts), marker="o", ms=4, color=COL[d], lw=lw, label=lab)
    ax.set_xlabel("Bot accounts in the farm")
    ax.set_ylabel("% of inventory bought by bots")
    ax.set_title("S9: attack strength")
    ax.legend(frameon=False, fontsize=7)
    grid(ax, "both")

    sv = load("sweep_solver.csv")
    ax = axes[1]
    for d, ls in (("captcha_all", "-"), ("botshield_v1", "-"), ("botshield", "-")):
        for sc, mk in (("phone_farm_scripted", "o"), ("phone_farm_mimicry", "s")):
            pts = sorted((f(r["x"]), 100 * f(r["bot_share"])) for r in sv if r["scenario"] == sc and r["defense"] == d)
            ax.plot(*zip(*pts), marker=mk, ms=4, color=COL[d], ls=ls,
                    label=f"{LABEL[d]}, {SHORT[sc].split(' ')[0]}")
    ax.set_xlabel("Attacker's CAPTCHA pass rate")
    ax.set_title("S8/S9: challenge-solving ability")
    ax.legend(frameon=False, fontsize=6.5)
    grid(ax, "both")

    inv = load("sweep_inventory.csv")
    ax = axes[2]
    for d in ("rate_limit", "botshield"):
        for sc, mk in (("timing_mimicry", "o"), ("phone_farm_mimicry", "s")):
            pts = sorted((f(r["x"]), 100 * f(r["bot_share"])) for r in inv if r["scenario"] == sc and r["defense"] == d)
            ax.plot(*zip(*pts), marker=mk, ms=4, color=COL[d], label=f"{LABEL[d]}, {SHORT[sc].split(' ')[0]}")
    ax.set_xscale("log")
    ax.set_xticks([50, 150, 500], ["50", "150", "500"])
    ax.xaxis.set_minor_formatter(matplotlib.ticker.NullFormatter())
    ax.set_xlabel("Units in the drop")
    ax.set_title("Inventory size")
    ax.legend(frameon=False, fontsize=7)
    grid(ax, "both")
    save(fig, "fig5_stress_sweeps.png")


# ---------------------------------------------------------------- 6. attestation outage
def fig_outage():
    rows = load("sweep_outage.csv")
    pc = {"open": "#eb6834", "soft": "#2a78d6", "closed": "#6250d6"}
    pl = {"open": "Fail-open (score 0)", "soft": "Fail-soft (score 0.5)", "closed": "Fail-closed (score 1)"}
    fig, axes = plt.subplots(1, 2, figsize=(9, 3.2))
    for pol in ("open", "soft", "closed"):
        b = sorted((f(r["x"]), 100 * f(r["false_positive_rate"])) for r in rows
                   if r["scenario"] == "benign_only" and r["policy"] == pol)
        a = sorted((f(r["x"]), 100 * f(r["bot_share"])) for r in rows
                   if r["scenario"] == "timing_mimicry" and r["policy"] == pol)
        axes[0].plot(*zip(*b), marker="o", ms=4, color=pc[pol], label=pl[pol])
        axes[1].plot(*zip(*a), marker="o", ms=4, color=pc[pol], label=pl[pol])
    axes[0].set_title("Legitimate shoppers flagged")
    axes[0].set_ylabel("% of benign accounts")
    axes[1].set_title("S6 emulator farm: inventory captured")
    axes[1].set_ylabel("% of units bought by bots")
    axes[1].set_ylim(0, 10)   # differences are 1-2 units out of 150: keep the scale honest
    for ax in axes:
        ax.set_xlabel("Attestation-service failure rate")
        grid(ax, "both")
    axes[0].legend(frameon=False, fontsize=7)
    save(fig, "fig6_attestation_outage.png")


# ---------------------------------------------------------------- 7. benign distribution shift
def fig_shift():
    rows = load("sweep_benign_shift.csv")
    dets = ["device_only", "behavior_only", "botshield_v1", "botshield"]
    conds = sorted({(f(r["enthusiast_p"]), f(r["new_phone_p"])) for r in rows})
    fig, ax = plt.subplots(figsize=(8, 3.2))
    x = np.arange(len(conds))
    w = 0.8 / len(dets)
    for i, d in enumerate(dets):
        v = [100 * f(next(r["false_positive_rate"] for r in rows if r["defense"] == d
                          and f(r["enthusiast_p"]) == e and f(r["new_phone_p"]) == n)) for e, n in conds]
        ax.bar(x + (i - 1.5) * w, v, w - 0.02, color=COL[d], label=LABEL[d], edgecolor=SURF)
    ax.axhline(2, color=INK2, lw=0.8, ls=":")
    ax.text(len(conds) - 0.5, 2.15, "2% budget", fontsize=7, color=INK2, ha="right")
    ax.set_xticks(x, [f"{int(e*100)}% fast\n{int(n*100)}% new phones" for e, n in conds], fontsize=7.5)
    ax.set_ylabel("Benign accounts flagged (%)")
    ax.set_title("Thresholds calibrated at 20% fast / 10% new phones, tested on shifted crowds")
    grid(ax)
    ax.legend(frameon=False, fontsize=7, ncol=2)
    save(fig, "fig7_benign_shift.png")


# ---------------------------------------------------------------- 8. learned weights
def fig_learned():
    rows = load("lr_loao.csv")
    scs = list(SHORT)
    x = np.arange(len(scs))
    fig, ax = plt.subplots(figsize=(11, 3.3))
    for i, (m, c) in enumerate((("hand-set v2", "#2a78d6"), ("learned (LOAO)", "#eb6834"))):
        v = [100 * f(next(r["tpr_at_fpr_2pct"] for r in rows if r["held_out_attack"] == s and r["model"] == m))
             for s in scs]
        ax.bar(x + (i - 0.5) * 0.38, v, 0.36, color=c, edgecolor=SURF,
               label="Hand-set weights (documented)" if i == 0 else "Logistic regression, attack held out of training")
    ax.set_xticks(x, [xlab(s) for s in scs], fontsize=7)
    ax.set_ylabel("Detected at 2% FPR (%)")
    ax.set_ylim(0, 112)
    grid(ax)
    ax.legend(frameon=False, fontsize=8, ncol=2, loc="upper left", bbox_to_anchor=(0, 1.12))
    ax.set_title("Learned vs hand-set weights on an attack the model never saw", pad=22)
    save(fig, "fig8_learned_vs_handset.png")


# ---------------------------------------------------------------- 9. score space
def fig_score_space():
    rows = load("account_scores.csv")
    th = json.load(open(os.path.join(EVID, "thresholds.json")))["botshield"]["challenge"]
    show = ["timing_mimicry", "phone_farm_scripted", "phone_farm_mimicry", "adaptive_farm"]
    fig, axes = plt.subplots(1, 4, figsize=(11.5, 3.2), sharex=True, sharey=True)
    for ax, sc in zip(axes, show):
        rs = [r for r in rows if r["scenario"] == sc]
        ben = [(f(r["D"]), f(r["B"])) for r in rs if r["is_bot"] == "0"]
        bot = [(f(r["D"]), f(r["B"])) for r in rs if r["is_bot"] == "1"]
        ax.scatter(*zip(*ben), s=9, color="#8a8984", alpha=0.45, label="Legitimate accounts", linewidths=0)
        ax.scatter(*zip(*bot), s=16, color="#e34948", label="Bot accounts", edgecolors=SURF, linewidths=0.6)
        d = np.linspace(0, 0.99, 200)
        b = 1 - (1 - th) / (1 - d)
        m = b >= 0
        ax.plot(d[m], b[m], color="#2a78d6", lw=1.5, label=f"Challenge threshold R = {th:.2f}")
        ax.set_title(SHORT[sc], fontsize=9)
        ax.set_xlim(-0.02, 0.8)
        ax.set_ylim(-0.02, 0.8)
        grid(ax, "both")
        ax.set_xlabel("Device score D")
    axes[0].set_ylabel("Behavior score B")
    axes[0].legend(frameon=False, fontsize=7, loc="upper right")
    save(fig, "fig9_score_space.png")


# ---------------------------------------------------------------- 10. cost vs scale
def fig_costs():
    rows = load("costs.csv")
    fig, axes = plt.subplots(1, 2, figsize=(9, 3.1))
    for d in ("rate_limit", "botshield"):
        rs = sorted((int(r["accounts"]), r) for r in rows if r["defense"] == d)
        xs = [a for a, _ in rs]
        axes[0].plot(xs, [f(r["latency_us_mean"]) for _, r in rs], marker="o", ms=4, color=COL[d],
                     label=f"{LABEL[d]} mean")
        axes[0].plot(xs, [f(r["latency_us_p99"]) for _, r in rs], marker="o", ms=4, color=COL[d], ls="--",
                     label=f"{LABEL[d]} p99")
        axes[1].plot(xs, [f(r["defense_state_kb"]) / 1024 for _, r in rs], marker="o", ms=4, color=COL[d],
                     label=LABEL[d])
    axes[0].set_ylabel("Microseconds per request")
    axes[0].set_title("Decision latency (pure Python, one core)")
    axes[1].set_ylabel("MB of defense state")
    axes[1].set_title("Memory held by the defense")
    for ax in axes:
        ax.set_xlabel("Accounts in the sale")
        grid(ax, "both")
        ax.legend(frameon=False, fontsize=7)
    save(fig, "fig10_costs.png")


if __name__ == "__main__":
    os.makedirs(FIG, exist_ok=True)
    for fn in (fig_heatmap, fig_ablation, fig_roc, fig_benign_cost, fig_sweeps, fig_outage, fig_shift,
               fig_learned, fig_score_space, fig_costs):
        try:
            fn()
        except FileNotFoundError as e:
            print(f"  skipped {fn.__name__}: {e.filename} not found (run scripts/run_experiments.py first)")
    print(f"Figures written to {os.path.relpath(FIG)}")
