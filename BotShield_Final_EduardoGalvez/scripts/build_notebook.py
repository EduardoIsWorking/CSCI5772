"""Build BotShield_Presentation.ipynb: a self-contained notebook holding ALL of the
implementation (copied from the botshield/ package) plus the live demo and results.

    python scripts/build_notebook.py

The package stays the single source of truth: edit botshield/*.py, then rebuild.
The notebook does not import the package, so it runs on its own.
"""
from __future__ import annotations

import os
import re

import nbformat as nbf

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
PKG = os.path.join(ROOT, "botshield")
OUT = os.path.join(ROOT, "BotShield_Presentation.ipynb")

# dependency order
MODULES = ["attestation", "core", "agents", "scenarios", "features", "defenses", "sim", "calibrate"]


def module_source(name: str) -> str:
    src = open(os.path.join(PKG, f"{name}.py"), encoding="utf-8").read()
    src = re.sub(r"^from __future__ import annotations\n", "", src, flags=re.M)
    src = re.sub(r"^from \.\w+ import \([^)]*\)\n", "", src, flags=re.M | re.S)   # multi-line relative imports
    src = re.sub(r"^from \.\w+ import [^\n]*\n", "", src, flags=re.M)              # single-line relative imports
    src = re.sub(r'\nif __name__ == "__main__":\n(    .*\n?)+', "\n", src)          # CLI entry points
    return f"# ===== botshield/{name}.py =====\n" + src.strip() + "\n"


cells = []
md = lambda s: cells.append(nbf.v4.new_markdown_cell(s.strip()))
code = lambda s: cells.append(nbf.v4.new_code_cell(s.strip()))

md("""
# BotShield: stopping scalping bots in a mobile shopping app
**CSCI 4772/5772 Final Project · Eduardo Galvez (individual project)**

Run top to bottom (**Run All**, about 2–3 minutes). The notebook is self-contained: every line of the
system is in the cells below.

**Story:** problem → threat model → solution → implementation → normal run → attack → defense → results → limitations
""")

md("""
## 1. Problem and motivation
During a limited product drop (a console bundle, sneakers, concert tickets), automated buyers grab the
inventory in seconds and resell it. OWASP names this **OAT-005 Scalping**. Imperva's 2025 Bad Bot Report puts
bad bots at **37% of all internet traffic**, and the FTC has been suing ticket brokers under the BOTS Act.
Most shopping now happens in **mobile apps**, where bots run on emulators or racks of real phones (phone farms).
""")

md("""
## 2. Threat model
| | |
|---|---|
| **Protected assets** | limited inventory; fair access for real customers |
| **Trust boundary** | the phone and app are attacker-controlled; the server and the platform attestation service are trusted |
| **Attacker goal** | buy as much of the drop as possible, past the 2-per-account limit |
| **Capabilities** | many accounts · emulators or real phone farms · rotate/spoof device IDs · proxies · human-like timing · touch injection · paid CAPTCHA solving |
| **Assumptions** | attacker cannot extract hardware attestation keys or forge platform signatures |
| **Out of scope** | payment fraud, account takeover, server compromise, resale |
""")

md("""
## 3. Solution and contribution
BotShield scores every request in two independent views and combines them:

* **Device score D**: is this a *genuine, uniquely owned phone*? Signals: hardware attestation, many app IDs on one
  hardware key, many accounts per device, device age, motion-sensor liveness, subnet density, and **cohort**
  (many identical phones first seen the same day).
* **Behavior score B**: does the account *act like a person in the app*? Signals: request rate, timing regularity,
  reaction speed when stock appears, skipped screens, missing touches, and **tap mismatch** (touches that don't
  produce the accelerometer "bump" a real finger causes).

$$R = 1-(1-D)(1-B)$$

Thresholds are calibrated **only on legitimate traffic**. Responses are graduated: slow down → challenge → block.
The contribution is the mobile-specific combination: attestation anchors identity so rotating IDs stops helping,
and the two phone-farm signals catch attacks that attestation alone cannot.
""")

md("""
## 4. Implementation
The full system: simulated attestation, store backend, shoppers and bots, the attack scenarios, the risk score,
defenses, simulator and calibration. **Run these cells; you can collapse them while presenting.**
""")
for m in MODULES:
    code(module_source(m))

code("""
# Calibrate thresholds on legitimate traffic only (seeds 101-102; evaluation uses other seeds)
import json, time
t0 = time.time()
TH = calibrate(seeds=(101, 102))
print(json.dumps(TH, indent=1))
print(f"calibrated in {time.time() - t0:.0f}s")

def show(rows):
    print(f"{'defense':28s}{'bots got':>10s}{'humans got':>12s}{'bots detected':>15s}{'benign flagged':>16s}{'us/req':>8s}")
    for label, r in rows:
        det = "n/a" if r["detection_rate"] != r["detection_rate"] else f"{100*r['detection_rate']:.0f}%"
        print(f"{label:28s}{r['bot_units']:>6d}/{r['inventory']}{r['human_units']:>12d}{det:>15s}"
              f"{100*r['false_positive_rate']:>15.1f}%{r['latency_us_mean']:>8.1f}")
""")

md("## 5. Normal operation (no attacker)")
code("""
for k, v in SCENARIOS.items():
    print(f"{k:24s} {v}")
print()
show([("no defense", run("benign_only", "none", 1)),
      ("BotShield (final)", run("benign_only", "botshield", 1, TH["botshield"]))])
""")

md("""
## 6. Attack: S6, 30 emulators with human-like timing
Conventional defenses fail: the rate limiter never triggers, and a CAPTCHA on every checkout slows the bots
but taxes every real shopper.
""")
code("""
S = "timing_mimicry"
show([("no defense", run(S, "none", 1)),
      ("rate limit", run(S, "rate_limit", 1)),
      ("CAPTCHA on every checkout", run(S, "captcha_all", 1))])
""")

md("## 7. Defense")
code("""
show([("attestation gate", run(S, "attest_gate", 1)),
      ("device-only", run(S, "device_only", 1, TH["device_only"])),
      ("behavior-only", run(S, "behavior_only", 1, TH["behavior_only"])),
      ("BotShield (final)", run(S, "botshield", 1, TH["botshield"]))])
""")

md("""
### Where attestation alone fails: real phones
S8 uses real, clean phones with scripted checkout. S9 uses a shelf of identical bulk-bought phones driven by
touch injection with human-like timing. Both pass attestation.
""")
code("""
for S2 in ("phone_farm_scripted", "phone_farm_mimicry"):
    print(SCENARIOS[S2])
    show([("attestation gate", run(S2, "attest_gate", 1)),
          ("device-only", run(S2, "device_only", 1, TH["device_only"])),
          ("behavior-only", run(S2, "behavior_only", 1, TH["behavior_only"])),
          ("BotShield v1 (progress check)", run(S2, "botshield_v1", 1, TH["botshield_v1"])),
          ("BotShield (final)", run(S2, "botshield", 1, TH["botshield"]))])
    print()
""")

md("### Why: one bot account's score, component by component")
code("""
m = run("phone_farm_mimicry", "botshield", 1)               # monitor mode: score, don't act
bot_acct = next(a for a, (c, b) in m["_comps"].items() if b)
ben = sorted(((s, a) for a, (s, D, B, b) in m["_scores"].items() if not b), reverse=True)
ben_acct = ben[len(ben) // 50][1]                            # a legitimate shopper at the 98th percentile
w = WEIGHTS["v2"]
for label, acct in (("bot", bot_acct), ("legit, 98th pct", ben_acct)):
    c = m["_comps"][acct][0]
    D = sum(w["device"][k] * c[k] for k in DEVICE_COMPONENTS)
    B = sum(w["behavior"][k] * c[k] for k in BEHAVIOR_COMPONENTS)
    top = sorted(((w["device"].get(k, 0) + w["behavior"].get(k, 0)) * v, k) for k, v in c.items())[-3:]
    print(f"{label:16s} D={D:.2f}  B={B:.2f}  R={1-(1-D)*(1-B):.2f}   biggest contributors: "
          + ", ".join(f"{k}={v:.2f}" for v, k in reversed(top) if v > 0))
print(f"challenge threshold R >= {TH['botshield']['challenge']:.3f}")
""")

md("""
## 8. Key quantitative results
Below is a live mini-run over every scenario (`N_SEEDS` seeds; the report uses 5 seeds plus the stress sweeps from
`scripts/run_experiments.py`).
""")
code("""
import statistics
N_SEEDS = 2
DEFS = ["rate_limit", "captcha_all", "attest_gate", "botshield_v1", "botshield"]
t0 = time.time()
table = {}
for sc in SCENARIOS:
    for d in DEFS:
        rs = [run(sc, d, s, TH.get(d)) for s in range(1, N_SEEDS + 1)]
        table[sc, d] = (statistics.fmean(r["bot_share"] for r in rs),
                        statistics.fmean(r["benign_challenged"] + r["benign_blocked"] for r in rs),
                        statistics.fmean(r["latency_us_mean"] for r in rs))
print(f"{len(SCENARIOS) * len(DEFS) * N_SEEDS} runs in {time.time() - t0:.0f}s\\n")
print(f"{'% of inventory bought by bots':34s}" + "".join(f"{d:>14s}" for d in DEFS))
for sc in SCENARIOS:
    name = SCENARIOS[sc].split(":")[0] if ":" in SCENARIOS[sc] else "no attacker"
    print(f"{name:34s}" + "".join(f"{100*table[sc, d][0]:>13.0f}%" for d in DEFS))
print(f"{'legit shoppers challenged/blocked':34s}" + "".join(f"{100*table['benign_only', d][1]:>13.1f}%" for d in DEFS))
print(f"{'decision latency (us/request)':34s}" + "".join(f"{table['benign_only', d][2]:>14.1f}" for d in DEFS))
""")

code("""
import matplotlib.pyplot as plt
import numpy as np
scs = [s for s in SCENARIOS if s != "benign_only"]
M = np.array([[100 * table[s, d][0] for d in DEFS] for s in scs])
fig, ax = plt.subplots(figsize=(8.5, 4.6))
im = ax.imshow(M, cmap="Blues", vmin=0, vmax=45, aspect="auto")
for i in range(len(scs)):
    for j in range(len(DEFS)):
        ax.text(j, i, f"{M[i, j]:.0f}%", ha="center", va="center", fontsize=8,
                color="white" if M[i, j] > 25 else "black")
ax.set_xticks(range(len(DEFS)), ["Rate limit", "CAPTCHA\\nevery checkout", "Attestation\\ngate",
                                 "BotShield v1", "BotShield\\nfinal"], fontsize=8)
ax.set_yticks(range(len(scs)), [SCENARIOS[s][:46] for s in scs], fontsize=7.5)
ax.set_title("Share of inventory bought by bots (lower is better)", loc="left")
plt.colorbar(im, fraction=0.03); plt.tight_layout(); plt.show()
""")

code("""
# Full 5-seed figures from scripts/run_experiments.py + scripts/make_plots.py, if present next to this notebook
import os
from IPython.display import Image, display
figdir = os.path.join("evidence", "figures")
for name in ("fig2_ablation_detection.png", "fig4_benign_cost.png", "fig5_stress_sweeps.png"):
    p = os.path.join(figdir, name)
    if os.path.exists(p):
        display(Image(p))
    else:
        print("not found (optional):", p)
""")

md("""
## 9. Limitations and lesson learned
**S10, the adaptive farm, evades every detector.** It uses diverse aged phones enrolled months apart,
robotic tappers that produce real finger impulses, and human timing. At that point the attacker pays for
hardware and robots close to the cost of hiring people, which is the honest end state of the arms race.
Purchase limits and queues remain necessary.
""")
code("""
show([("rate limit", run("adaptive_farm", "rate_limit", 1)),
      ("BotShield (final)", run("adaptive_farm", "botshield", 1, TH["botshield"]))])
print()
print("Attestation service down 30% of the time - what should the score assume?")
for pol in ("open", "soft", "closed"):
    b = run("benign_only", "botshield", 1, TH["botshield"], outage_p=0.3, outage_policy=pol)
    a = run("timing_mimicry", "botshield", 1, TH["botshield"], outage_p=0.3, outage_policy=pol)
    print(f"  fail-{pol:6s}  legit shoppers flagged {100*b['false_positive_rate']:4.1f}%   "
          f"S6 bots got {a['bot_units']}/{a['inventory']}")
""")

md("""
**Lesson learned:** every single signal has an attacker-chosen blind spot. Timing mimicry beats behavior,
and real phones beat attestation. A defense only holds when the views are *independent*, so beating one
doesn't beat the other. Calibrating on legitimate traffic, including the drop-time rush, is what keeps it
usable.

## 10. Contributions
Individual project: threat model, simulator, attacks, detector, evaluation and report by Eduardo Galvez.
""")

nb = nbf.v4.new_notebook()
nb["cells"] = cells
nb["metadata"]["kernelspec"] = {"name": "python3", "display_name": "Python 3", "language": "python"}
nb["metadata"]["language_info"] = {"name": "python"}
nbf.write(nb, OUT)
print("wrote", os.path.relpath(OUT))
