# BotShield: stopping scalping bots in a mobile shopping app

**CSCI 4772/5772 Final Project · Eduardo Galvez (individual)**

BotShield protects limited product drops in a mobile shopping app. It combines a **device score** anchored to
hardware-backed attestation with an **in-app behavior score**:

> R = 1 − (1 − D)(1 − B)

Responses are graduated (slow down → challenge → block), and thresholds are calibrated on legitimate
traffic only. Everything runs in a reproducible discrete-event testbed: 400 simulated shoppers, a realistic
drop-time rush, and 10 attacks, from a single script up to an adaptive phone farm.

| | |
|---|---|
| **Report** | `FINAL_REPORT.md` (export to PDF) |
| **Presentation** | `BotShield_Presentation.ipynb` (self-contained) + `docs/presentation_script.md` |
| **Evidence** | `evidence/` (CSVs, figures, thresholds, logs, SQLite request trace) |

**Headline result (5 seeds).** Under a rate-limit baseline, bots buy up to **40%** of the drop.
BotShield holds them to **≤ 0.5% in 9 of 10 attacks**, challenges **2.1%** of legitimate shoppers, blocks
**none**, and costs about **60 µs per request**. The adaptive farm (S10) still gets **39%**; see the report,
§8.

---

## 1. Setup

You need **Python 3.10 or newer** (developed and tested on Python 3.13, Linux; the progress-check version also ran on Windows).

- The **system itself uses only the standard library**.
- `numpy` and `matplotlib` are needed for plots and the learned-weight analysis.
- `jupyter` is needed for the notebook.

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate      macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
```

On Windows, use `py` in place of `python` if `python` isn't found. Nothing needs configuring: there are no
keys, accounts or network access. The attestation "root key" is a labelled simulation constant in
`botshield/attestation.py`.

## 2. Run it

| What | Command | Time |
|---|---|---|
| Normal system → attack → defenses, narrated | `python scripts/demo.py` | ~5 s |
| Another attack | `python scripts/demo.py --scenario phone_farm_mimicry` (list: `--list`) | ~5 s |
| Tests (12) | `python tests/test_botshield.py` or `python -m pytest -q` | ~15 s |
| **All report results** | `python scripts/run_experiments.py` (`--quick` for 2 seeds) | ~6 min on 2 cores |
| Figures | `python scripts/make_plots.py` | ~10 s |
| Presentation notebook | open `BotShield_Presentation.ipynb` → **Run All** | ~70 s |
| Rebuild the notebook from the package | `python scripts/build_notebook.py` | 1 s |

**Normal system only:** `run("benign_only", "none", 1)`.
**An attack against a defense:** `run("<scenario>", "<defense>", seed, thresholds)`.

**Turning the defense on or off.** Choose the defense name passed to `run()` / the demo:

- Baselines: `none`, `rate_limit`, `captcha_all`, `attest_gate`
- Ablations: `device_only`, `behavior_only`, `botshield_v1`
- Proposed: `botshield`

With `thresholds=None`, a score-based defense runs in **monitor mode**: it scores but never acts. Monitor
mode is used for calibration and ROC.

```python
from botshield.sim import run
from botshield.calibrate import calibrate
th = calibrate()                                   # benign-only calibration
print(run("phone_farm_mimicry", "botshield", 1, th["botshield"]))
```

## 3. Expected output

`python scripts/demo.py` (S6, seed 1) prints the following. Your latencies will differ.

```
[2] ATTACK: S6: 30 emulators with human-like timing, injected touches, synthesized sensors
  rate limit                   bots got  57/150  humans got  93   bots detected    0%
  CAPTCHA on every checkout    bots got  41/150  humans got 109   bots detected   n/a
  attestation gate             bots got   0/150  humans got 150   bots detected  100%
[3] DEFENSE
  behavior-only                bots got  59/150  humans got  91   bots detected    0%
  BotShield (final)            bots got   0/150  humans got 150   bots detected  100%   benign flagged 2.0%
```

`scripts/run_experiments.py` writes the following to `evidence/`:

| File | Contents |
|---|---|
| `thresholds.json` | calibrated thresholds |
| `results_runs.csv`, `results_summary.csv` | 11 scenarios × 8 defenses × 5 seeds |
| `roc_points.csv`, `roc_curves.csv` | matched-FPR detection, AUC |
| `account_scores.csv` | per-account D, B, R |
| `lr_loao.csv`, `learned_weights.json` | learned vs hand-set weights, leave-one-attack-out |
| `sweep_*.csv` | attack strength, CAPTCHA-solver rate, inventory size, benign shift, attestation outage |
| `costs.csv`, `client_payload.json` | latency, throughput, memory; SDK payload |
| `experiment_log.txt` | console log of the run |

`make_plots.py` writes `evidence/figures/fig1`–`fig10`. `demo.py` writes the request-level trace
`evidence/telemetry_demo.sqlite` (table `requests`).

Results are deterministic per seed. Seeds are split into calibration (101–105), training (201–203) and
evaluation (1–5).

## 4. Layout

```
botshield/            the system (standard library only)
  attestation.py      simulated hardware-backed attestation (Play Integrity / App Attest analogue)
  core.py             data types + Store (drops, purchase limit, checkout, challenges)
  agents.py           legitimate shoppers and bots (generator-based agents)
  scenarios.py        legitimate population + attacks S1-S10
  features.py         online features, device score D, behavior score B, R; weight sets v1/v2
  defenses.py         baselines, ablations, BotShield
  sim.py              discrete-event simulator, metrics, SQLite trace
  calibrate.py        tie-aware, benign-only threshold calibration
  learn.py            logistic-regression analysis (numpy)
scripts/              demo, experiments, plots, notebook builder
tests/                12 tests
evidence/             results (see above)
docs/                 presentation script; progress-check materials (progress_check/)
FINAL_REPORT.md       final report
BotShield_Presentation.ipynb   self-contained presentation notebook
```

## 5. Attacks

| ID | Name | Description |
|---|---|---|
| S1 | `single_bot` | one script, direct checkout API |
| S2 | `multi_acct_same_device` | 10 accounts on one emulator |
| S3 | `rotating_ids` | rotated and spoofed device IDs |
| S4 | `high_freq_monitor` | 0.1 s polling |
| S5 | `parallel_checkout` | 8 parallel checkouts per account |
| S6 | `timing_mimicry` | emulators with human timing |
| S7 | `phone_farm_rotation` | real phones reinstalling the app |
| S8 | `phone_farm_scripted` | mixed real phones, scripted |
| S9 | `phone_farm_mimicry` | identical bulk phones, human timing |
| S10 | `adaptive_farm` | robotic tappers, diverse aged phones, human timing |

## 6. Known limitations

- **Simulated testbed.** Traffic distributions, sensor variances and tap–motion coupling are modeling
  choices, not field measurements.
- **Attestation is simulated** with HMAC, not real Play Integrity / App Attest calls. The CAPTCHA is a pass
  probability.
- **S10 (the adaptive farm) evades every detector.**
- **Abundant stock.** With 500 units, challenged-but-not-blocked bots get through (8.7% in S6).
- **Eager crowds.** If the crowd is much faster than calibrated (60% fast shoppers), false positives roughly
  double (to about 4.3%). Recalibrate per event.
- **Scaling.** Memory is about 9 KB per account in pure Python; a large deployment would need a shared
  store.
- **Accessibility.** Assistive-technology users inject touches like bots do. Never block on touch features
  alone (report, §9).
- **No BotD comparison.** FingerprintJS BotD (browser automation) was not run, because the client here is a
  native app.

## 7. Borrowed components

No third-party code is included. The ideas behind the features come from published work, cited in the
report:

- Platform attestation: Google Play Integrity, Apple App Attest
- Behavioral touch biometrics: Touchalytics
- Tap–motion coupling: TapPrints
- Click-farm clustering: EvilHunter
- Threat taxonomy: OWASP OAT-005
