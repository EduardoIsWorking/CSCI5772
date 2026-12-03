---
title: "BotShield: Combining Hardware Attestation and In-App Behavior to Stop Scalping Bots in Mobile Commerce"
author: "Eduardo Galvez — CSCI 4772/5772 Final Project (individual), University of Colorado Denver"
date: "December 2026"
---

# Abstract

Limited product drops (game consoles, sneakers, concert tickets) are routinely bought out by automated
"scalping" bots. As shopping moves into mobile apps, the bots move with it: Android emulators, cloned app
installs, and racks of real phones (phone farms) driven by touch injection. Conventional defenses fail in
predictable ways. Rate limits miss slow, many-account attacks. CAPTCHAs are outsourced to solving services
and tax every real customer. Platform attestation stops emulators but not real phones.

BotShield scores every request from two independent views: a **device score D** anchored to hardware-backed
attestation, and a **behavior score B** built from in-app interaction. It combines them as
R = 1 − (1 − D)(1 − B) and responds in steps (slow down → challenge → block), with thresholds calibrated
only on legitimate traffic. Two phone-farm signals were added for the final version: **hardware cohorts**
(many identical phones first seen on the same day) and **tap mismatch** (touches that lack the
accelerometer impulse a real finger produces).

The evaluation is a discrete-event testbed: 400 simulated shoppers, a realistic drop-time rush, 10 attack
scenarios, 8 defenses and 5 seeds, plus stress sweeps and cost measurements. Under the rate-limit baseline,
bots capture up to 40% of the inventory. BotShield reduces this to at most 0.5% in nine of the ten attacks,
while challenging 2.1% of legitimate shoppers and blocking none. It costs roughly 50–70 µs and about 9 KB of
state per account. A fully adaptive phone farm (diverse aged phones, robotic tappers, human timing) still
evades every detector, and this report treats it as the limit of the approach.

# 1. Introduction and Motivation

OWASP's automated-threat taxonomy defines **OAT-005 Scalping** as obtaining limited-availability goods or
services by unfair methods [1]. The problem is large and growing. Imperva's 2025 Bad Bot Report found that
automated traffic exceeded human traffic for the first time in a decade, at 51% of all web traffic. It put
bad bots at 37% of all internet traffic, and found that 44% of advanced bot traffic targeted APIs [2]. That
last point matters for mobile apps, which talk to backends through APIs. In the U.S., the BOTS Act
prohibits circumventing ticket sellers' security measures and purchase limits. The FTC brought its first
BOTS Act cases in 2021, reaching a proposed settlement of more than $31 million against three brokers. In
September 2025, the FTC and seven states sued Live Nation/Ticketmaster, alleging both FTC Act and BOTS Act
violations [3].

This project began with a personal failure to buy a limited console bundle that sold out in seconds. The
question it asks is narrow:

> *In a mobile shopping app, can a server-side defense keep limited inventory with real customers, using only
> signals the app and the mobile platform already provide, without making real customers pay for it?*

**Contributions.**

1. A threat model for mobile scalping that separates emulator attacks from real-phone farms. The distinction
   matters because platform attestation stops the first and not the second.
2. BotShield, a documented, interpretable risk score combining a hardware-anchored device view and an in-app
   behavior view. It includes two phone-farm features (hardware cohort and tap–motion mismatch) and
   benign-only, tie-aware threshold calibration.
3. A reproducible evaluation against three conventional baselines (rate limiting, CAPTCHA on every checkout,
   attestation gating) and four ablations (device-only, behavior-only, the progress-check detector, learned
   weights). It covers 10 attacks, attack-strength / solver / inventory sweeps, benign distribution shift,
   attestation-service outages, and latency/memory cost.
4. An explicit failure analysis, including an adaptive attacker built to defeat every feature.

# 2. Threat Model and Security Goals

**System.** A retailer's mobile app talks to the retailer's backend through `view`, `cart` and `checkout`
APIs. A limited product drops at a known time (here, 100 units at t = 60 s plus a 50-unit restock at
t = 360 s). The store already enforces a **2-per-account purchase limit**.

**Protected assets.** The limited inventory, and fair access to it for real customers.

**Trust boundaries.** The phone, the app and everything they report are **attacker-controlled**. The
retailer's backend is trusted. So is the platform's attestation service (Google Play Integrity [4] / Apple
App Attest [5]), in the sense that a valid attestation signature can only be produced with a key held in a
genuine device's secure hardware.

**Attacker goal.** Buy as many units as possible, i.e. more than the per-account limit allows a single person.

**Attacker capabilities (in scope).**

- Creates many accounts.
- Runs Android emulators or headless scripts that call the API directly.
- Runs farms of real phones and reinstalls or clones the app to rotate the app-level device ID.
- Copies other users' device IDs.
- Uses datacenter, residential or carrier proxies.
- Mimics human timing and navigation.
- Injects touches via adb or accessibility services.
- Synthesizes arbitrary sensor data on emulators.
- Pays a CAPTCHA-solving service. Human solving is a commodity sold at roughly $1 per thousand [6]; we model
  a 60% pass rate and sweep 0–100%.
- In S10, pays for robotic tappers and diverse aged hardware.

**Assumptions.**

- The attacker cannot extract hardware attestation keys from a phone.
- The attacker cannot forge platform signatures.
- On a non-rooted, attested phone, motion-sensor readings come from the real sensor, because faking them
  system-wide requires root, which degrades the attestation verdict [4].

**Out of scope.** Payment fraud, account takeover, compromise of the retailer's servers, insider abuse, and
the resale market itself.

**Security goals.**

- **G1** Bots capture a small share of the drop.
- **G2** At most about 2% of legitimate shoppers see any friction beyond a short delay, and none are blocked.
- **G3** Bots are flagged before or soon after the drop opens.
- **G4** Decisions are cheap enough to run on every request.

# 3. Related and Existing Approaches

**Rate limiting and IP reputation.** Standard API protection limits requests per account or per network.
This is effective against brute-force polling. It is blind to many-account attacks that stay under the
limit, and it is weakened by carrier NAT, where many real users share an address.

**CAPTCHAs.** These are widely deployed at checkout, but the solving market turns them into a per-solve fee
for the attacker [6], while every legitimate customer pays in friction. We evaluate "CAPTCHA on every
checkout" as a baseline.

**Platform attestation.** Play Integrity returns a device-recognition verdict. MEETS_DEVICE_INTEGRITY
indicates a genuine, certified Android device. MEETS_BASIC_INTEGRITY is the weakest tier: rooted devices can
receive it, and since Android 13 it requires hardware-backed key attestation [4]. Apple's App Attest lets a
server verify that requests come from a legitimate instance of its app on a genuine Apple device [5].
Vendors recommend acting on these verdicts. We evaluate an **attestation gate** (block when attestation
fails) as a baseline. It is excellent against emulators, but by design it says nothing about real phones run
by a farm.

**Behavioral biometrics.** Touchalytics showed that touchscreen interaction carries enough behavioral signal
for continuous authentication [7]. TapPrints showed that taps leave identifiable traces in accelerometer and
gyroscope data [8]. BotShield's tap-mismatch feature uses the inverse observation: a touch that does *not*
move the phone was probably not made by a finger.

**Device fingerprinting.** AccelPrint showed that smartphone accelerometers have hardware fingerprints
precise enough to track devices without cookies [9]. This is a capability, and also a privacy warning (see
§9).

**Phone/click farms.** EvilHunter (CCS 2021) studied click farms that use large numbers of real smartphones
for ad fraud. It detected the fraudulent devices by classifying them and **clustering** them [10]. BotShield's
hardware-cohort feature applies the same intuition, in a simpler form, to purchasing bots.

**Commercial and open-source bot detection.** FingerprintJS BotD is an open-source, in-browser library that
detects automation tools such as Selenium, Puppeteer and Playwright [11]. It targets *browser* automation.
The mobile setting replaces most of its signals with hardware attestation and device sensors, which is why
BotD is discussed rather than run as a baseline (see §8.4).

# 4. Proposed Method: BotShield

## 4.1 Signals

The app SDK attaches four things to every request:

- the platform attestation token, bound to a fresh server nonce
- the number of touch events behind the action
- how many of those touches coincided with an accelerometer impulse within about 50 ms
- the accelerometer variance over the last second

Raw sensor streams never leave the phone. The server keeps O(1) rolling state per account, device, hardware
key, subnet and hardware cohort. Each component below is scaled to [0, 1].

**Device score D: is this a genuine phone owned by one person?**

| Component | Final weight | Signal | Why an attacker struggles |
|---|---|---|---|
| `attest` | .25 | ok = 0, rooted/basic = 0.5, invalid or missing = 1 | needs a real hardware key |
| `hw_fanout` | .15 | app IDs seen on the same attested hardware key: (n−1)/2 | reinstalling rotates the app ID, not the hardware key |
| `acct_fanout` | .15 | *attested* accounts per device: (n−1)/3 | sharing a phone across accounts is visible |
| `fresh` | .10 | device first seen < 1 h (1) or < 1 day (0.5) | rotated IDs have no history |
| `sensor` | .10 | accelerometer variance < 1e-4 (1) or < 1e-3 (0.5) | phones on a shelf don't move |
| `subnet` | .10 | distinct devices on one /24 in 60 s: (n−10)/30 | farms share an uplink |
| `cohort` **(new)** | .15 | attested phones with the same model + OS build first seen the same day: (n−4)/8 | farms buy and enroll hardware in bulk |

**Behavior score B: does this account act like a person in the app?**

| Component | Final weight | Signal |
|---|---|---|
| `rate` | .20 | requests per second over 10 s: (r−0.5)/2.5 |
| `regular` | .15 | low coefficient of variation of inter-request gaps (CV < 0.6) |
| `speed` | .20 | seconds from first seeing stock to checkout, *excluding delay our own throttle added* (≤1 s → 1, ≥6 s → 0) |
| `funnel` | .15 | checkout without cart (+0.6) and/or without a product view (+0.4) |
| `no_touch` | .10 | fraction of UI requests with no touch events |
| `tap_mismatch` **(new)** | .20 | share of touches *without* a motion impulse, after ≥ 12 touches: (0.5 − coherence)/0.35 |

**Combination.** D and B are weighted sums (each set of weights sums to 1). The final risk is a noisy-OR:

$$R = 1 - (1-D)(1-B)$$

If D and B were independent probabilities of "bot", R would be the probability that at least one view is
right. The useful property is that a strong signal from either view survives, while two moderate signals add
up: D = B = 0.4 gives R = 0.64. An account's score is **sticky** (the maximum seen so far), so a bot cannot
"cool off" just before the drop.

**Weights.** The weights are hand-set from the per-feature rationale in the tables above. We do not fit them
on attacker data, because that would tune the detector to the attacks we happened to simulate. §7.6 tests
this choice against learned weights.

## 4.2 Calibration and graduated response

Thresholds are set from the scores of **legitimate accounts only**, using benign-only drops on seeds
101–105. Evaluation uses seeds 1–5.

- **Throttle** (2 s added server delay): the 95th percentile of legitimate scores.
- **Challenge** (step-up CAPTCHA at checkout): the 98th percentile.
- **Block** (cart and checkout denied): the maximum legitimate score + 0.05.

Because components are coarse, scores tie often. Quantiles are therefore computed **tie-aware**, so that the
calibration-set rate stays at or below the budget. The progress check found that a naive quantile let
device-only flag 3.6% of users instead of 2%.

**Response to an outage.** When the attestation service is unavailable, `attest` takes a policy value:
fail-open = 0, fail-soft = 0.5 (default), or fail-closed = 1. Bad verdicts are final; good verdicts are
re-checked with a fresh nonce on every request.

## 4.3 Why this should improve security

Each view has a blind spot the attacker can choose.

- **Behavior-only** fails against human-like timing, which costs the attacker only software.
- **Device-only and attestation** fail against real phones, which cost the attacker hardware.

Combining *independent* views forces the attacker to pay for both. The two new features target the cheapest
way to get real phones (identical, bulk-bought, touch-injected) and push the attacker toward diverse aged
hardware plus physical robots. At that point the cost per account approaches the cost of real people.

# 5. Implementation

Pure Python 3.10+, standard library only for the system itself (numpy/matplotlib only for analysis and
plots). It is about 1,300 lines across the following modules.

| Module | Role |
|---|---|
| `attestation.py` | Simulated hardware-backed attestation. An HMAC key is derived per hardware serial from a platform root; tokens are bound to a server nonce; there is a stable pseudonymous `hw_id`. It covers forging (emulator), spoofing (copied ID, no key), replay (stale nonce), and rooted (basic integrity). |
| `core.py` | Data types and the **Store**: inventory drops, the 2-per-account limit, cart/checkout, step-up challenges, and lockout after 3 failed challenges. |
| `agents.py` | Generator-based agents: drop-day rushers (20% fast "enthusiasts" with saved payment), background shoppers, and bots (direct-API or full-UI flows, fixed or human-like timing, parallel checkouts, CAPTCHA solving). |
| `scenarios.py` | The legitimate population and the 10 attacks (§6.2). |
| `features.py` | Online feature extraction, D, B and R, and the weight sets v1 (progress check) and v2 (final). |
| `defenses.py` | `none`, `rate_limit`, `captcha_all`, `attest_gate`, `device_only`, `behavior_only`, `botshield_v1`, `botshield`. |
| `sim.py` | Discrete-event simulator (one heap-ordered clock), client telemetry, metrics, optional SQLite request log. |
| `calibrate.py` | Tie-aware benign-only threshold calibration. |
| `learn.py` | Non-negative, class-balanced logistic regression, used only for the learned-weight analysis. |

**Security-sensitive handling.**

- The repository contains no real keys, tokens or personal data. The attestation "root" is a labelled
  simulation constant.
- Attestation verdicts are stored per *(device ID, account)*. A spoofer copying a customer's device ID gets
  `invalid` for itself and cannot poison the victim's record. Testing during the progress check found and
  fixed exactly that bug.
- The `speed` feature subtracts server-imposed delay. Otherwise BotShield's own throttle would hide a bot's
  reaction speed, a second bug found during testing.

Twelve unit and end-to-end tests cover attestation forgery, spoofing and replay; ID rotation; weight sums;
tie-aware calibration; each view's blind spot; the S9 fix; the documented S10 failure; spoofing collateral;
outage policy; and determinism.

# 6. Experimental Methodology

## 6.1 Testbed and legitimate population

Each run simulates a 10-minute sale with 400 legitimate accounts and about 9,200 requests:

- **250 drop-day shoppers.** 20% are fast "enthusiasts" with 1.2–3 s refreshes and 1–3 s checkout; the
  rest use log-normal 4–9 s refreshes. 40% keep checking for a restock.
- **150 background shoppers** browsing other items.
- **Realistic confounders:**
  - 8% shared household phones (two accounts on one device)
  - 35% carrier-NAT and 15% campus networks
  - 4% rooted phones
  - 10% phones first seen in the last 5 days, 60% of them a flagship model launched that week (a benign
    hardware cohort)
  - 12% phones lying on a desk (low motion, weaker tap impulses)
  - a 12-model popularity distribution

## 6.2 Attacks

| ID | Scenario | Real-world analogue |
|---|---|---|
| S1 | one script, direct checkout API | naive bot |
| S2 | 10 accounts on one emulator, datacenter IP | account multiplying |
| S3 | 30 accounts; half copy real customers' device IDs, half use fresh IDs; residential proxies; synthesized sensors | ID rotation/spoofing |
| S4 | 5 accounts polling every ~0.1 s | inventory monitor |
| S5 | 10 accounts × 8 parallel checkouts | race/burst checkout |
| S6 | 30 emulators, human-like timing, injected touches with synthesized impulses | sophisticated emulator farm |
| S7 | 10 real phones × 3 app reinstalls, scripted | phone farm rotating IDs |
| S8 | 30 used phones of mixed models on a motion rig, scripted fast checkout | farm with clean devices |
| S9 | 30 identical bulk-bought phones on a shelf, touch injection, human-like timing | typical phone farm |
| S10 | 30 mixed aged phones, staggered enrollment, robotic tappers, human-like timing | **adaptive** farm built to beat every feature |

Every bot also holds the full attacker capability set from §2. All solve CAPTCHAs at 60% unless swept.

## 6.3 Defenses, metrics and protocol

**Defenses.**

- **Baselines:** `none`, `rate_limit` (20 requests per 10 s per account, 200 per subnet), `captcha_all`,
  `attest_gate`.
- **Ablations:** `device_only`, `behavior_only`, `botshield_v1` (progress-check features), learned weights.
- **Proposed:** `botshield`.

**Metrics.**

- **Security:** bot share of units sold (primary, G1); account-level detection rate (recall), precision and
  F1; AUC and detection at 1/2/5% benign FPR in **monitor mode**, where scores are recorded but not acted on,
  so every detector is compared at a matched false-positive rate; time to detect.
- **User cost:** shoppers throttled, challenged, blocked or rate-limited.
- **System cost:** decision latency (mean / p95 / p99), throughput, and defense memory.

**Protocol.** There are 5 evaluation seeds (1–5) per cell of an 11 × 8 grid (benign-only plus 10 attacks,
by 8 defenses), and 3 seeds per sweep point. Calibration seeds (101–105) and training seeds (201–203) are
disjoint from the evaluation seeds. Everything is deterministic per seed. `python scripts/run_experiments.py`
regenerates every number in this report in about 6 minutes on 2 cores.

# 7. Security and Performance Evaluation

## 7.1 The attack is real, and conventional defenses fail

![Share of inventory bought by bots (5 seeds).](evidence/figures/fig1_bot_share_heatmap.png)

**Table 1. Share of units bought by bots (%), mean of 5 seeds.**

| Scenario | None | Rate limit | CAPTCHA all | Attest. gate | Device-only | Behavior-only | BotShield v1 | **BotShield** |
|---|---|---|---|---|---|---|---|---|
| S1 single script | 1.3 | 1.3 | 0 | 0 | 0 | 0 | 0 | **0** |
| S2 many accts, 1 emulator | 13.3 | 13.3 | 0 | 0 | 0 | 0 | 0 | **0** |
| S3 rotated/spoofed IDs | 40.0 | 40.0 | 32.4 | 0 | 8.5 | 0 | 0 | **0** |
| S4 0.1 s polling | 6.7 | 6.7 | 0 | 0 | 0 | 0 | 0 | **0** |
| S5 parallel checkout | 13.3 | 13.3 | 0 | 0 | 0 | 0 | 0 | **0** |
| S6 emulators, human timing | 38.8 | 38.8 | 24.9 | 0 | 0 | 39.2 | 0 | **0.5** |
| S7 phone farm, ID rotation | 40.0 | 40.0 | 28.4 | 40.0 | 0 | 0 | 0 | **0** |
| S8 mixed phones, scripted | 40.0 | 40.0 | 33.3 | 40.0 | 40.0 | 0 | 10.5 | **0** |
| S9 identical phones, human timing | 39.2 | 39.2 | 24.9 | 39.2 | 4.9 | 0.4 | 23.7 | **0.1** |
| S10 adaptive farm | 39.6 | 39.6 | 25.5 | 39.6 | 39.6 | 39.1 | 38.5 | **38.7** |

Without protection, 30 bot accounts take about 40% of the drop. That is the ceiling set by the
2-per-account limit (60 of 150 units). Standard deviations across seeds are at most 2.9 points (CAPTCHA
rows) and at most 0.9 points for BotShield; see `results_runs.csv`.

The rate limiter flags S1, S4, S5 and S7, but it never changes the outcome, because a purchase needs only a
handful of requests. CAPTCHA-on-everything removes the single-shot attacks only by challenging **64.5% of
real shoppers** (Figure 4), and it still lets 25–33% through when bots pay solvers. The attestation gate is
perfect against S1–S6, with zero friction, but it lets every real-phone farm (S7–S10) through untouched.

**This is the core motivation: the strongest existing control has a blind spot exactly where professional
scalpers operate.**

## 7.2 BotShield closes the real-phone gap

BotShield holds bots to **0–0.5% of inventory in S1–S9**. The two new features are what close S8 and S9.

- **S9** (identical phones with human timing) fell from 23.7% to **0.1%**. Cohort catches the bulk-enrolled
  hardware, and tap mismatch catches injected touches on phones that never move.
- **S8** fell from 10.5% to **0%**. With tap mismatch in B, the scripted farm's score now clears the *block*
  threshold. Before, it only reached the challenge threshold, where its paid CAPTCHA solving got some units
  through.

In S6, a few emulator accounts sit between the challenge and block thresholds, so the 60% solver buys
0.75 units per run on average (0.5%).

**Timing (G3).** BotShield flagged **100% of bot accounts before the drop opened in S1–S8, and 96% in S9**.
Median time-to-flag from a bot's first request was 0 s for S1–S7, 7.8 s for S8, and 8.4 s for S9. For
comparison, behavior-only needed 30.5 s on S9.

**Precision.** At the calibrated operating point BotShield's **recall is 1.0 on S1–S9**. Precision is
0.77–0.78 for the 30-bot attacks (F1 ≈ 0.87), because about 9 of 400 legitimate accounts score above the
challenge threshold. For a single bot (S1) precision is 0.11. This is the price of a fixed 2% budget, and it
is why the *consequence* of being flagged is graduated: no legitimate shopper was blocked in any run.

## 7.3 Ablation: each view has a blind spot, and only the combination covers both

![Detection at a fixed 2% false-positive rate.](evidence/figures/fig2_ablation_detection.png)

**Table 2. Monitor mode, 5 seeds: detection at 2% benign FPR (AUC in parentheses).**

| Scenario | Device-only | Behavior-only | BotShield v1 | **BotShield** |
|---|---|---|---|---|
| S1–S5, S7 | 100% (1.00) | 100% (1.00) | 100% (1.00) | **100% (1.00)** |
| S6 emulators, human timing | 100% (1.00) | **0% (0.85)** | 100% (1.00) | **100% (1.00)** |
| S8 mixed phones, scripted | **0% (0.41)** | 100% (1.00) | 100% (1.00) | **100% (1.00)** |
| S9 identical phones, human timing | 96.7% (1.00) | 100% (1.00) | 28.7% (0.97) | **100% (1.00)** |
| S10 adaptive farm | 0% (0.88) | 1.3% (0.84) | 2.0% (0.88) | **1.3% (0.87)** |

- **Behavior-only** cannot see S6, because the timing is human-like.
- **Device-only** cannot see S8, because the hardware is clean. Its AUC below 0.5 means these bots look
  *more* legitimate than the average shopper.
- **BotShield** is the only detector at 100% on S1–S9.

The ROC curves (Figure 3) show this is not a threshold artifact: on S6 and S8 the combined curve sits at the
top-left, while the single view that fails stays flat near zero.

![ROC curves for the hardest scenarios.](evidence/figures/fig3_roc_curves.png)

## 7.4 Cost to legitimate shoppers

![Friction for legitimate shoppers, no attacker.](evidence/figures/fig4_benign_cost.png)

On benign-only drops (5 seeds):

| Defense | Throttled | Challenged | Blocked |
|---|---|---|---|
| BotShield | 5.2% | 2.1% | 0% |
| BotShield v1 | 5.8% | 1.7% | 0% |
| Behavior-only | 5.7% | 2.0% | 0% |
| Device-only | 3.8% | 0.45% | 0% |
| CAPTCHA on every checkout | — | **64.5%** (everyone who reached checkout) | 0% |

The rate limiter and attestation gate add no friction in this population. Every attested phone passes, and
no legitimate shopper exceeds the rate limit.

## 7.5 Stress tests

![Attack strength, CAPTCHA-solving ability, and inventory size.](evidence/figures/fig5_stress_sweeps.png)

- **Attack strength.** In S9 we scaled the farm from 10 to 100 accounts (3 seeds). The rate limiter and the
  attestation gate let bots take 13% → 64% of the drop, and v1 let them take 10% → 56%. **BotShield stays
  at or below 1.1% at every size.** In S6 BotShield rises slowly, from 0% to 2.4% at 100 emulators, through
  the challenge-solving leak described above. A larger farm also strengthens the cohort signal.
- **CAPTCHA-solving ability** (S8 and S9, pass rate 0–100%). CAPTCHA-on-everything degrades linearly with
  the attacker's solver: 0% → 40% bot share on S8. BotShield v1 leaks up to 13.8% on S8 through challenges.
  **BotShield stays at 0% on S8 and at or below 0.7% on S9 even with a perfect solver**, because those bots
  score above the block threshold, where no challenge is offered.
- **Inventory size** (50 / 150 / 500 units). With scarce stock BotShield holds bots to 0%. With 500 units,
  bots that are challenged but not blocked have enough time to retry. Their share under BotShield rises to
  8.7% in S6 and 2.1% in S9, against 16.7% under the rate limiter. This is a **real degradation**: when a
  sale doesn't sell out, the challenge tier leaks, and a stricter block threshold or per-account challenge
  escalation would be needed.

**Benign distribution shift.** The thresholds were calibrated with 20% fast shoppers and 10% new phones.
Tested on 40% and 60% fast shoppers, BotShield's false-positive rate rose from 2.2% to **3.8% and 4.3%**.
Behavior-only rose to 5.8%, while device-only stayed at 1.1%. Tripling new phones to 30% (a launch-week
crowd) left BotShield at 2.1%: the cohort feature tolerates the benign launch-week cluster. **Calibration
must therefore be refreshed per event** when the crowd is expected to be unusually eager.

![Benign distribution shift.](evidence/figures/fig7_benign_shift.png)

**Attestation-service outages.** Each verification call fails with probability 0–60%. Play Integrity has a
default quota of 10,000 requests per day [4], so quota exhaustion during a drop is a realistic failure.

- **Fail-closed** (treat an outage as "bot") raised legitimate flags from 2.2% to **13.8% / 31.8% / 59.1%**
  at 10% / 30% / 60% outage.
- **Fail-open and fail-soft** left legitimate flags at 2.0–2.6% and S6 bot share at or below 1.3%.

Because a bad verdict is final and good verdicts are re-checked on every request, one successful check
later is enough to catch a forged token. Outages delay detection rather than defeat it, which justifies the
fail-soft default.

![Attestation outage policy.](evidence/figures/fig6_attestation_outage.png)

## 7.6 Hand-set vs learned weights

We trained a non-negative, class-balanced logistic regression on the same 13 components, using seeds
201–203. Each attack was **held out of training** in turn (leave-one-attack-out), and the model was
evaluated on seeds 1–5. For an apples-to-apples comparison, both models score the same per-account
component maxima.

**Table 3. Detection at 2% benign FPR, attack held out of training.**

| Held-out attack | Hand-set (documented) | Learned (LOAO) |
|---|---|---|
| S1–S5, S7–S9 | 100% | 100% |
| S6 emulators, human timing | **100%** | 13% (AUC 0.92) |
| S10 adaptive farm | 13% (AUC 0.93) | **39%** (AUC 0.96) |

![Learned vs hand-set weights.](evidence/figures/fig8_learned_vs_handset.png)

The learned model weights the features that separated the attacks it saw most heavily: `speed` 5.0,
`sensor` 4.9, `rate` 3.1, `fresh` 2.6, `attest` 2.3 (`learned_weights.json`). It therefore misses S6,
whose giveaway (attestation) it under-weighted. It does better on S10, partly from desk-like motion. Neither
model dominates, and the learned one's failure is on an attack class that is cheap to deploy. We therefore
keep the documented weights. Learned weights are best treated as a periodic audit of the hand-set ones,
retrained as new attacks are observed.

## 7.7 System cost

![Latency and memory vs number of accounts.](evidence/figures/fig10_costs.png)

| Accounts | Defense | Mean / p95 / p99 latency (µs) | Throughput (one core) | Defense state |
|---|---|---|---|---|
| 430 | rate limit | 1.7 / 2.6 / 3.6 | ~583 k req/s | 1.1 MB (2.6 KB/acct) |
| 430 | BotShield | 53 / 84 / 99 | ~19 k req/s | 3.6 MB (8.8 KB/acct) |
| 2,150 | BotShield | 60 / 91 / 111 | ~17 k req/s | 18.3 MB (8.9 KB/acct) |

- **Latency** is per-request decision time, measured in-process in pure Python. Across all benign
  experiments the BotShield mean ranged from 50 to 70 µs and p99 stayed under 180 µs. The attestation
  gate's verify-only check costs 5–9 µs.
- **Memory** is constant per account and **scales linearly**, so a 100,000-account drop would need about
  0.9 GB in this unoptimized implementation, or a shared store such as Redis.
- **On the phone**, the SDK adds a 64-byte JSON summary per request, plus the platform attestation call.
  Google documents a standard Play Integrity request as taking "a few hundred milliseconds" and recommends
  warming it up in advance [4].
- **Battery.** Accelerometer sampling runs only while the app is in the foreground, and only summaries are
  sent. We did not measure the energy cost (see §8).

# 8. Discussion: Trade-offs, Limitations and Failure Cases

**8.1 Failure case: the adaptive farm (S10).** Diverse aged phones, enrolled months apart, with robotic
tappers that produce real impulses, desk-like motion, human timing and one account per phone evade every
detector (BotShield 38.7%). This is the end of the arms race for signal-based detection. Each of S10's
countermeasures costs money per account: real hardware, robots, careful operations. Purchase limits,
verified-buyer queues and lotteries remain necessary complements, not alternatives.

**8.2 Degradations.**

- The challenge tier leaks when stock lasts long (§7.5).
- False positives double when the crowd is far more eager than calibrated (§7.5).
- Precision is about 0.78 at a 2% budget, so flagged users must never be hard-blocked without corroboration.
- Fail-closed attestation policies are unusable during outages.

**8.3 Trade-offs.**

- **Security vs usability:** the 2% challenge budget and graduated response.
- **Security vs availability:** the outage policy.
- **Privacy vs signal:** sensor summaries rather than raw streams; see §9.
- **Interpretability vs adaptivity:** hand-set vs learned weights.
- **Server memory vs coverage:** about 9 KB per account of rolling state.

**8.4 Validity threats.**

- **Simulation.** All traffic is simulated. Legitimate behavior distributions, tap-impulse coupling
  (0.9 handheld / 0.75 desk) and sensor variances are modeling choices, not measurements. TapPrints
  supports the premise that taps move the phone [8], but real coupling rates should be measured on devices.
- **Attestation.** It is simulated with HMAC, not Play Integrity or App Attest. Real verdicts add latency,
  quotas and edge cases such as older OS versions.
- **The CAPTCHA** is modeled as a pass probability.
- **FingerprintJS BotD** was not run. It detects browser automation, and our client is a native app. A fair
  comparison would need a web storefront, which is outside this project's mobile scope.
- **Threshold reuse.** The detector designer also wrote the attacks. S10 and the leave-one-attack-out
  analysis are partial guards against that bias.

**8.5 Lesson learned.** The progress-check detector looked complete until the evaluation added attacks built
to beat each view separately. Robustness came from **independent views plus calibration on realistic
legitimate traffic**, not from any single strong signal. The drop-time rush of eager humans was the
hardest thing to stay calm about.

# 9. Ethical Considerations

- **Testing.** All experiments run on a simulated store. No real retailer, platform or third-party service
  was probed or attacked.
- **Privacy.** Motion sensors can fingerprint devices [9] and leak tap locations [8]. BotShield therefore
  sends only per-request aggregates (variance and impulse counts), never raw streams. It keeps
  device-history state pseudonymous (hashed hardware IDs) and should retain it only as long as needed for
  fraud prevention, with disclosure in the privacy policy.
- **Accessibility.** OS accessibility tools such as switch access and voice control inject touches the same
  way bots do. They would raise `no_touch` and `tap_mismatch`. A deployment must never block on those
  features alone, must offer an accessible challenge alternative, and should honor platform signals for
  enabled assistive technology.
- **Fairness.** Users of rooted phones, shared family phones, carrier NAT or campus networks are legitimate
  and over-represented among false positives. The evaluation includes them deliberately, and the graduated
  response keeps them from being blocked.
- **Dual use.** The attack scenarios describe known scalping techniques at a level already public in
  industry reports. No working bot against a real service is included.

# 10. Conclusion

Scalping in mobile commerce splits into two problems. Platform attestation largely solves emulator bots,
and nothing in common practice solves real-phone farms. BotShield combines a hardware-anchored device view
with an in-app behavior view, adds two phone-farm signals, and calibrates only on legitimate traffic. In a
reproducible testbed it cut bot capture from about 40% to at most 0.5% across nine of ten attacks, with 2.1%
of real shoppers challenged and none blocked, for about 60 µs per request. It degrades when stock outlasts
the challenge window and when the crowd is unusually eager. It fails against a fully adaptive farm that
pays for diverse hardware and physical robots.

Future work:

- Measure tap–motion coupling and sensor variance on real phones.
- Integrate real Play Integrity / App Attest.
- Add per-account challenge escalation.
- Refresh calibration per event automatically.

# 11. Team Contributions

Individual project. Eduardo Galvez: threat model, system design, simulator, attack scenarios, detector,
experiments, analysis, report and presentation.

*Tool use:* An AI assistant (Claude) was used to help write code, run experiments and draft this report.

# References

[1] OWASP Foundation. *Automated Threats to Web Applications — OAT-005 Scalping.*
https://owasp.org/www-project-automated-threats-to-web-applications/ ; https://wiki.owasp.org/index.php/OAT-005_Scalping

[2] Imperva (Thales). *2025 Bad Bot Report.* April 2025. https://www.imperva.com/resources/resource-library/reports/2025-bad-bot-report/

[3] U.S. Federal Trade Commission. *BOTS Act compliance: Time for a refresher* (April 2025), https://www.ftc.gov/business-guidance/blog/2025/04/bots-act-compliance-time-refresher ;
press release on the first BOTS Act cases (January 2021), https://www.ftc.gov/node/48630 ;
FTC v. Live Nation/Ticketmaster (September 2025), https://www.ftc.gov/news-events/news/press-releases/2025/09/ftc-sues-live-nation-ticketmaster-engaging-illegal-ticket-resale-tactics-deceiving-artists-consumers

[4] Google. *Play Integrity API* — overview, integrity verdicts, Android 13+ verdict changes, and usage limits.
https://developer.android.com/google/play/integrity/overview ; https://developer.android.com/google/play/integrity/verdict ;
https://developer.android.com/google/play/integrity/improvements ; https://developer.android.com/google/play/integrity/setup

[5] Apple. *DeviceCheck — Establishing your app's integrity (App Attest).*
https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity

[6] M. Motoyama, K. Levchenko, C. Kanich, D. McCoy, G. M. Voelker, S. Savage. "Re: CAPTCHAs — Understanding
CAPTCHA-Solving Services in an Economic Context." *USENIX Security Symposium*, 2010, pp. 435–462.

[7] M. Frank, R. Biedert, E. Ma, I. Martinovic, D. Song. "Touchalytics: On the Applicability of Touchscreen
Input as a Behavioral Biometric for Continuous Authentication." *IEEE Trans. Information Forensics and
Security*, 8(1):136–148, 2013. doi:10.1109/TIFS.2012.2225048

[8] E. Miluzzo, A. Varshavsky, S. Balakrishnan, R. R. Choudhury. "TapPrints: Your Finger Taps Have
Fingerprints." *ACM MobiSys*, 2012, pp. 323–336. doi:10.1145/2307636.2307666

[9] S. Dey, N. Roy, W. Xu, R. R. Choudhury, S. Nelakuditi. "AccelPrint: Imperfections of Accelerometers Make
Smartphones Trackable." *NDSS*, 2014.

[10] S. Sun, L. Yu, X. Zhang, M. Xue, R. Zhou, H. Zhu, S. Hao, X. Lin. "Understanding and Detecting Mobile Ad
Fraud Through the Lens of Invalid Traffic." *ACM CCS*, 2021, pp. 287–303.

[11] FingerprintJS. *BotD: open-source bot detection library.* https://github.com/fingerprintjs/BotD

---

**Reproducing this report:** see `README.md`. Run `python scripts/run_experiments.py`, then
`python scripts/make_plots.py`. Every table above is in `evidence/*.csv`.
