"""Online feature extraction and the BotShield risk score.

Every request updates per-account, per-device, per-hardware and per-subnet
state in O(1) amortised time.  Then two sub-scores are computed:

  D (device / identity score)  -- is this a genuine, stable, uniquely owned phone?
  B (behaviour score)          -- does this account act like a person using the app?

Each sub-score is a weighted sum of components in [0, 1] whose weights sum to 1
(the weight sets are in WEIGHTS below).  The combined BotShield score is a noisy-OR:

  R = 1 - (1 - D) * (1 - B)

i.e. "probability that at least one view says bot" if D and B were independent
bot probabilities.  Noisy-OR keeps a strong signal from either view (an emulator
farm with perfect human timing still has a high D) while letting two moderate
signals add up (0.4 and 0.4 -> 0.64).

Weight sets
  v1  the progress-check detector (11 components)
  v2  the final detector: adds two phone-farm features
        cohort        D: many attested phones of the same model + OS build that were
                         first seen on the same day (bulk-bought farm hardware)
        tap_mismatch  B: touches that do not produce the accelerometer "bump" a real
                         finger causes (touch injection via adb / accessibility)

Thresholds are NOT hand-picked: each detector is calibrated on benign-only traffic
(see calibrate.py).
"""
from __future__ import annotations

import random
import statistics
from collections import defaultdict, deque

from .attestation import verify
from .core import Request, Response


def clip01(x: float) -> float:
    return 0.0 if x < 0 else 1.0 if x > 1 else x


DEVICE_COMPONENTS = ("attest", "hw_fanout", "acct_fanout", "fresh", "sensor", "subnet", "cohort")
BEHAVIOR_COMPONENTS = ("rate", "regular", "speed", "funnel", "no_touch", "tap_mismatch")

WEIGHTS = {
    "v1": {
        "device": {"attest": .30, "hw_fanout": .15, "acct_fanout": .15, "fresh": .15, "sensor": .15,
                   "subnet": .10, "cohort": 0.0},
        "behavior": {"rate": .25, "regular": .20, "speed": .25, "funnel": .15, "no_touch": .15,
                     "tap_mismatch": 0.0},
    },
    "v2": {
        "device": {"attest": .25, "hw_fanout": .15, "acct_fanout": .15, "fresh": .10, "sensor": .10,
                   "subnet": .10, "cohort": .15},
        "behavior": {"rate": .20, "regular": .15, "speed": .20, "funnel": .15, "no_touch": .10,
                     "tap_mismatch": .20},
    },
}

# How an attestation verdict maps to the `attest` component.  "unavailable" means the
# server's call to the platform's verification service failed (outage / quota), which
# says nothing about the client; its value depends on the outage policy.
ATTEST_SCORE = {"ok": 0.0, "weak": 0.5, "invalid": 1.0, "missing": 1.0}
OUTAGE_POLICY = {"open": 0.0, "soft": 0.5, "closed": 1.0}
UI_ACTIONS = {"poll", "view", "cart", "checkout"}


class FeatureState:
    def __init__(self, device_history: dict, hw_registry: dict, outage_p: float = 0.0,
                 outage_policy: str = "soft", seed: int = 0):
        # server-side history (devices seen before this sale) and the platform's
        # attestation verification service
        self.device_history = device_history
        self.hw_registry = hw_registry
        self.outage_p = outage_p
        self.outage_value = OUTAGE_POLICY[outage_policy]
        self.rng = random.Random(seed)
        # per account
        self.req_times = defaultdict(deque)
        self.gaps = defaultdict(lambda: deque(maxlen=20))
        self.last_t = {}
        self.touch_hist = defaultdict(lambda: deque(maxlen=20))
        self.taps = defaultdict(lambda: [0, 0])  # account -> [touches, touches with an impulse]
        self.instock_seen = {}                    # first time this account was shown stock
        self.imposed = defaultdict(float)         # server-side throttle delay added since then
        self.funnel = defaultdict(set)            # screens visited since last checkout
        self.sticky = defaultdict(lambda: {"speed": 0.0, "funnel": 0.0, "tap_mismatch": 0.0})
        # per device / hardware / subnet / hardware cohort
        self.dev_accounts = defaultdict(set)
        self.dev_first_seen = {}
        self.dev_attest = {}                      # (device_id, account) -> verdict
        self.dev_accel = defaultdict(lambda: deque(maxlen=10))
        self.hw_devices = defaultdict(set)
        self.subnet_devs = defaultdict(dict)
        self.cohort = defaultdict(set)            # (model, build, first-seen day) -> hw_ids
        self.dev_cohort = {}                      # device_id -> cohort key
        self.outages = 0

    # ------------------------------------------------------------ update
    def _verify(self, req: Request) -> str:
        if self.outage_p and self.rng.random() < self.outage_p:
            self.outages += 1
            return "unavailable"
        return verify(req.token, req.nonce, self.hw_registry.get)

    def update(self, req: Request) -> None:
        t, c = req.t, req.client
        a, dev = c.account, c.device.device_id
        # account timing
        dq = self.req_times[a]
        dq.append(t)
        while dq and dq[0] < t - 10:
            dq.popleft()
        if a in self.last_t:
            self.gaps[a].append(t - self.last_t[a])
        self.last_t[a] = t
        if req.action in UI_ACTIONS:
            self.touch_hist[a].append(req.touches > 0)
            if req.touches:
                tp = self.taps[a]
                tp[0] += req.touches
                tp[1] += req.impulses
        if req.action in ("view", "cart"):
            self.funnel[a].add(req.action)
        # Attestation, kept per (device_id, account): a spoofer who copies a real
        # customer's device_id gets "invalid" for ITSELF but cannot poison the
        # victim's verdict, and only accounts that proved possession of the
        # device's hardware key count toward fan-out.  Good verdicts are re-checked
        # on every request (fresh nonce); a bad verdict is final.
        key = (dev, a)
        prev = self.dev_attest.get(key)
        if prev is None or prev in ("ok", "weak", "unavailable"):
            verdict = self._verify(req)
            if verdict != "unavailable" or prev is None:
                self.dev_attest[key] = verdict
            if req.token is not None and req.token.hw_id and verdict in ("ok", "weak"):
                self.hw_devices[req.token.hw_id].add(dev)
                if dev not in self.dev_cohort:
                    age = self.device_history.get(dev, 0.0)
                    ck = (c.device.model, c.device.os_build, int(age))
                    self.dev_cohort[dev] = ck
                    self.cohort[ck].add(req.token.hw_id)
        if self.dev_attest[key] in ("ok", "weak"):
            self.dev_accounts[dev].add(a)
        if dev not in self.dev_first_seen:
            age = self.device_history.get(dev)
            self.dev_first_seen[dev] = t - (age * 86400 if age is not None else 0.0)
        self.dev_accel[dev].append(req.accel_var)
        sd = self.subnet_devs[c.subnet]
        sd[dev] = t
        if len(sd) > 40:  # prune stale entries occasionally
            for k in [k for k, v in sd.items() if v < t - 60]:
                del sd[k]

    def observe(self, req: Request, resp: Response) -> None:
        a = req.client.account
        if resp.in_stock and a not in self.instock_seen:
            self.instock_seen[a] = req.t
            self.imposed[a] = 0.0
        if a in self.instock_seen:
            self.imposed[a] += resp.server_delay
        if not resp.in_stock and req.action in ("poll", "view"):
            self.instock_seen.pop(a, None)
        if req.action == "checkout" and resp.status in ("purchased", "soldout", "limit"):
            self.funnel[a] = set()   # funnel restarts after a completed checkout attempt

    # ------------------------------------------------------------ components
    def device_components(self, req: Request) -> dict:
        t, c = req.t, req.client
        dev = c.device.device_id
        tok = req.token
        hw_n = len(self.hw_devices.get(tok.hw_id, ())) if (tok and tok.hw_id) else 0
        age_s = t - self.dev_first_seen[dev]
        accel = statistics.median(self.dev_accel[dev])
        n_sub = sum(1 for v in self.subnet_devs[c.subnet].values() if v >= t - 60)
        verdict = self.dev_attest[(dev, c.account)]
        attest = self.outage_value if verdict == "unavailable" else ATTEST_SCORE[verdict]
        ck = self.dev_cohort.get(dev)
        n_cohort = len(self.cohort[ck]) if ck else 0
        return {
            "attest": attest,
            "hw_fanout": clip01((hw_n - 1) / 2),
            # unattested clients cannot prove they share a device, so fan-out is only
            # measured among attested accounts (attest already scores the rest)
            "acct_fanout": clip01((len(self.dev_accounts[dev]) - 1) / 3),
            "fresh": 1.0 if age_s < 3600 else 0.5 if age_s < 86400 else 0.0,
            "sensor": 1.0 if accel < 1e-4 else 0.5 if accel < 1e-3 else 0.0,
            "subnet": clip01((n_sub - 10) / 30),
            "cohort": clip01((n_cohort - 4) / 8),
        }

    def behavior_components(self, req: Request) -> dict:
        t, a = req.t, req.client.account
        rate = len(self.req_times[a]) / 10.0
        g = self.gaps[a]
        regular = 0.0
        if len(g) >= 6:
            m = statistics.fmean(g)
            if m > 0:
                cv = statistics.pstdev(g) / m
                regular = clip01((0.6 - cv) / 0.5)
        st = self.sticky[a]
        if req.action == "checkout":
            seen = self.instock_seen.get(a)
            if seen is not None:
                # measure the CLIENT's reaction time: subtract any delay our own
                # throttle added, otherwise throttling a bot would hide its speed
                think = t - seen - self.imposed[a]
                st["speed"] = max(st["speed"], clip01((6.0 - think) / 5.0))
            f = self.funnel[a]
            st["funnel"] = max(st["funnel"], (0.6 if "cart" not in f else 0) + (0.4 if "view" not in f else 0))
        touches, impulses = self.taps[a]
        if touches >= 12:
            st["tap_mismatch"] = max(st["tap_mismatch"], clip01((0.5 - impulses / touches) / 0.35))
        th = self.touch_hist[a]
        no_touch = (1 - sum(th) / len(th)) if len(th) >= 3 else 0.0
        return {
            "rate": clip01((rate - 0.5) / 2.5),
            "regular": regular,
            "speed": st["speed"],
            "funnel": st["funnel"],
            "no_touch": no_touch,
            "tap_mismatch": st["tap_mismatch"],
        }

    def scores(self, req: Request, weights: str = "v2"):
        w = WEIGHTS[weights]
        dc = self.device_components(req)
        bc = self.behavior_components(req)
        D = sum(w["device"][k] * v for k, v in dc.items())
        B = sum(w["behavior"][k] * v for k, v in bc.items())
        R = 1 - (1 - D) * (1 - B)
        return D, B, R, dc, bc
