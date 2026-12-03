"""Defenses compared in the experiments.

Baselines (conventional / existing practice)
  none          no protection (the store's purchase limit still applies)
  rate_limit    per-account and per-subnet sliding-window limits
  captcha_all   rate_limit + a CAPTCHA on EVERY checkout (common retailer practice)
  attest_gate   rate_limit + block cart/checkout when platform attestation fails
                (the "check the integrity verdict" practice platform vendors recommend)

Ablations and the proposed system (all on top of rate_limit)
  device_only   device score D                          (v2 weights)
  behavior_only behaviour score B                       (v2 weights)
  botshield_v1  R = 1-(1-D)(1-B), progress-check features (v1 weights)
  botshield     R = 1-(1-D)(1-B), final features         (v2 weights)

Score-based defenses respond in steps, with thresholds calibrated on benign traffic:
  score >= t_throttle  -> add server-side delay to responses
  score >= t_challenge -> checkout requires a step-up challenge
  score >= t_block     -> cart/checkout denied
An account's score is sticky (max so far): once an account looks like a bot it does
not get to "cool off" right before the drop.
"""
from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass

from .attestation import verify
from .core import Decision, Request, Response
from .features import FeatureState

INF = float("inf")


class NoDefense:
    name = "none"
    detects = False

    def __init__(self):
        self.flagged = set()

    def evaluate(self, req: Request) -> Decision:
        return Decision()

    def observe(self, req: Request, resp: Response) -> None:
        pass


class RateLimiter:
    """Conventional baseline (sliding-window request limits)."""
    name = "rate_limit"
    detects = True

    def __init__(self, acct_limit=20, subnet_limit=200, window=10.0, cooldown=10.0):
        self.acct_limit, self.subnet_limit = acct_limit, subnet_limit
        self.window, self.cooldown = window, cooldown
        self.acct = defaultdict(deque)
        self.subnet = defaultdict(deque)
        self.blocked_until = {}
        self.flagged = set()

    def _hit(self, dq, t, limit) -> bool:
        dq.append(t)
        while dq and dq[0] < t - self.window:
            dq.popleft()
        return len(dq) > limit

    def evaluate(self, req: Request) -> Decision:
        t, a, s = req.t, req.client.account, req.client.subnet
        if self.blocked_until.get(a, -1) > t:
            return Decision("rate_limited")
        over_a = self._hit(self.acct[a], t, self.acct_limit)
        over_s = self._hit(self.subnet[s], t, self.subnet_limit)
        if over_a or over_s:
            self.blocked_until[a] = t + self.cooldown
            self.flagged.add(a)
            return Decision("rate_limited")
        return Decision()

    def observe(self, req, resp):
        pass


class CaptchaAll(RateLimiter):
    """Rate limiter + a CAPTCHA before every checkout.  It flags nobody: it taxes everyone."""
    name = "captcha_all"
    detects = False

    def evaluate(self, req: Request) -> Decision:
        d = super().evaluate(req)
        if d.action == "allow" and req.action == "checkout":
            return Decision("challenge")
        return d


class AttestGate(RateLimiter):
    """Rate limiter + deny cart/checkout to clients whose attestation is invalid or missing.

    Rooted phones (basic integrity) are allowed, as most retailers do to avoid locking
    out enthusiasts.  Verdicts are kept per (device_id, account) like BotShield's.
    """
    name = "attest_gate"

    def __init__(self, hw_registry):
        super().__init__()
        self.hw_registry = hw_registry
        self.verdict = {}

    def evaluate(self, req: Request) -> Decision:
        key = (req.client.device.device_id, req.client.account)
        if self.verdict.get(key) not in ("invalid", "missing"):
            self.verdict[key] = verify(req.token, req.nonce, self.hw_registry.get)
        bad = self.verdict[key] in ("invalid", "missing")
        if bad:
            self.flagged.add(req.client.account)
        d = super().evaluate(req)
        if d.action == "allow" and bad and req.action in ("cart", "checkout"):
            return Decision("block", score=1.0)
        return d


@dataclass
class Thresholds:
    throttle: float = INF
    challenge: float = INF
    block: float = INF
    throttle_delay: float = 2.0


SCORE_DEFENSES = {  # name -> (which score drives decisions, weight set)
    "device_only": ("device", "v2"),
    "behavior_only": ("behavior", "v2"),
    "botshield_v1": ("combined", "v1"),
    "botshield": ("combined", "v2"),
}


class ScoreDefense:
    """Rate limiter + a risk score (device-only, behaviour-only or combined)."""
    detects = True

    def __init__(self, name: str, thresholds: Thresholds, device_history, hw_registry,
                 outage_p: float = 0.0, outage_policy: str = "soft", seed: int = 0):
        self.name = name
        self.mode, self.weights = SCORE_DEFENSES[name]
        self.th = thresholds
        self.rl = RateLimiter()
        self.fs = FeatureState(device_history, hw_registry, outage_p, outage_policy, seed)
        self.max_score = defaultdict(float)
        self.max_parts = {}                 # account -> (D, B) at its max score
        self.max_comps = {}                 # account -> element-wise max of all components
        self.first_flag_t = {}              # account -> time score first crossed challenge threshold
        self.first_seen_t = {}
        self.flagged = set()

    def pick(self, D, B, R):
        return D if self.mode == "device" else B if self.mode == "behavior" else R

    def evaluate(self, req: Request) -> Decision:
        a = req.client.account
        self.first_seen_t.setdefault(a, req.t)
        self.fs.update(req)
        D, B, R, dc, bc = self.fs.scores(req, self.weights)
        mc = self.max_comps.get(a)
        if mc is None:
            self.max_comps[a] = {**dc, **bc}
        else:
            for k, v in dc.items():
                if v > mc[k]:
                    mc[k] = v
            for k, v in bc.items():
                if v > mc[k]:
                    mc[k] = v
        s = self.pick(D, B, R)
        if s > self.max_score[a]:
            self.max_score[a] = s
            self.max_parts[a] = (D, B)
        s = self.max_score[a]
        if s >= self.th.challenge and a not in self.first_flag_t:
            self.first_flag_t[a] = req.t
            self.flagged.add(a)
        base = self.rl.evaluate(req)
        if base.action == "rate_limited":
            self.flagged.add(a)
            return Decision("rate_limited", score=s, d_score=D, b_score=B)
        if s >= self.th.block and req.action in ("cart", "checkout"):
            return Decision("block", score=s, d_score=D, b_score=B)
        if s >= self.th.challenge and req.action == "checkout":
            return Decision("challenge", score=s, d_score=D, b_score=B)
        if s >= self.th.throttle:
            return Decision("throttle", self.th.throttle_delay, score=s, d_score=D, b_score=B)
        return Decision(score=s, d_score=D, b_score=B)

    def observe(self, req, resp):
        self.fs.observe(req, resp)
