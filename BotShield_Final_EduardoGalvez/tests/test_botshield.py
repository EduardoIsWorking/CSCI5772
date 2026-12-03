"""Sanity tests:  python -m pytest -q    (or  python tests/test_botshield.py)

Takes ~30 s: a few simulated drops are run end to end.
"""
import functools
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from botshield import attestation as at                     # noqa: E402
from botshield.calibrate import _q, calibrate               # noqa: E402
from botshield.features import WEIGHTS, clip01              # noqa: E402
from botshield.sim import run                               # noqa: E402


@functools.lru_cache(maxsize=1)
def TH():
    # calibrated on benign traffic only, with a seed never used below
    return calibrate(seeds=(101, 102))


# ---------------------------------------------------------------- attestation
def test_attestation_genuine_and_rooted():
    reg = {at.hw_id_for("SN1"): "SN1"}
    assert at.verify(at.sign_genuine("d1", "SN1", "n"), "n", reg.get) == "ok"
    assert at.verify(at.sign_genuine("d1", "SN1", "n", rooted=True), "n", reg.get) == "weak"


def test_attestation_rejects_forgery_spoof_replay():
    reg = {at.hw_id_for("SN1"): "SN1"}
    assert at.verify(None, "n", reg.get) == "missing"
    assert at.verify(at.forge("emu", "n"), "n", reg.get) == "invalid"
    # spoofer copies the victim's device_id and hardware id but has no hardware key
    assert at.verify(at.forge("d1", "n", claimed_hw_id=at.hw_id_for("SN1")), "n", reg.get) == "invalid"
    # replayed token (stale nonce)
    assert at.verify(at.sign_genuine("d1", "SN1", "old"), "new", reg.get) == "invalid"


def test_id_rotation_keeps_hw_id():
    a = at.sign_genuine("install-1", "SN9", "n")
    b = at.sign_genuine("install-2", "SN9", "n")
    assert a.device_id != b.device_id and a.hw_id == b.hw_id


# ---------------------------------------------------------------- scoring building blocks
def test_clip_and_weights_sum_to_one():
    assert clip01(-1) == 0 and clip01(2) == 1 and clip01(0.3) == 0.3
    for ver in WEIGHTS.values():
        for part in ver.values():
            assert abs(sum(part.values()) - 1.0) < 1e-9


def test_calibration_respects_budget_despite_ties():
    scores = [0.0] * 90 + [0.1] * 6 + [0.2] * 4        # 10 scores tied-heavy
    thr = _q(scores, 0.95)                              # at most 5% may be >= thr
    assert sum(s >= thr for s in scores) <= 5


# ---------------------------------------------------------------- end to end
def test_baseline_attack_succeeds_and_botshield_stops_it():
    r0 = run("timing_mimicry", "rate_limit", 1)
    r1 = run("timing_mimicry", "botshield", 1, TH()["botshield"])
    assert r0["bot_units"] > 30                  # the attack is real under the baseline
    assert r1["bot_units"] <= 3
    assert r1["benign_blocked"] < 0.01


def test_each_view_has_a_blind_spot():
    # human-like timing evades behaviour-only; clean real phones evade device-only
    assert run("timing_mimicry", "behavior_only", 1, TH()["behavior_only"])["detection_rate"] < 0.2
    assert run("phone_farm_scripted", "device_only", 1, TH()["device_only"])["detection_rate"] < 0.2


def test_final_features_catch_identical_phone_farm():
    v1 = run("phone_farm_mimicry", "botshield_v1", 1, TH()["botshield_v1"])
    v2 = run("phone_farm_mimicry", "botshield", 1, TH()["botshield"])
    assert v2["bot_units"] < v1["bot_units"] // 4


def test_adaptive_farm_is_a_known_failure():
    # documented limitation: robot tappers + diverse aged phones + human timing evade every view
    r = run("adaptive_farm", "botshield", 1, TH()["botshield"])
    assert r["bot_units"] > 30


def test_spoofed_ids_do_not_get_victims_flagged():
    clean = run("benign_only", "botshield", 2, TH()["botshield"])
    spoof = run("rotating_ids", "botshield", 2, TH()["botshield"])
    assert spoof["false_positive_rate"] <= clean["false_positive_rate"] + 0.01


def test_attestation_outage_fail_closed_hurts_users():
    soft = run("benign_only", "botshield", 1, TH()["botshield"], outage_p=0.3, outage_policy="soft")
    closed = run("benign_only", "botshield", 1, TH()["botshield"], outage_p=0.3, outage_policy="closed")
    assert closed["false_positive_rate"] > soft["false_positive_rate"]


def test_deterministic():
    a = run("single_bot", "botshield", 3)
    b = run("single_bot", "botshield", 3)
    for k in ("bot_units", "human_units", "requests"):
        assert a[k] == b[k]


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("PASS", name)
