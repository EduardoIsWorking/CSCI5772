"""Populations: benign shoppers (always present) plus one attack scenario.

``build`` takes a few knobs used by the stress sweeps:
  bot_scale      multiply the attacker's account count (attack strength)
  solver_p       override the attacker's CAPTCHA-solver pass rate
  enthusiast_p   fraction of drop-day shoppers who refresh fast (benign distribution shift)
  new_phone_p    fraction of benign shoppers on a phone first seen in the last few days
"""
from __future__ import annotations

import random
from dataclasses import dataclass, field

from .agents import BotProfile, HumanProfile, bot, human_rusher, regular_shopper
from .attestation import hw_id_for
from .core import Client, Device

FAST = {"view": (0.05, 0.2), "cart": (0.05, 0.2), "checkout": (0.05, 0.3)}
HUMANISH = {"view": (0.6, 1.5), "cart": (0.8, 2.0), "checkout": (1.0, 3.0)}   # = enthusiast human

SCENARIOS = {
    "benign_only":           "No attacker (false-positive reference)",
    "single_bot":            "S1: one scripted bot, one account, direct checkout API",
    "multi_acct_same_device":"S2: 10 accounts on one emulator, datacenter IP",
    "rotating_ids":          "S3: 30 accounts, rotated/spoofed device IDs, residential proxies, fake sensors",
    "high_freq_monitor":     "S4: 5 accounts polling inventory every ~0.1 s",
    "parallel_checkout":     "S5: 10 accounts firing 8 concurrent checkouts each",
    "timing_mimicry":        "S6: 30 emulators with human-like timing, injected touches, synthesized sensors",
    "phone_farm_rotation":   "S7: 10 real phones x 3 app reinstalls (device-ID rotation), scripted",
    "phone_farm_scripted":   "S8: 30 used phones of mixed models on a motion rig, scripted fast checkout",
    "phone_farm_mimicry":    "S9: 30 identical bulk-bought phones on a shelf, human-like timing",
    "adaptive_farm":         "S10: adaptive farm - mixed aged phones, staggered enrollment, robotic tappers, human timing",
}

# Benign phone models (Zipf-like popularity).  "Flagship-26" launched five days
# before the sale, so recently activated phones cluster on it -- a realistic
# benign cohort that the cohort feature must tolerate.
MODELS = [("Flagship-26", 0.0), ("Flagship-25", 0.16), ("Flagship-24", 0.12), ("Mid-A55", 0.11),
          ("Mid-A35", 0.10), ("Pixel-9", 0.08), ("Pixel-8", 0.07), ("Galaxy-S24", 0.08),
          ("Galaxy-S23", 0.06), ("Budget-A15", 0.07), ("Moto-G", 0.06), ("Other", 0.09)]


def _pick_model(rng):
    r, acc = rng.random() * sum(w for _, w in MODELS), 0.0
    for m, w in MODELS:
        acc += w
        if r <= acc:
            return m
    return MODELS[-1][0]


@dataclass
class Population:
    clients: list = field(default_factory=list)
    gens: list = field(default_factory=list)
    device_history: dict = field(default_factory=dict)   # device_id -> age in days (server knew it before)
    hw_registry: dict = field(default_factory=dict)      # hw_id -> serial (attestation service)


def _phone(pop, dev_id, serial, age_days, model, build, rooted=False, accel="handheld",
           coupling=0.9, known=True):
    d = Device(dev_id, "phone", hw_serial=serial, rooted=rooted, age_days=age_days if known else None,
               accel_profile=accel, model=model, os_build=build, tap_coupling=coupling)
    pop.hw_registry[hw_id_for(serial)] = serial
    if known:
        pop.device_history[dev_id] = age_days
    return d


def build(scenario: str, seed: int, n_rushers=250, n_regular=150, end_t=600.0, drop_t=60.0,
          bot_scale=1.0, solver_p=None, enthusiast_p=0.20, new_phone_p=0.10) -> Population:
    rng = random.Random(seed)
    pop = Population()

    # ------------------------------------------------ benign users
    def subnet_for(i):
        r = rng.random()
        if r < 0.50:
            return f"home-{i}"
        if r < 0.85:
            return f"cgnat-{rng.randrange(15)}"
        return f"campus-{rng.randrange(3)}"

    benign_devices = []
    shared_pending = None
    for i in range(n_rushers + n_regular):
        rusher = i < n_rushers
        if rusher and shared_pending is not None:
            dev, sub = shared_pending            # household: second account on same phone
            shared_pending = None
        else:
            new_phone = rng.random() < new_phone_p
            if new_phone:
                age = rng.uniform(0.05, 5)
                model = "Flagship-26" if rng.random() < 0.6 else _pick_model(rng)
            else:
                age = rng.uniform(30, 900)
                model = _pick_model(rng)
            build_id = f"{model}-b{rng.randrange(3)}"
            desk = rng.random() < 0.12
            dev = _phone(pop, f"dev-b{i}", f"SN-b{i}", age, model, build_id,
                         rooted=rng.random() < 0.04,
                         accel="desk" if desk else "handheld",
                         coupling=0.75 if desk else 0.9)
            sub = subnet_for(i)
            benign_devices.append(dev)
            if rusher and rng.random() < 0.08:
                shared_pending = (dev, sub)
        c = Client(f"acct-b{i}", dev, sub, False, "rusher" if rusher else "regular")
        pop.clients.append(c)
        crng = random.Random(rng.random())
        if rusher:
            prof = HumanProfile(enthusiast=crng.random() < enthusiast_p, keeps_checking=crng.random() < 0.40)
            pop.gens.append(human_rusher(c, crng, prof, end_t, drop_t))
        else:
            pop.gens.append(regular_shopper(c, crng, end_t))

    # ------------------------------------------------ attacker
    def n(base):
        return max(1, int(round(base * bot_scale)))

    def add_bot(idx, dev, subnet, profile, touches="none", solver=0.0):
        c = Client(f"acct-x{idx}", dev, subnet, True, scenario, touches=touches,
                   solver_p=solver if solver_p is None else solver_p, solver_delay=(8.0, 20.0))
        pop.clients.append(c)
        pop.gens.append(bot(c, random.Random(rng.random()), profile, end_t))

    def emulator(dev_id, accel="none", coupling=0.0):
        return Device(dev_id, "emulator", accel_profile=accel, model="emulator", os_build="emu",
                      tap_coupling=coupling)

    direct = lambda poll, par=1: BotProfile(poll=poll, full_path=False, delays=FAST, parallel=par)
    human_like = BotProfile(poll=(0, 0), full_path=True, delays=HUMANISH, human_timing=True)

    if scenario == "benign_only":
        pass
    elif scenario == "single_bot":
        add_bot(0, Device("script-0", "script", accel_profile="none", tap_coupling=0.0), "dc-1",
                direct((0.2, 0.4)))
    elif scenario == "multi_acct_same_device":
        emu = emulator("emu-shared")
        for k in range(n(10)):
            add_bot(k, emu, "dc-1", direct((0.5, 1.0)))
    elif scenario == "rotating_ids":
        for k in range(n(30)):
            if k % 2 == 0:   # spoof the device_id of a real customer's phone
                victim = rng.choice(benign_devices)
                dev = Device(victim.device_id, "spoofed", accel_profile="spoofed",
                             claimed_hw=hw_id_for(victim.hw_serial), model=victim.model,
                             os_build=victim.os_build, tap_coupling=0.85)
            else:            # brand-new random id each account
                dev = emulator(f"emu-r{k}-{rng.randrange(10**6)}", "spoofed", 0.85)
            add_bot(k, dev, f"resproxy-{k}", direct((0.8, 1.5)), solver=0.6)
    elif scenario == "high_freq_monitor":
        for k in range(n(5)):
            add_bot(k, emulator(f"emu-h{k}"), "dc-2", direct((0.08, 0.15)))
    elif scenario == "parallel_checkout":
        for k in range(n(10)):
            add_bot(k, emulator(f"emu-p{k}"), "dc-3", direct((0.5, 1.0), par=8))
    elif scenario == "timing_mimicry":
        # emulators can synthesize any sensor stream, including tap impulses
        for k in range(n(30)):
            add_bot(k, emulator(f"emu-m{k}", "spoofed", 0.85), f"resproxy-{k}", human_like,
                    touches="injected", solver=0.6)
    elif scenario == "phone_farm_rotation":
        prof = BotProfile(poll=(0.8, 1.5), full_path=True, delays=FAST)
        k = 0
        for p in range(n(10)):
            for inst in range(3):   # app cloned/reinstalled -> new device_id, same hardware
                dev = _phone(pop, f"farm-{p}-i{inst}-{rng.randrange(10**6)}", f"SN-farm{p}", 200,
                             "Budget-A15", "Budget-A15-b1", accel="rack", coupling=0.03, known=False)
                add_bot(k, dev, "farm-wifi", prof, touches="injected", solver=0.6)
                k += 1
    elif scenario == "phone_farm_scripted":
        # used phones of mixed models, enrolled over months, on a motion rig so
        # accelerometer variance looks handheld.  Device signals are clean;
        # injected touches do not line up with the rig's motion.
        prof = BotProfile(poll=(0.8, 1.5), full_path=True, delays=FAST)
        for k in range(n(30)):
            m = _pick_model(rng)
            dev = _phone(pop, f"farms-{k}", f"SN-farms{k}", rng.uniform(60, 400), m, f"{m}-b{rng.randrange(3)}",
                         accel="handheld", coupling=0.15)
            add_bot(k, dev, f"cgnat-{rng.randrange(15)}", prof, touches="injected", solver=0.6)
    elif scenario == "phone_farm_mimicry":
        # a typical farm: one bulk purchase of identical phones, enrolled together,
        # sitting on a shelf, driven by touch injection with human-like timing
        base = rng.uniform(60, 400)
        for k in range(n(30)):
            dev = _phone(pop, f"farmm-{k}", f"SN-farmm{k}", base + rng.uniform(0, 1.5),
                         "Budget-A15", "Budget-A15-b2", accel="rack", coupling=0.03)
            add_bot(k, dev, f"cgnat-{rng.randrange(15)}", human_like, touches="injected", solver=0.6)
    elif scenario == "adaptive_farm":
        # attacker who knows every BotShield feature: mixed models enrolled months
        # apart, physical robotic tappers (real impulses, desk-like motion),
        # human timing, one account per phone, carrier IPs.  Expected to evade.
        for k in range(n(30)):
            m = _pick_model(rng)
            dev = _phone(pop, f"farma-{k}", f"SN-farma{k}", rng.uniform(30, 900), m, f"{m}-b{rng.randrange(3)}",
                         accel="desk", coupling=0.85)
            add_bot(k, dev, f"cgnat-{rng.randrange(15)}", human_like, touches="injected", solver=0.6)
    else:
        raise KeyError(scenario)
    return pop
