# Final presentation script (about 6 minutes)

You present from `BotShield_Presentation.ipynb`.

- **Before recording:** open the notebook and choose **Run All**. It takes about 70 seconds. Every output is then already on screen, so during the recording you only scroll.
- **During recording:** only re-run a cell if you want the audience to see it run live.
- **▶ RUN** means click run on the cell just below that heading. Everything else is what you say.
- If your numbers differ slightly from the ones below, read the numbers on screen.

---

### Title and 1. Problem and motivation (≈ 40 s)

*[Top of notebook]*

> "Hi, I'm Eduardo Galvez, and this is BotShield, my individual final project.
> When a limited product drops, like a console bundle, sneakers or concert tickets, bots buy the stock in seconds and resell it.
> I ran into this trying to buy the Zelda Switch 2 bundle.
> OWASP calls this attack OAT-005, Scalping.
> Imperva's 2025 report says 37 percent of all internet traffic is bad bots, and the FTC is suing ticket brokers under the BOTS Act.
> Most of this shopping now happens in mobile apps, and that's the setting I focus on."

### 2. Threat model (≈ 40 s)

*[Scroll to the table]*

> "The assets are the limited inventory and fair access for real customers.
> I treat the phone and the app as attacker-controlled. The server and the platform's attestation service are trusted.
> The attacker wants more than the two-per-account limit.
> They can run many accounts on emulators or real phone farms. They can rotate or copy device IDs, use proxies, fake human timing, inject touches, and pay a CAPTCHA-solving service.
> I assume they can't pull hardware keys out of a phone.
> Payment fraud, account takeover and resale are out of scope."

### 3. Solution and contribution (≈ 45 s)

*[Scroll to the formula]*

> "BotShield scores every request two independent ways.
> The device score D asks: is this a genuine phone owned by one person? It uses hardware attestation, many app IDs on one hardware key, account sharing, device age and motion sensors.
> The behavior score B asks: does this account act like a person in the app? It looks at request rate, timing regularity, how fast it checks out, and skipped screens.
> They combine as R equals one minus one-minus-D times one-minus-B. A strong signal from either view counts.
> For the final version I added two phone-farm signals.
> 'Cohort' catches many identical phones first seen on the same day.
> 'Tap mismatch' catches touches that don't make the small accelerometer bump a real finger makes.
> Thresholds are calibrated only on legitimate shoppers, and responses go from slow down, to a challenge, to a block."

### 4. Implementation (≈ 30 s)

*[Scroll through the code cells. Pause on the `features.py` cell and point at `WEIGHTS`.]*

> "Everything runs inside this notebook.
> There's a simulated attestation service, the store backend with a two-per-account limit, 400 simulated shoppers including a realistic rush at drop time, ten attack scenarios, the risk score here, and the defenses.
> The thresholds are calibrated on legitimate traffic using seeds that are never used for testing."

### 5. Normal operation (≈ 15 s)

**▶ RUN** *(scenario list + normal run)*

> "With no attacker, real customers buy all 150 units. BotShield adds about 50 microseconds per request and flags about 2 percent of shoppers, which is the budget I set."

### 6. Attack (≈ 25 s)

**▶ RUN**

> "Now 30 emulators with human-like timing.
> They take 57 of 150 units.
> The rate limiter never fires, because no single account is fast.
> A CAPTCHA on every checkout only cuts them to 41 units, since they pay a solving service, and it would make every real shopper solve one."

### 7. Defense (≈ 60 s)

**▶ RUN**

> "Behavior-only misses these bots, because the timing looks human.
> Attestation alone catches emulators, because they can't sign with a real hardware key, and so does BotShield."

**▶ RUN** *(the S8 / S9 cell)*

> "Attestation fails against real phones.
> In S8, clean phones check out with script speed. Device-only misses all of them and behavior catches them.
> In S9, identical bulk-bought phones mimic human timing. My progress-check version let 35 units through. The final version stops all of them."

**▶ RUN** *(score breakdown)*

> "Here's why one bot was caught: tap mismatch and cohort. A legitimate shopper near the top of the range stays under the threshold."

### 8. Key results (≈ 50 s)

**▶ RUN** *(mini-experiment; it takes about 45 seconds, so either talk over it or rely on the pre-run output)*

> "Across all ten attacks, the rate limit lets bots take up to 40 percent of the inventory.
> BotShield brings that to zero or about zero in nine of ten.
> It challenges about 2 percent of real shoppers, versus 64 percent for CAPTCHA-on-everything."

*[Scroll to the 5-seed figures under it]*

> "The full five-seed evaluation in the report shows the same thing.
> At a fixed 2 percent false-positive rate, each single view has a blind spot that only the combination covers.
> It holds when I raise the attacker from 10 to 100 accounts.
> The costs are about 60 microseconds and about 9 kilobytes of state per account."

### 9. Limitations and lesson learned (≈ 45 s)

**▶ RUN**

> "The honest failure is S10: an adaptive farm with diverse aged phones, robotic tappers that make real finger bumps, and human timing. It still gets 39 percent.
> At that point the attacker is paying close to the cost of real people, so purchase limits and queues still matter.
> There's also a trade-off when the attestation service is down. Treating outages as 'bot' would flag 36 percent of real shoppers. Treating them as neutral costs nothing, because one good check later is enough.
> Other limits: this is a simulation, attestation is modeled with HMAC, and if far more fast shoppers show up than I calibrated for, false positives double to about 4 percent."

> "The lesson I learned: every signal has a blind spot the attacker can choose. A defense only holds when the views are independent, so beating one doesn't beat the other."

### 10. Contributions (≈ 5 s)

> "This is an individual project. I did the threat model, simulator, attacks, detector, evaluation and report. Thanks."
