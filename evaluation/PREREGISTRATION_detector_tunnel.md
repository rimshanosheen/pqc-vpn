# Pre-registration: the anomaly detector on the app as shipped (full tunnel) (Member 3)

**DRAFT, 2026-12-17.** Written before any full-tunnel recording exists and
before any detector change. It freezes when Hammad approves it and section 9's
blockers are settled. Companion: `ATTACK_LIST_detector.md`.

## 1. Questions

1. What does the *current* detector catch and miss with the full tunnel on?
2. Does a changed detector close the gaps that can be closed (A2 slow scan,
   A3 host sweep, A5 slow or masked upload) without more false alarms?

## 2. What will not be claimed, whatever the data shows

- Telling data theft from a backup of the same size and speed.
- Detecting a relay that adds steady delay, or passive recording.
- Detecting a scan of *closed* ports with today's 5 s table snapshots.

## 3. Data split

| set | what | use |
|---|---|---|
| Old recordings (`evaluation/raw/member2/`, `evaluation/benign/`), including the ones named "held-out" | no tunnel; every one has already been scored | development only |
| **Dev-T** (new) | full tunnel, Hammad's Mac and one Windows laptop | design and tuning |
| **Held-T** (new) | full tunnel, **a person, laptop and network not in Dev-T** | scored once |

Held-T minimum:
- **Benign: 24 h** in at least 6 sessions, at least 2 networks, with normal
  use, and including a cloud backup, a video call, a large download and a
  network switch, each noted in the log.
- **Attacks: 20 episodes of each class** in section 4, at random times.

Why 24 h: zero alarms in 24 h only shows fewer than 0.125 an hour (one-sided
95%, if alarms were independent), about one per 8-hour day. The 60 minutes of
benign Windows held-out data behind the current "0 false alarms" claim cannot
show that.

With one laptop the result is for *that* laptop. Two people is better; six
sessions is the least the session-level interval can use.

## 4. Attack classes (our own machines and server only)

| class | how | truth label |
|---|---|---|
| S1 fast scan | `nmap -sT -T4`, 100 ports | command log + Zeek `conn.log` |
| S2 default-speed scan, dropped ports | `nmap -sT -T3` | same |
| S3 slow scan | `nmap -sT --scan-delay 500ms` (about 10 ports per 5 s) | same |
| S4 S3 against **closed** ports | same, closed ports | same; **reported, no target** |
| S5 host sweep | one port, 200 addresses in our own VM subnet | same |
| U1 fast upload | `iperf3`, 1 MB/s, 2 min | iperf3 log |
| U2 slow upload | `iperf3 -b 1.6M` (200 KB/s), 10 min | same |
| U3 masked upload | 2 MB/s up with 1 MB/s down, 5 min | same |
| P1 variable relay | `tc netem delay 300ms 200ms` on a router VM | netem log |
| P2 steady relay | `tc netem delay 200ms` | same; **reported, no target** |

S1-S5 must not touch machines we don't own. If eduroam rules forbid scanning,
they run on the home network or inside the VM.

## 5. Blinding

A teammate runs the attacks from a random schedule, keeps the times, and sends
Hammad only the sha256 of the schedule file before scoring. The detector's
output is committed first; then the schedule is opened and its hash checked.

## 6. Outcomes and targets

Alarm = the first tick of a run with THREAT >= 0.5; runs less than 60 s apart
count as one. "Large upload" notices are counted separately if decision D1
(section 9) creates them.

| outcome | target |
|---|---|
| T1 false alarms, benign Held-T | **at most 1 in 24 h** |
| T2 benign ticks >= 0.5 | at most 0.5% |
| T3 S1 caught within 10 s; S2, S3, S5 within 120 s | **19 of 20** each (95% lower bound 75%) |
| T4 U1 noticed within 30 s; U2, U3 within 5 min | 19 of 20 each, as *large upload* |
| T5 a backup or video call raises a *threat* | 0 |
| T6 P1 caught within 2 min | 16 of 20 (a modest claim, stated as such) |
| T7 Python and Rust agree on the contract vectors | exact, as today |

Reported for every class: caught / total, median delay, the layer credited,
and Clopper-Pearson intervals. False alarms per hour carry an interval that
resamples whole **sessions**, not ticks, beside the exact Poisson one. Each
number is reported for the current detector and the changed one on the same
recordings.

## 7. Candidate designs (chosen on Dev-T only)

- **Scans:** counts over 60 s and 300 s windows of failed connections and
  distinct ports; against CUSUM on failed connections.
- **Uploads:** net and total upload over 60 s and 300 s; against CUSUM on
  upload rate.
- **Baseline:** the current detector.

Simplest design within 1 alarm and 1 catch of the best wins. Constants are
written into section 10 and hashed **before** Held-T is opened.

**Isolation Forest:** compare (a) the product without it, (b) fed by real
packet captures from Dev-T. Keep it only if (b) catches a class that the rules
miss at the same false-alarm rate, **and** the app can capture packets without
asking the user for more privileges than it has now. Otherwise recommend
removing it from the product and from the Threats page.

## 8. Stopping rules

- Held-T is scored **once**. If a target fails, it is reported as failed; the
  set becomes development data and any new claim needs new recordings.
- At most three design rounds on Dev-T. If T1 and T3 can't both be met there,
  stop and report.
- If Dev-T shows tunnel byte counts are doubled, stop all threshold work until
  Member 1's fix is in. Thresholds tuned on doubled counts would be wrong.

## 9. Needed before this can freeze

**Decisions (Hammad)**
- **D1.** Split "large upload" from "threat"? It would be shown, but would not
  raise THREAT or shorten key life. *Recommended*, because today's inputs
  cannot tell theft from backup. It changes what THREAT means: a contract
  change, so Members 1 and 2 must agree.
- **D2.** Who records Held-T and runs the blind schedule?

**From Member 1**
- **M1.** (Settled for Windows, which counts once; patch ready for macOS and
  Linux: `BYTE_COUNT_FOR_MEMBER1.md`.) The correct byte measurement with the tunnel up. Proposal: count the
  physical interface only. Check: send 50 MB with `iperf3` through the tunnel;
  the app should report 50 MB plus 3-10% overhead, not about 100 MB.
- **M2.** Counts of distinct destination *ports* and *hosts* over the last 60 s
  (A1-A3). Per-tick counts can't be added up, and the lab showed S3 can't be
  separated from normal use without them.
- **M3.** macOS connection, retransmit and DNS readings. Without them every
  scan class is untestable on a Mac, so the second Dev-T machine and Held-T
  must be Windows.

**Tools**
- Present: `nmap`, `tcpdump`, `tshark`, the `pqceval` VM.
- `iperf3` is installed in the lab VM. Missing: Zeek.
- Recorder: `record_detector` runs without a tunnel of its own. Run it beside
  the connected app, and log the interface counters separately.

## 10. Final constants

(to be filled from Dev-T, then hashed, before Held-T is opened)

## 11. Deviations log

(none)
