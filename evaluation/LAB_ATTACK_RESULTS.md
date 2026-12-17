# Real attacks against the current detector, through the tunnel (Member 3, 2026-12-17)

Five isolated labs, each with the real client (full tunnel, relay), server and
detector, fixed byte counting, and real `nmap`, `iperf3` and `tc netem`. Each
attack ran once per lab, in random order. Development data: candidate rules were
chosen after seeing it. Scripts: `lab/attacks.py`, `lab/score_attacks.py`.
Numbers: `results/lab_attacks.json`.

| Event | Current detector | Longer-window rule | Which rule |
|---|---|---|---|
| S1 fast scan, 100 firewalled ports | **0/5** | 3/5 | 30 failed connections in 60 s |
| S2 default-speed scan | **0/5** | 5/5 | same |
| S3 slow scan | **0/5** | 0/5 | same (see below) |
| S4 scan of 1000 closed ports | 2/5 | 2/5 | same; luck of snapshot timing |
| S5 one port on 200 hosts | **0/5** | 5/5 | same |
| U1 upload 1 MB/s | 5/5 | 5/5 | large upload: 20 MB in 2 min or 30 MB in 5 min |
| U2 upload 200 KB/s | **0/5** | 5/5, after ~90 s | same |
| U3 upload hidden by a download | **0/4** | 4/4 | same |
| P1 relay, varying delay | 2/5 | - | |
| P2 relay, steady +200 ms | 0/5 | - | undetectable, as declared |
| B1 benign cloud backup | **5/5 flagged as a threat** | 5/5 as a notice | large upload |
| B2 benign video call | 0/4 | 4/4 as a notice | large upload |
| B3 benign large download | 0/4 | 0/4 | large upload |

Three runs were left out because the transfer did not happen (listed in the
JSON). A catch means any tick over the line from the start of the event to 15 s
after it, with the rule started fresh so leftovers do not count.

## What this shows

1. **The detector misses real `nmap` scans of a firewalled host, even fast
   ones.** nmap opens about 10 connections at a time, so the app never sees the
   15 different ports in one tick that the rule needs (most seen: 11). Earlier
   tests opened 50 at once.
2. **Failed connections alone cannot catch slow scans.** S3 leaves 20-21 failures.
   An ordinary minute on the hotspot had 25, and on eduroam 20. A limit of 15
   catches S3 5/5 but alarms twice in 2.6 h of normal use. The number of
   *different* ports and hosts over a minute should separate them, but the app
   does not report it. **Needed from Member 1.**
3. **Volume rules see slow and hidden uploads, and also backups and calls.** That
   supports "large upload" as a notice, not a threat.
4. **False alarms on normal use:** the current detector gave 2 brief alarms in
   2 h of Windows recordings. The 20/30 MB rule gave none in 2.6 h. The
   30-failure rule gave none in **2.0 h** (corrected: the Mac recordings have no
   connection data). Both are far too little to show 1 per 24 h.

## Isolation Forest: recommend removing it from the product

| | alarms in 0.66 h of quiet time | catches |
|---|---|---|
| as shipped, given real packets | **127** | nearly everything, including all backups and calls |
| retrained on the other labs' normal traffic | 0 | 2/5 S4, 1/5 U1, 4/5 *benign* backups, nothing else |

It caught no attack class reliably that simple rules miss. Feeding it would also
need packet capture, which needs extra privileges. Limit: the retraining data was
lab traffic only. Until it is removed, the app should show it as not available.

## Limits

Linux, clean simulated background, one machine, 5 tries per attack (5/5 has a
95% lower bound of 48%). These results say where the gaps are. They are not the
final detection rates; the blind test is for that.
