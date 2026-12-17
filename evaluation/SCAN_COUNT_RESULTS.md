# Scans against the 60 s port and host counts (Member 3, 2026-12-17)

Two batches of ten isolated labs, real `nmap`, real client through the relay.
Limits were written down first (`SCAN_LIMITS_PRESET.md`): **P** = 25 different
ports in 60 s; **H** = 30 different hosts in 60 s with at least half of the new
connections failing. First column: Member 1's recorder (f4878d1). Other columns:
0.25 s snapshots of the Linux TCP table, thinned out, same limits (prototype).

| Event | Old detector | P or H, look every 5 s | every 1 s | **every 0.5 s** |
|---|---|---|---|---|
| S1 fast scan, 100 firewalled ports | 0/10 | 2/10 | 100% | **100%** |
| S2 default scan | 0/10 | 10/10 | 100% | **100%** |
| S3 slow scan, 10 ports per 5 s | 0/10 | 0/10 | 100% | **100%** |
| S4 1000 closed ports, fast | 1/10 | 1/10 | 55% | **100%** |
| S5 one port on 200 firewalled hosts | 0/10 | 10/10 | 100% | **100%** |
| S6 very slow, 1 port per 2 s | 0/10 | 0/10 | 100% | **100%** |
| S7 one closed port on 200 hosts | 0/10 | 0/10 | 10% | 20% |
| B4 benign: 60 web servers in 20 s | 0/10 | 0/10 | 0% | **0%** |
| B5 benign: torrent-like, half the peers dead | 2/10 | 10/10 flagged | flagged | flagged |

**The limit is how often the app looks, not the threshold.** At 5 s it saw about
20 of S3's 100 ports. Reading the table took 0.5 ms (median) in the lab.

Still open:
- Normal use: at most 13 different ports a minute, but that was measured at 5 s
  over 2.0 h on one Windows laptop. A faster look sees more normal traffic too,
  so the limits need new recordings made with it before they are frozen.
- Torrents look like scans to these rules. B5's dead-peer share is my assumption.
- S7 stays mostly missed: closed ports answer within one round trip.
- Windows may handle closed ports and read costs differently. Not measured.
- Ten tries per attack: 10/10 has a one-sided 95% lower bound of 74%.

Scripts: `lab/scan_counts.py` (`POLL=1` for the second batch), `lab/score_scans.py`,
`lab/score_poll.py`. Numbers: `results/scan_counts.json`, `results/scan_poll.json`.

The 0.25 s snapshots (20 MB) are kept out of git; `POLL=1` records new ones.
