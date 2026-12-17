# The 60 s scan rule in the detector (Member 3, 2026-12-17)

The rule is now part of the existing `port_scan` layer, in Python and Rust, fed
by Member 1's 0.5 s connection reader (283fe2e). THREAT rises if, in the last
60 s, the app opened connections to **25 or more different ports**, or to **30 or
more different hosts with at least half of the new connections failing**. Below
those limits it adds exactly 0. The old per-tick rule stays. `contracts/` and
the shipped models are unchanged.

Ten isolated Linux labs, real `nmap`, the real client through the relay, the
detector's own THREAT (caught = 0.5 or more). Limits unchanged since
`SCAN_LIMITS_PRESET.md`, which was written before any of these runs.

| Event | Before (per-tick rule only) | **Now** | Median delay |
|---|---|---|---|
| S1 fast scan, 100 firewalled ports | 0/10 | **10/10** | 6 s |
| S2 default scan | 0/10 | **10/10** | 8 s |
| S3 slow scan, 10 ports per 5 s | 0/10 | **10/10** | 16 s |
| S4 1000 closed ports, fast | 1/10 | **10/10** | 4 s |
| S5 one port on 200 firewalled hosts | 0/10 | **10/10** | 6 s |
| S6 very slow, 1 port per 2 s | 0/10 | **9/9** | 51 s |
| S7 one closed port on 200 hosts | 0/10 | **4/10** | 1 s |
| B4 benign: 60 web servers in 20 s | 0/10 | 0/10 | |
| B5 benign: torrent-like, half the peers dead | 2/10 flagged | **10/10 flagged** | |

"Before" is the earlier batch (`SCAN_COUNT_RESULTS.md`). One S6 run hit the
script's 240 s limit and was left out. Quiet periods: no alarms in 0.42 h.

## Limits

- **False alarms on real use are not measured yet.** The limits come from 2.0 h
  of one Windows laptop, read every 5 s. They stay provisional until checked on
  recordings made with the 0.5 s reader (header v5).
- Torrents and similar programs look like scans. B5's share of dead peers is my
  assumption.
- The alarm stays on for up to about a minute after a scan, because it looks
  back 60 s.
- Slower scans than about 25 ports a minute are still missed. macOS cannot read
  connections yet, so the rule never fires there.
- Linux labs only. Member 1's `nmap` scans of their own Windows laptop reached
  101 and 301 ports, which is over the limit; the rule itself was not yet in
  that build.
- Ten tries per attack: 10/10 has a one-sided 95% lower bound of 74%. This is
  development data, not the blind test.

Scripts: `lab/scan_counts.py`, `lab/score_rule.py`. Numbers: `results/scan_rule.json`.
