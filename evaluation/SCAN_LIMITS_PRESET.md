# Scan limits, written down before the second lab run (Member 3, 2026-12-17 18:40)

Set from normal use only: 2.0 h of Member 2's Windows recordings. (The Mac
recordings have no connection readings, so they say nothing here.) Those
recordings predate the 60 s counts, so these are upper bounds per 60 s:
different ports at most 13, new connections (so also hosts) at most 66, failed
connections at most 25.

| Rule | Limit | Why |
|---|---|---|
| P | 25 or more different ports in 60 s | about twice the normal maximum |
| H | 30 or more different hosts in 60 s **and** at least half of the new connections in those 60 s failed | hosts alone would flag browsing |
| F (old) | 30 failed connections in 60 s | from the first lab run, for comparison |

Expected: P catches S1-S4 and S6; H catches S5; scans of closed ports (S4, S7)
partly missed because the app looks every 5 s; B5 (torrent-like) flagged by P.
Any other limit reported later was chosen after seeing the results.
