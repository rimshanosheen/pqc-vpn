# Byte counts are wrong with the tunnel up on Linux and macOS: evidence and fix (for Member 1)

**Correction, 2026-12-17: Windows is not affected.** Member 1 tested it live and
found traffic counted once. The code agrees: on Windows `sysinfo` 0.33 skips any
adapter without a hardware address (`windows/network.rs`,
`PhysicalAddressLength == 0`), which leaves out WireGuard and loopback. An
earlier version of this note implied every platform was affected. The table
below is Linux. macOS is expected to be affected (its loopback was measured
being counted) but has not been measured with the tunnel up.

2026-12-17, Member 3. 50 MB sent with iperf3 through the real client, server and
relay in an isolated Linux lab (`lab/tunnel_lab.sh`, `lab/byte_count.py`).

| path | iperf3 | capture on physical link | detector before | detector after fix |
|---|---|---|---|---|
| no tunnel | 50 MB | 50 | 50 | 50 |
| tunnel, UDP | 50 | 55 | **108** | 55 |
| tunnel, relay (as shipped) | 50 | 57 | **111** | 57 |

Upload figures; download is the same within 0.3 MB.

**Cause.** `traffic.rs` adds up the physical adapter and the WireGuard adapter.
`device_state.rs` (the RL agent's UPLOAD) also adds loopback, which carries the
relay's traffic: at 1 MB/s through the relay it read **3.3 MB/s**. On macOS,
`traffic.rs` misses loopback too, because it is named `lo0`, not `lo`.

**Fix.** `patches/member1_byte_count.patch`: both counters use only physical
adapters, through the existing `is_virtual` check. All 54 desktop tests pass,
2 of them new. Apply with `git apply evaluation/patches/member1_byte_count.patch`.

**Still to check.** The fix was measured on Linux only. macOS needs one live
transfer. On Windows it should change nothing; the unit test covers the names. The
remaining 10-15% is real tunnel overhead.

**Effect until it is merged (Linux, and macOS if confirmed).** Detector upload
thresholds trigger at less than half their intended speed, and the agent sees
uploads over 3 times too large. Mac recordings made with the tunnel on before
the fix must not be used for tuning. Windows recordings are fine.

Repeat in the lab VM, with a release build of the client and server:
`sudo env BIN=<dir> evaluation/lab/tunnel_lab.sh up`, then
`sudo env BIN=<dir> python3 evaluation/lab/byte_count.py out.json`.
