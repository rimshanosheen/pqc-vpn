# server/loadtest — Week 10 load and soak testing

Tooling to stress the handshake server and check that repeated
connect / disconnect / rekey cycles leave no leaked state and no crashed
sessions (`TEAM_TIMELINE_PROPOSAL.md`, Member 2 Week 10). Results:
`PROGRESS.md`, Member 2 Week 10.

**Everything here runs against an isolated test instance, never the
production server.** It uses the same image, but has its own WireGuard
interface (`wgtest`, `10.9.0.0/24`, udp 51830), a handshake port bound to
`127.0.0.1:51831` (unreachable from outside), and its own identity, registry
and session log in `/var/lib/pqc-loadtest`.

## Pieces

| | what |
|---|---|
| `load-test` (binary, in the server image) | N concurrent PQC clients: full handshakes, live rekeys, reconnects of known WireGuard keys, and with `--chaos P` the abuse a public server sees (downgrades, wrong sessions, replayed hellos, mid-handshake hang-ups, garbage bytes). **Every operation has an expected outcome**: success or a specific `PROTOCOL.md` §4.7 code. Anything else counts as *unexpected*, and the run fails unless that count is 0. `0x07` is tallied separately. |
| `instance.sh up\|down\|status` | the isolated test server. The guard is relaxed by default; `RATE_BURST=20 RATE_PER_MIN=30` gives production limits. |
| `monitor.sh SECS OUT.csv` | samples the test server every few seconds: threads, RSS, open fds, TCP connections, `wgtest` peers, registry peers, log lines, free memory, load. |
| `netns-soak.sh CLIENTS MIN REKEY_SECS` | **real WireGuard tunnels**, one per network namespace. Each does a real PQC handshake, then pings `10.9.0.1` 5×/s while it is rekeyed every `REKEY_SECS` (512 → 768 → 1024 → reconnect), with each new PSK hot-swapped into the running interface. Ping loss is the data-plane cost of rekeying. |
| `soak.sh SOAK_MIN DRAIN_MIN` | all of the above at once, then a drain to check that everything returns to baseline. |

## Running it (on the droplet)

```bash
cd /opt/pqc-vpn-src/server/loadtest          # deploy-docker.sh puts the repo here
sudo bash instance.sh up

# throughput / latency
sudo docker run --rm --network host -v /var/lib/pqc-loadtest:/var/lib/pqc-loadtest \
    --entrypoint /usr/local/bin/load-test pqc-vpn/handshake-server:latest \
    127.0.0.1:51831 @/var/lib/pqc-loadtest/id.pub --workers 4 --duration-secs 60

# the soak (detached; results in /var/lib/pqc-loadtest/results/B-*)
sudo nohup setsid bash soak.sh 30 15 > /tmp/soak.log 2>&1 < /dev/null &

sudo bash instance.sh down
```

Locally, against a dry-run server:
`cargo run --release -p handshake-server --bin load-test -- 127.0.0.1:51899 @id.pub --chaos 0.3`.
`cargo test -p handshake-server --test loadgen` runs a short chaos load
in-process as part of the normal test suite.

## Host prerequisite

`server/deploy/host-tuning.sh`, which `provision.sh` runs, raises the
netfilter conntrack table. Without it, more than ~70 new connections/s fills
the default 8192-entry table, and the kernel drops new packets for the whole
machine. This was the first thing the load test found.
