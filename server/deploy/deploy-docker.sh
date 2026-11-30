#!/usr/bin/env bash
# server/deploy/deploy-docker.sh
#
# Containerised deploy of the handshake server. Run from the repo root in WSL:
#
#     bash server/deploy/deploy-docker.sh [DROPLET_IP] [SSH_USER]
#
# Defaults: 168.144.73.113  member2
#
# Installs Docker on the droplet if needed, ships the current working tree as the
# build context (works with uncommitted changes), stops the systemd service, and
# brings the container up with `docker compose`. The ML-DSA-65 identity is a
# bind-mounted volume (/var/lib/pqc-vpn) so it is unchanged across the switch.

set -euo pipefail

IP="${1:-168.144.73.113}"
SSH_USER="${2:-member2}"
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
REMOTE_SRC=/opt/pqc-vpn-src

ssh_do() { ssh -o BatchMode=yes "$SSH_USER@$IP" "$@"; }

# Which commit is being deployed: baked into the image (label + env), shown by
# `docker inspect` and the status page. scripts/deploy.ps1 passes GIT_COMMIT
# from Windows, because git inside WSL on a Windows checkout reports every
# file as modified (line endings), so "-dirty" would always be set here.
if [ -z "${GIT_COMMIT:-}" ]; then
    GIT_COMMIT="$(git -C "$REPO" rev-parse --short HEAD 2>/dev/null || echo unknown)"
fi
echo "==> deploying $GIT_COMMIT to $SSH_USER@$IP"
DEPLOY_START_MS="$(($(date +%s) * 1000))"

echo "==> ensuring Docker on the droplet"
ssh_do 'command -v docker >/dev/null || {
    sudo apt-get update -qq
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y docker.io docker-compose-v2
    sudo systemctl enable --now docker
}'

echo "==> packaging build context"
# client/rl_agent/models/ is NOT excluded: since Weeks 7-8 vpn_core embeds the
# ONNX policy and the Isolation Forest JSON from it at compile time (~2 MB).
tar czf /tmp/pqc-ctx.tar.gz -C "$REPO" \
    --exclude='./.git' --exclude='./target' --exclude='*/target' \
    --exclude='./venv' --exclude='*/node_modules' --exclude='./node_modules' \
    --exclude='./notebooks' \
    --exclude='./dashboard' --exclude='*.pyc' \
    .

echo "==> uploading + extracting to $REMOTE_SRC"
scp -o BatchMode=yes -q /tmp/pqc-ctx.tar.gz "$SSH_USER@$IP:/tmp/"
rm -f /tmp/pqc-ctx.tar.gz
ssh_do "sudo rm -rf $REMOTE_SRC && sudo mkdir -p $REMOTE_SRC \
    && sudo tar xzf /tmp/pqc-ctx.tar.gz -C $REMOTE_SRC && rm /tmp/pqc-ctx.tar.gz \
    && sudo chown -R $SSH_USER:$SSH_USER $REMOTE_SRC \
    && find $REMOTE_SRC -path '*/target' -prune -o -type f -newer /dev/null -print0 | xargs -0 touch"
# ^ Every file gets the upload time as its mtime. tar keeps the Windows
#   mtimes, and the Dockerfile's cargo cache mount compares mtimes: a file
#   edited shortly before the previous deploy's build could look older than
#   the cached artifact, and cargo would ship a STALE binary (found in Week
#   11: the new CMD passed --status-bind to an old binary, which crash-looped).
#   Touching costs a rebuild of the workspace crates only, not the registry.

echo "==> stopping the systemd service (Docker takes over)"
ssh_do 'sudo systemctl disable --now handshake-server 2>/dev/null || true'

# The container runs as root but with cap_drop: ALL, so uid 0 no longer bypasses
# file permissions (no CAP_DAC_OVERRIDE). The identity dir was created by the
# systemd service as user `pqcvpn`; hand it to root so the container can read it.
echo "==> handing /var/lib/pqc-vpn to root for the container"
ssh_do 'sudo mkdir -p /var/lib/pqc-vpn && sudo chown -R root:root /var/lib/pqc-vpn && sudo chmod 700 /var/lib/pqc-vpn'

echo "==> docker compose up --build  (first build compiles Rust; a few minutes)"
# Recreating the containers drops only handshakes in flight: WireGuard tunnels
# live in the host kernel (wg0) and peers.json persists, so connected clients
# keep working and the server re-adopts their peers on start.
PREV_IMAGE="$(ssh_do "sudo docker inspect -f '{{.Image}}' pqc-handshake-server 2>/dev/null" || true)"
ssh_do "cd $REMOTE_SRC/server && sudo GIT_COMMIT='$GIT_COMMIT' docker compose up -d --build"

echo "==> removing superseded images (keeps the build cache)"
ssh_do 'sudo docker image prune -f >/dev/null'

echo "==> post-deploy check"
# Both ports listening, the running image is this commit, and the server logged
# a server_start after this deploy began. No handshake is made (it would
# register a throwaway peer); scripts/acceptance.ps1 does the end-to-end check.
ssh_do "bash -s" <<EOF
set -u
ok=1
for i in \$(seq 1 30); do
    ss -ltn | grep -q ':51821 ' && ss -ltn | grep -q ':443 ' && break
    sleep 1
done
for p in 51821 443; do
    if ss -ltn | grep -q ":\$p "; then echo "  [PASS] listening on :\$p"; else echo "  [FAIL] nothing on :\$p"; ok=0; fi
done
running=\$(sudo docker inspect -f '{{index .Config.Labels "org.opencontainers.image.revision"}}' pqc-handshake-server 2>/dev/null)
if [ "\$running" = "$GIT_COMMIT" ]; then echo "  [PASS] running commit \$running"; else echo "  [FAIL] running commit '\$running', expected '$GIT_COMMIT'"; ok=0; fi
if sudo python3 -c '
import json, sys
since = int(sys.argv[1])
starts = [r for r in map(json.loads, open("/var/lib/pqc-vpn/sessions.jsonl")) if r.get("event") == "server_start" and int(r["ts_ms"]) >= since]
sys.exit(0 if starts else 1)' "$DEPLOY_START_MS"; then
    echo "  [PASS] server_start logged after this deploy"
elif [ "\$(sudo docker inspect -f '{{.Image}}' pqc-handshake-server)" = "$PREV_IMAGE" ] \
     && [ "\$(sudo docker inspect -f '{{.State.Running}} {{.RestartCount}}' pqc-handshake-server)" = "true 0" ]; then
    # Byte-identical image (same image ID, not just the same commit label):
    # compose left the running container alone.
    echo "  [PASS] image unchanged, container kept running (no restart needed)"
else
    echo "  [FAIL] no server_start in the session log since the deploy began"; ok=0
fi
[ \$ok = 1 ] && echo "  deploy OK" || { echo "  deploy has FAILURES"; exit 1; }
EOF

echo
echo "==> status"
ssh_do 'sudo docker ps --filter name=pqc-handshake-server --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"'
echo
ssh_do 'sudo docker logs --tail 15 pqc-handshake-server'
