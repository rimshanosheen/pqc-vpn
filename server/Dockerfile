# syntax=docker/dockerfile:1
#
# PQC-VPN handshake server (server/handshake-server).
# Build context is the repo root:  docker build -f server/Dockerfile .
#
# Multi-stage: a Rust builder, then a slim Debian runtime that carries only the
# binary plus `wireguard-tools` (the server shells out to `wg set` / `wg show`).

# ---- builder ----------------------------------------------------------------
FROM rust:1-slim-trixie AS builder
# Week 11: no extra packages. The server builds vpn_core with
# `default-features = false`, so ONNX Runtime (`ort`, C++) is not linked and the
# Week 8 workaround (g++ here, libstdc++6 at runtime) is gone; the server's
# dependency tree has no C/C++ code at all. Debian 13 (trixie) stays because it
# is the current stable, not because anything needs it any more.
WORKDIR /build

# Copy the whole workspace. cargo needs every member manifest to resolve the
# workspace, but only `handshake-server` and its deps are compiled.
COPY . .

# BuildKit cache mounts keep the crate registry and target dir out of the image
# layer and make rebuilds fast. Copy the binary out before the mounts unmount.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/build/target \
    cargo build --release -p handshake-server \
        --bin handshake-server --bin wg-relay --bin session-report \
        --bin test-client --bin load-test \
    && cp target/release/handshake-server /handshake-server \
    && cp target/release/wg-relay /wg-relay \
    && cp target/release/session-report /session-report \
    && cp target/release/test-client /test-client \
    && cp target/release/load-test /load-test

# ---- runtime --------------------------------------------------------------
FROM debian:trixie-slim
# The deployed commit (server/deploy/deploy-docker.sh passes it).
ARG GIT_COMMIT=unknown
LABEL org.opencontainers.image.revision="${GIT_COMMIT}" \
      org.opencontainers.image.source="https://github.com/rimshanosheen/pqc-vpn"
ENV QRYPT_BUILD_COMMIT="${GIT_COMMIT}"
RUN apt-get update \
    && apt-get install -y --no-install-recommends wireguard-tools ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /handshake-server /usr/local/bin/handshake-server
# UDP-over-TCP relay for WireGuard (Week 8) — run by the `wg-relay` compose service.
COPY --from=builder /wg-relay /usr/local/bin/wg-relay
# Session-log summary (Week 9):
#   docker exec pqc-handshake-server session-report /var/lib/pqc-vpn/sessions.jsonl
COPY --from=builder /session-report /usr/local/bin/session-report
# Week 10 soak tooling, used only by server/loadtest/*.sh against an isolated
# test instance — never run against the production server.
COPY --from=builder /test-client /usr/local/bin/test-client
COPY --from=builder /load-test /usr/local/bin/load-test

# Identity seed + derived .pub live here; mount a volume so they survive
# container recreation (the .pub is pinned in every client). Also peers.json
# and, since Week 9, the session log sessions.jsonl (+ rotated sessions.jsonl.1).
VOLUME ["/var/lib/pqc-vpn"]

EXPOSE 51821/tcp 443/tcp
ENTRYPOINT ["/usr/local/bin/handshake-server"]
# --idle-timeout-secs: evict a peer only when BOTH its last PQC handshake and
# its last WireGuard handshake are over an hour old. A live tunnel re-handshakes
# every ~2 min, so it is never evicted; this stops one-off clients (the desktop
# app currently makes a fresh WireGuard key per run) filling the /24.
CMD ["--bind", "0.0.0.0:51821", \
     "--identity", "/var/lib/pqc-vpn/server-identity.seed", \
     "--wg-interface", "wg0", \
     "--wg-port", "51820", \
     "--tunnel-cidr", "10.8.0.0/24", \
     "--idle-timeout-secs", "3600", \
     "--status-bind", "10.8.0.1:8080", \
     "--mss", "1200"]
# --mss 1200 (Week 12): TCP MSS clamp on the handshake listener against
# path-MTU black holes, which stalled ML-KEM-1024 handshakes on a campus
# network (Member 3's Week 11 step 0a). Also the binary's default.
# --status-bind (Week 11): read-only status page on wg0's address only, so it
# is reachable from inside the tunnel and never from the internet. ufw allows
# it on wg0 only (server/deploy/provision.sh).
