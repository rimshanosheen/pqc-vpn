# Week 11 step 0b testbed (Member 3). Member 2's server image, unmodified,
# plus measurement tools only. Build server/Dockerfile as
# pqc-vpn/handshake-server:testbed-w11 first (run.sh does both).
FROM pqc-vpn/handshake-server:testbed-w11
RUN apt-get update \
    && apt-get install -y --no-install-recommends iproute2 iputils-ping tcpdump python3 procps coreutils \
    && rm -rf /var/lib/apt/lists/*
ENTRYPOINT []
