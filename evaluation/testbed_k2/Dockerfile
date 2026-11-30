# Week 11 step-down testbed (Member 3): the step 0b tools image (Member 2's
# server image, unmodified, plus measurement tools) plus iptables for the
# router's ICMP filter and the server's emulated MSS clamp.
FROM pqc-vpn/testbed-w11-tools
RUN apt-get update \
    && apt-get install -y --no-install-recommends iptables \
    && rm -rf /var/lib/apt/lists/*
ENTRYPOINT []
