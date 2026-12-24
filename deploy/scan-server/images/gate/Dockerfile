# syntax=docker/dockerfile:1
# The gate (SCANNING-SPEC 11.3). Every scan gets one. It owns the network that the scanner joins,
# and its firewall drops everything except TCP to the approved addresses and ports.
FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
RUN apt-get update \
 && apt-get install -y --no-install-recommends nftables \
 && rm -rf /var/lib/apt/lists/*
COPY watch.sh /usr/local/bin/watch.sh
RUN chmod 0555 /usr/local/bin/watch.sh && mkdir /work
CMD ["/usr/local/bin/watch.sh"]
