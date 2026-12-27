FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09 AS base
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates libssl3t64 libsqlite3-0 libudev1 libsystemd0 libpam0g libgcc-s1 tzdata \
    && rm -rf /var/lib/apt/lists/*
COPY notices/ /usr/share/doc/kanidm/
WORKDIR /data

FROM base AS tools
COPY tools/ /sbin/
RUN mkdir -p /etc/kanidm && touch /etc/kanidm/config
CMD ["/sbin/kanidm", "-h"]

FROM base AS server
COPY kanidmd /sbin/kanidmd
COPY hpkg/ /hpkg/
EXPOSE 8443 3636
HEALTHCHECK --interval=60s --timeout=10s --start-period=60s --retries=3 CMD ["/sbin/kanidmd", "scripting", "healthcheck"]
CMD ["/sbin/kanidmd", "server"]
