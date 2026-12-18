# Row 0.7 on Linux: systemd as PID 1 with systemd-resolved, so a trial can
# route one suffix to Koi's loopback zone. Runs privileged inside the
# Docker VM only:
#   docker build -t koi-roster-resolved:1 tools/certmesh-lab/resolved
FROM koi-roster-lab:1
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    systemd-sysv systemd-resolved libnss-resolve && rm -rf /var/lib/apt/lists/* \
 && useradd -m browser
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
