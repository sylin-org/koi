#!/bin/sh
# Certmesh Gate 2 and Gate 3 daemon tests, Linux container only, as root.
#
# Certmesh starts only in Koi running as the machine's service account
# (ADR-048 D1: `koi`, or root as row 0.10's fallback), and on Linux only
# root changes the mesh and seals with the host key (the owner's rulings c
# and d). So crates/koi/tests/certmesh_daemons.rs runs here as root: built
# in rust:slim, then run once, every test including the long ones, inside
# a Debian container with systemd as its first process (for
# `systemd-creds`). The daemons it starts run as root too; the service as
# `koi` is scripts/lab/certmesh-account.sh. The lab_* kits skip themselves.
# Nothing is installed or changed on the host; the container is privileged
# because systemd needs it, and is removed at the end.
#
#   sh scripts/lab/certmesh-daemons.sh [test name filter...]
#
# The working tree is copied in, so uncommitted changes are tested. The
# build cache lives in the Docker volume koi-certmesh-lab-target.
set -eu
export MSYS_NO_PATHCONV=1
cd "$(git rev-parse --show-toplevel)"
echo "tree at $(git rev-parse --short HEAD), with working changes"
[ "${KOI_LAB_SKIP_BUILD:-}" = 1 ] ||
tar --exclude=./.git --exclude=./target --exclude=./fuzz/target -cf - . |
  docker run --rm -i -v koi-certmesh-lab-target:/target \
    -e CARGO_TARGET_DIR=/target rust:slim sh -c '
      set -e
      rm -rf /src && mkdir /src && tar -x -C /src && cd /src
      cargo test --locked -p koi-net --test certmesh_daemons --no-run 2>&1 |
        sed -n "s/.*Executable tests\/certmesh_daemons.rs (\(.*\))/\1/p" > /target/certmesh-daemons.path
      test -s /target/certmesh-daemons.path
      chmod -R a+rX /target'

docker build -q -t koi-certmesh-systemd:1 - >/dev/null <<'DOCKERFILE'
FROM debian:trixie
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y \
    --no-install-recommends systemd systemd-sysv dbus tcpdump python3 procps \
    ca-certificates && rm -rf /var/lib/apt/lists/*
DOCKERFILE

name=koi-certmesh-daemons-$$
docker run -d --name "$name" --privileged --cgroupns=private \
  --tmpfs /run --tmpfs /run/lock -v koi-certmesh-lab-target:/target:ro \
  koi-certmesh-systemd:1 /lib/systemd/systemd >/dev/null
trap 'docker rm -f "$name" >/dev/null 2>&1' EXIT
for _ in $(seq 1 30); do
  state=$(docker exec "$name" systemctl is-system-running 2>/dev/null || true)
  case "$state" in running|degraded) break ;; esac
  sleep 1
done
docker exec "$name" sh -c '
  set -e
  systemctl --version | head -1
  bin=$(cat /target/certmesh-daemons.path)
  echo "running $bin as $(id -un)"
  cd /tmp
  env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/tmp TMPDIR=/tmp \
    "$bin" --include-ignored --test-threads=1 --nocapture "$@"
' sh "$@"
