#!/bin/sh
# Certmesh Gate 2, Linux container only: every address changes at once and
# the links join again through Koi's mDNS within a minute; a capture of the
# change holds no machine key.
#
# Runs the ignored test
# lab_all_addresses_change_at_once_and_mdns_rejoins_within_a_minute in
# crates/koi/tests/certmesh_daemons.rs inside one rust:slim container with
# NET_ADMIN (to replace the container's address) and NET_RAW (tcpdump).
# Multicast and the address change stay inside the container's own network
# namespace; nothing is installed or changed on the host.
#
#   sh scripts/lab/certmesh-mdns.sh
#
# The working tree is copied in, so uncommitted changes are tested. The
# build cache lives in the Docker volume koi-certmesh-lab-target.
set -eu
export MSYS_NO_PATHCONV=1
cd "$(git rev-parse --show-toplevel)"
echo "tree at $(git rev-parse --short HEAD), with working changes"
tar --exclude=./.git --exclude=./target --exclude=./fuzz/target -cf - . |
  docker run --rm -i --cap-add NET_ADMIN --cap-add NET_RAW \
    -v koi-certmesh-lab-target:/target -e CARGO_TARGET_DIR=/target \
    -e KOI_CERTMESH_LAB_CONTAINER=1 rust:slim sh -c '
      set -e
      apt-get update -qq >/dev/null
      DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
        tcpdump iproute2 >/dev/null
      rm -rf /src && mkdir /src && tar -x -C /src && cd /src
      cargo test --locked -q -p koi-net --test certmesh_daemons -- \
        --ignored --exact --nocapture \
        lab_all_addresses_change_at_once_and_mdns_rejoins_within_a_minute'
