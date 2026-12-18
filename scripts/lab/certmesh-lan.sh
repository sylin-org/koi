#!/bin/sh
# Certmesh Gate 2, the owner's LAN trial: how long a roster change takes to
# reach an application on a second Linux machine over the real LAN.
#
# Certmesh runs only in Koi installed for the whole machine (ADR-048 D1,
# ADR-049): a Koi started by hand holds it back. So this trial drives the
# installed service on each machine, running as Koi's own account `koi`,
# with the standard ports (HTTP 5641 on loopback, the peer port 5642 on the
# LAN). The first machine (where this runs) founds the mesh and keeps it;
# the second follows. The keeper admits the follower, then removes it, and
# the script measures the time from the removal's approval to the
# follower's /v1/events naming the change (its verified peers drop the
# keeper).
#
# Run it on the owner's two LAN machines only, never on a shared or
# production machine: it installs and uninstalls the Koi service on both.
#
# Steps:
#   1. On both machines: check out this tree at the same commit, run
#      `cargo build --locked -p koi-net --bin koi`, and make sure no Koi
#      service is installed (`sudo target/debug/koi uninstall` if one is).
#      Open TCP 5642 on both if a firewall is on. The account that runs
#      this needs sudo on both machines and SSH to the second.
#   2. On the first machine:
#        SECOND=user@second-machine FIRST_ADDR=<first machine's LAN IPv4> \
#        sh scripts/lab/certmesh-lan.sh
#      SECOND_TREE names the tree's folder on the second machine (default:
#      the same path as here).
#   3. The script installs the service on both machines (`sudo koi
#      install --machine`). On this terminal it then asks you to found the mesh
#      (`sudo koi certmesh found`: write the sheet down, type back the
#      words asked), gives the follower the pin as root on its local
#      authority socket (the Phase 2 stand-in for
#      joining), asks you to approve admitting the follower (type yes), and
#      prepares its removal and waits for Enter before approving it.
#   4. It prints the time from the removal's approval to the follower's
#      application hearing it, measured on the first machine through an SSH
#      tunnel (so it includes the tunnel's delay and is an upper bound).
#      Record it in docs/plans/certmesh-roster-evidence.md.
#
# Uninstall: when it ends, even on failure, the script runs
# `sudo koi uninstall` on both machines, which stops the service and
# removes the account `koi`. The mesh stays in /var/lib/koi and the pin in
# /etc/koi; to remove every trace, on each machine:
#      sudo rm -rf /var/lib/koi /etc/koi
#
# Needs: curl and ssh on the first machine, sudo on both, python3 on the
# second; nothing beyond the build otherwise.
set -eu
: "${SECOND:?user@host of the second machine}"
: "${FIRST_ADDR:?the first machine's LAN IPv4}"
TREE=$(git rev-parse --show-toplevel)
SECOND_TREE=${SECOND_TREE:-$TREE}
KOI="target/debug/koi"
WORK=$(mktemp -d /tmp/koi-certmesh-lan.XXXXXX)

here() { sudo "$TREE/$KOI" "$@"; }
there() { ssh -t "$SECOND" "cd $SECOND_TREE && sudo $KOI $*"; }
call() { # URL TOKEN METHOD PATH [BODY]
  if [ -n "${5:-}" ]; then
    curl -sS -X "$3" -H "x-koi-token: $2" -H 'content-type: application/json' \
      --data "$5" "$1$4"
  else
    curl -sS -X "$3" -H "x-koi-token: $2" "$1$4"
  fi
}
# The machine's own key is the status's first "key" (links follow it).
key_in() { grep -o '"key": *"[0-9a-f]*"' | head -1 | grep -o '[0-9a-f]\{64\}'; }
cleanup() {
  [ -n "${TUNNEL:-}" ] && kill "$TUNNEL" 2>/dev/null || true
  echo "== uninstalling the Koi service on both machines"
  here uninstall || true
  ssh -t "$SECOND" "cd $SECOND_TREE && sudo $KOI uninstall" || true
}
trap cleanup EXIT INT TERM

echo "== installing the Koi service on both machines"
here install --machine
there install --machine
# The follower's daemon access token, read as root over its local socket.
TF=$(ssh "$SECOND" "cd $SECOND_TREE && sudo $KOI token show --force" | tr -d '\r')
# The follower's HTTP is loopback-only on its machine: reach it by tunnel.
ssh -N -L "127.0.0.1:15641:127.0.0.1:5641" "$SECOND" & TUNNEL=$!
sleep 1
FHTTP=http://127.0.0.1:15641

echo "== found the mesh on this machine: write the sheet down, then type back the words asked"
here certmesh found --name keeper
pin=$(here certmesh status | grep -o '"pin": *"[0-9a-f]*"' | grep -o '[0-9a-f]\{64\}')

echo "== the follower is given the pin and the keeper's LAN address"
# On its local authority socket, as root: no token may give a pin.
ssh "$SECOND" "cd $SECOND_TREE && sudo python3 scripts/lab/certmesh-lan-trial/give_pin.py $pin $FIRST_ADDR:5642" >/dev/null
fkey=$(call "$FHTTP" "$TF" GET /v1/certmesh/status | key_in)
echo "follower key: $fkey"

echo "== approve admitting the follower (type yes)"
here certmesh change --admit "follower=$fkey"
echo "waiting for the follower to verify the keeper"
until call "$FHTTP" "$TF" GET /v1/certmesh/peers | grep -q keeper; do sleep 0.5; done

echo "== the follower's removal, prepared; nothing is signed yet"
prepared=$(here certmesh change --remove follower --prepare-only |
  grep -o '"prepared": *"[0-9a-f]*"' | grep -o '[0-9a-f]\{64\}')
# Follow the follower's events, then approve the removal at the keeper.
curl -sSN -H "x-koi-token: $TF" "$FHTTP/v1/events" |
  while IFS= read -r line; do
    case "$line" in data:*certmesh.peers_changed*) date +%s%N; break;; esac
  done > "$WORK/heard" &
printf 'Press Enter to approve removing the follower: '
read -r _
sudo -v
sent=$(date +%s%N)
echo yes | here certmesh approve "$prepared" >/dev/null
for _ in $(seq 1 50); do [ -s "$WORK/heard" ] && break; sleep 0.1; done
heard=$(cat "$WORK/heard")
echo "LAN: the follower's application heard the removal $(( (heard - sent) / 1000000 )) ms after the approval was sent (upper bound: includes the SSH tunnel)"
