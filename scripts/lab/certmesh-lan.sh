#!/bin/sh
# Certmesh Gate 2, the owner's LAN trial: how long a roster change takes to
# reach an application on a second Linux machine over the real LAN.
#
# The first machine (where this runs) holds two daemons, the keeper and the
# leaver. The second machine holds one, the follower, reached over SSH. All
# three are private processes from this tree's build, with throwaway
# folders and loopback HTTP; only their peer ports listen on the LAN. Every
# capability but Certmesh is off, so nothing is announced.
#
# Steps:
#   1. On both machines: check out this tree at the same commit and run
#      `cargo build --locked -p koi-net`. Open TCP $PEER_PORT_FIRST and
#      $PEER_PORT_LEAVER on the first machine and $PEER_PORT_SECOND on the
#      second, if a firewall is on.
#   2. On the first machine:
#        SECOND=user@second-machine FIRST_ADDR=<first machine's LAN IPv4> \
#        sh scripts/lab/certmesh-lan.sh
#      SECOND_TREE names the tree's folder on the second machine (default:
#      the same path as here).
#   3. The script prints the time from the keeper adopting the removal to
#      the follower's /v1/events naming the change, measured on the first
#      machine through an SSH tunnel (so it includes the tunnel's delay and
#      is an upper bound). Record it in docs/plans/certmesh-roster-evidence.md.
#
# The follower finds the keeper from a hint at FIRST_ADDR; the keeper
# proves the follower's address from its call.
#
# Needs: curl and ssh on the first machine, nothing beyond the build on the
# second. Writes only
# under $WORK (default: a new folder in /tmp) on each machine, and stops
# every process it started.
set -eu
: "${SECOND:?user@host of the second machine}"
: "${FIRST_ADDR:?the first machine's LAN IPv4}"
PEER_PORT_FIRST=${PEER_PORT_FIRST:-5642}
PEER_PORT_LEAVER=${PEER_PORT_LEAVER:-5643}
PEER_PORT_SECOND=${PEER_PORT_SECOND:-5642}
TREE=$(git rev-parse --show-toplevel)
SECOND_TREE=${SECOND_TREE:-$TREE}
WORK=${WORK:-$(mktemp -d /tmp/koi-certmesh-lan.XXXXXX)}
KOI="target/debug/koi"
OFF="--no-ipc --no-mdns --no-dns --no-health --no-proxy --no-udp --no-runtime --no-mcp-http --no-webhooks"

# start_here NAME PEER_PORT: a daemon on this machine; its endpoint file
# holds the http endpoint, then "dat:" and the token.
start_here() {
  dir="$WORK/$1"; mkdir -p "$dir"; echo 'version = 1' > "$dir/koi.toml"
  KOI_DATA_DIR="$dir/data" XDG_RUNTIME_DIR="$dir" KOI_NO_CREDENTIAL_STORE=1 KOI_LOG=warn \
    "$TREE/$KOI" --daemon --config "$dir/koi.toml" --port 0 --http-bind 127.0.0.1 \
    --peer-bind 0.0.0.0 --peer-port "$2" $OFF >"$dir/log" 2>&1 &
  echo $! > "$dir/pid"
  while [ ! -s "$dir/koi.endpoint" ]; do sleep 0.1; done
}
start_second() {
  ssh "$SECOND" "set -e; dir=$WORK/follower; mkdir -p \$dir; echo 'version = 1' > \$dir/koi.toml
    cd $SECOND_TREE
    KOI_DATA_DIR=\$dir/data XDG_RUNTIME_DIR=\$dir KOI_NO_CREDENTIAL_STORE=1 KOI_LOG=warn \
      nohup $KOI --daemon --config \$dir/koi.toml --port 0 --http-bind 127.0.0.1 \
      --peer-bind 0.0.0.0 --peer-port $PEER_PORT_SECOND $OFF >\$dir/log 2>&1 &
    echo \$! > \$dir/pid
    while [ ! -s \$dir/koi.endpoint ]; do sleep 0.1; done"
  ssh "$SECOND" "cat $WORK/follower/koi.endpoint" > "$WORK/follower.endpoint"
}
endpoint() { sed -n 1p "$1"; }
token() { sed -n 2p "$1" | sed 's/^dat://'; }
call() { # ENDPOINT_FILE METHOD PATH [BODY_FILE]
  url=$(endpoint "$1"); tok=$(token "$1")
  if [ -n "${4:-}" ]; then
    curl -sS -X "$2" -H "x-koi-token: $tok" -H 'content-type: application/json' \
      --data-binary "@$4" "$url$3"
  else
    curl -sS -X "$2" -H "x-koi-token: $tok" "$url$3"
  fi
}
# The machine's own key is the status's first "key" (links follow it).
key_of() {
  call "$1" GET /v1/certmesh/status | grep -o '"key":"[0-9a-f]*"' | head -1 | cut -d'"' -f4
}
cleanup() {
  for n in keeper leaver; do [ -s "$WORK/$n/pid" ] && kill "$(cat "$WORK/$n/pid")" 2>/dev/null || true; done
  ssh "$SECOND" "kill \$(cat $WORK/follower/pid) 2>/dev/null || true" || true
  [ -n "${TUNNEL:-}" ] && kill "$TUNNEL" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

ssh "$SECOND" "mkdir -p $WORK"
start_here keeper "$PEER_PORT_FIRST"; start_here leaver "$PEER_PORT_LEAVER"; start_second
# The follower's HTTP is loopback-only on its machine: reach it by tunnel.
second_port=$(endpoint "$WORK/follower.endpoint" | sed 's/.*://')
ssh -N -L "127.0.0.1:15642:127.0.0.1:$second_port" "$SECOND" & TUNNEL=$!
sleep 1
printf 'http://127.0.0.1:15642\n%s\n' "$(sed -n 2p "$WORK/follower.endpoint")" > "$WORK/follower.local"

# The mesh is made by an ignored test of this tree, which writes the pin,
# waits for the daemons' keys (shown once they hold the pin), and writes
# the two rosters.
K=$WORK/keeper/koi.endpoint; L=$WORK/leaver/koi.endpoint; F=$WORK/follower.local
mkdir -p "$WORK/docs"
(cd "$TREE" && KOI_LAB_OUT="$WORK/docs" cargo test --locked -q -p koi-net \
  --test certmesh_daemons -- --ignored --exact lab_write_lan_trial_documents) &
until [ -s "$WORK/docs/pin.hex" ]; do sleep 0.5; done
pin=$(cat "$WORK/docs/pin.hex")
printf '{"pin":"%s","hints":[]}' "$pin" > "$WORK/pin-keeper.json"
# The leaver calls the keeper at its LAN address too, so the address the
# keeper proves for it, and tells the follower, is one the follower reaches.
printf '{"pin":"%s","hints":["%s:%s"]}' "$pin" "$FIRST_ADDR" "$PEER_PORT_FIRST" > "$WORK/pin-leaver.json"
printf '{"pin":"%s","hints":["%s:%s"]}' "$pin" "$FIRST_ADDR" "$PEER_PORT_FIRST" > "$WORK/pin-follower.json"
call "$K" POST /v1/certmesh/pin "$WORK/pin-keeper.json" >/dev/null
call "$L" POST /v1/certmesh/pin "$WORK/pin-leaver.json" >/dev/null
call "$F" POST /v1/certmesh/pin "$WORK/pin-follower.json" >/dev/null
echo "$(key_of "$K"),$(key_of "$L"),$(key_of "$F")" > "$WORK/docs/keys.txt"
until [ -s "$WORK/docs/add.json" ]; do sleep 0.5; done
call "$K" POST /v1/certmesh/offer "$WORK/docs/add.json"; echo
echo "waiting for the follower to verify both"
until call "$F" GET /v1/certmesh/peers | grep -q leaver; do sleep 0.5; done

# Follow the follower's events, then remove the leaver at the keeper.
curl -sSN -H "x-koi-token: $(token "$F")" "$(endpoint "$F")/v1/events" |
  while IFS= read -r line; do
    case "$line" in data:*certmesh.peers_changed*) date +%s%N; break;; esac
  done > "$WORK/heard" &
sleep 1
sent=$(date +%s%N)
call "$K" POST /v1/certmesh/offer "$WORK/docs/remove.json"; echo
wait $! 2>/dev/null || true
for _ in $(seq 1 50); do [ -s "$WORK/heard" ] && break; sleep 0.1; done
heard=$(cat "$WORK/heard")
echo "LAN: the follower's application heard the removal $(( (heard - sent) / 1000000 )) ms after the offer (upper bound: includes the SSH tunnel)"
