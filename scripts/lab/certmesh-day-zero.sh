#!/bin/sh
# Certmesh day zero, Linux containers only: someone tries Koi with one
# machine and one appliance, and it works with nothing set up beforehand.
#
#   - A: Debian 13 with systemd and UFW active, denying everything
#     incoming. `koi install --machine` opens the peer port, the guest port
#     and DNS for private networks; `koi certmesh found` founds; one
#     `koi certmesh guest add gw ADDRESS` and one yes add the appliance.
#     No member held the guest-issuer or LAN-names duty, so that approval
#     gives both to A, and the command prints what the appliance needs.
#   - G, a Linux container standing in for the appliance (no Koi):
#     unbound as its resolver and lego as its ACME client. It takes the
#     printed values and nothing else: the root imported, the suffix
#     forwarded to the printed servers, and the directory, key id and HMAC
#     key pasted into lego, which must obtain gw.<suffix> (http-01).
#   - Then `koi uninstall` on A closes every port it opened.
#
# Nothing is installed or changed on the host. The containers are removed
# at the end. The build cache is the Docker volume koi-certmesh-web-target;
# KOI_LAB_SKIP_BUILD=1 reuses the koi already in koi-certmesh-web-bin.
#
#   sh scripts/lab/certmesh-day-zero.sh
set -eu
export MSYS_NO_PATHCONV=1
cd "$(git rev-parse --show-toplevel)"
echo "tree at $(git rev-parse --short HEAD), with working changes"
docker volume create koi-certmesh-web-bin >/dev/null
[ "${KOI_LAB_SKIP_BUILD:-}" = 1 ] ||
tar --exclude=./.git --exclude=./target --exclude=./fuzz/target -cf - . |
  docker run --rm -i -v koi-certmesh-web-target:/target -v koi-certmesh-web-bin:/bin-out \
    -e CARGO_TARGET_DIR=/target rust:slim sh -c '
      set -e
      rm -rf /src && mkdir /src && tar -x -C /src && cd /src
      cargo build --locked -q -p koi-net --bin koi
      cp /target/debug/koi /bin-out/koi'

MEMBER_IMAGE=koi-certmesh-day0-member:1
docker build -q -t "$MEMBER_IMAGE" - >/dev/null <<'DOCKERFILE'
FROM debian:trixie
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y \
    --no-install-recommends systemd systemd-sysv dbus python3 procps iproute2 \
    ca-certificates ufw iptables && rm -rf /var/lib/apt/lists/*
STOPSIGNAL SIGRTMIN+3
DOCKERFILE
GW_IMAGE=koi-certmesh-day0-gw:1
docker build -q -t "$GW_IMAGE" - >/dev/null <<'DOCKERFILE'
FROM debian:trixie
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y \
    --no-install-recommends unbound lego openssl ca-certificates python3 procps \
    && rm -rf /var/lib/apt/lists/*
DOCKERFILE

run=$$
net=koi-certmesh-day0-$run
A=koi-day0-a-$run G=koi-day0-g-$run
docker network create "$net" >/dev/null
cleanup() {
  docker rm -f "$A" "$G" >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null 2>&1 || true
  [ "${KOI_LAB_KEEP:-}" = 1 ] || docker image rm "$MEMBER_IMAGE" "$GW_IMAGE" >/dev/null 2>&1 || true
}
trap cleanup EXIT
docker run -d --name "$A" --hostname a --network "$net" --privileged --cgroupns=private \
  --tmpfs /run --tmpfs /run/lock -v koi-certmesh-web-bin:/opt/koi:ro "$MEMBER_IMAGE" \
  /lib/systemd/systemd >/dev/null
docker run -d --name "$G" --hostname g --network "$net" "$GW_IMAGE" sleep infinity >/dev/null
for _ in $(seq 1 30); do
  state=$(docker exec "$A" systemctl is-system-running 2>/dev/null || true)
  case "$state" in running|degraded) break ;; esac
  sleep 1
done
ip_of() { docker inspect -f "{{(index .NetworkSettings.Networks \"$net\").IPAddress}}" "$1"; }
IP_A=$(ip_of "$A") IP_G=$(ip_of "$G")
on() { docker exec -i "$@"; }
say() { echo "$1: $2"; }

# ---- A: a firewall that denies everything incoming, then Koi.
on "$A" sh -c 'install -m 0755 /opt/koi/koi /usr/local/bin/koi &&
  ufw default deny incoming >/dev/null && ufw --force enable >/dev/null'
say "A's firewall before Koi" "$(on "$A" ufw status | head -1)"
on "$A" koi install --machine | grep -i firewall || true
say "A's firewall after install" "$(on "$A" ufw status | grep -c koi) rules from Koi"

on "$A" python3 - <<'PY'
import re, subprocess, sys
p = subprocess.Popen(["koi", "certmesh", "found", "--name", "a"], stdin=subprocess.PIPE,
                     stdout=subprocess.PIPE, stderr=subprocess.PIPE)
def read_until(stream, end):
    seen = b""
    while not seen.endswith(end):
        b = stream.read(1)
        if not b:
            sys.exit(f"FAILED: ended before {end!r}: {seen!r}")
        seen += b
    return seen.decode()
sheet = read_until(p.stdout, b"can take over the mesh.\n")
words = re.findall(r"\d+\. (\S+)", sheet.split("Words:")[1])
for _ in range(3):
    n = int(re.search(r"Type word (\d+)", read_until(p.stderr, b": ")).group(1))
    p.stdin.write((words[n - 1] + "\n").encode()); p.stdin.flush()
p.stdin.close(); p.stdout.read(); err = p.stderr.read().decode()
if p.wait() != 0:
    sys.exit("FAILED: found: " + err)
print("A founded the mesh")
PY

# ---- One command and one yes add the appliance.
out=$(printf 'yes\n' | on "$A" koi --json certmesh guest add gw "$IP_G" 2>/tmp/koi-day0-add.err) ||
  { cat /tmp/koi-day0-add.err; echo "FAILED: guest add"; exit 1; }
grep -o "this approval also gives [a-z0-9-]* what they need" /tmp/koi-day0-add.err ||
  { cat /tmp/koi-day0-add.err; echo "FAILED: the first guest gave no duties"; exit 1; }
rm -f /tmp/koi-day0-add.err
value() { printf '%s' "$out" | python3 -c "import json,sys; v=json.load(sys.stdin)['appliance']$1; print(v if isinstance(v, str) else json.dumps(v))"; }
DIR=$(value "['acme_directory']") KID=$(value "['eab_key_id']") HMAC=$(value "['eab_hmac_key']")
CN=$(value "['common_name']") DOMAIN=$(value "['resolver_forward']['domain']")
SERVER=$(value "['resolver_forward']['servers'][0]['address']")
say "printed for the appliance" "root, directory $DIR, key id $KID, HMAC key (not shown), name $CN, forward $DOMAIN to $SERVER port 53"
[ "$SERVER" = "$IP_A" ] || { echo "FAILED: the forward names $SERVER, not A ($IP_A)"; exit 1; }

# ---- G uses the printed values and nothing else.
value "['import_root']" | on "$G" sh -c 'cat > /usr/local/share/ca-certificates/koi-mesh-root.crt && update-ca-certificates >/dev/null 2>&1'
on "$G" sh -c "cat > /etc/unbound/unbound.conf" <<UNBOUND
server:
  interface: 127.0.0.1
  module-config: "iterator"
  do-not-query-localhost: no
  domain-insecure: "$DOMAIN"
  username: ""
  chroot: ""
forward-zone:
  name: "$DOMAIN"
  forward-addr: $SERVER
UNBOUND
on "$G" sh -c 'unbound-checkconf >/dev/null && unbound && echo "nameserver 127.0.0.1" > /etc/resolv.conf'
r=0
got=$(on "$G" lego --server "$DIR" --accept-tos --email lab@example.invalid --eab --kid "$KID" \
  --hmac "$HMAC" --key-type ec256 --path /root/.lego --domains "$CN" --http --http.port :80 \
  run 2>&1) || r=$?
if [ "$r" != 0 ]; then
  printf '%s\n' "$got" | tail -15
  on "$A" journalctl -u koi --no-pager -o cat | tail -30
  echo "FAILED: lego on G"; exit 1
fi
say "G obtained $CN" "$(on "$G" openssl x509 -in "/root/.lego/certificates/$CN.crt" -noout -issuer -enddate | tr '\n' ' ')"

# ---- Uninstall closes every port it opened.
on "$A" koi uninstall >/dev/null 2>&1 || true
left=$(on "$A" ufw status | grep -c koi || true)
say "A's firewall after uninstall" "$left rules from Koi"
[ "$left" = 0 ] || { on "$A" ufw status; echo "FAILED: rules left behind"; exit 1; }
echo "effort on A: install, found (one command and the type-back), guest add (one approval)"
echo "effort on G: one import, three pasted values, the resolver forward"
echo "PASSED: day zero, Linux, in containers"
