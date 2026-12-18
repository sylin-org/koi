#!/bin/sh
# Certmesh Gate 4, Linux in a container: joining as the service account.
#
# Builds koi, then boots three Debian containers with systemd as their first
# process on a private Docker network and, inside them only:
#   - A: `koi install --machine`, founds a mesh as root with the type-back,
#     opens a join window, issues one invite each for B and C, and captures
#     every interface with tcpdump while they join;
#   - B: UFW on (deny incoming), then `koi install --join -` with its string
#     on standard input: a machine install, the firewall step opening the
#     peer port for private networks, and the join;
#   - C: UFW on too, then `koi install --join - --no-firewall`: the firewall
#     left alone, so its peer port stays closed;
#   - A's status lists both requests with their source and whether their
#     peer ports answer (B's does, C's does not); one `koi certmesh admit`
#     admits both, with no fingerprint compared and no file moved;
#   - B and C hold the roster as members and record A's pin in
#     /etc/koi/certmesh.pin; C says members cannot call it and gives the
#     step;
#   - the capture, B's and C's folders and journals hold no private key and
#     no invite;
#   - `koi uninstall` on B closes the peer port in UFW again.
# Nothing is installed or changed on the host. The containers are
# privileged because systemd and UFW need it; they are removed at the end.
#
#   sh scripts/lab/certmesh-join.sh
#
# The working tree is copied in, so uncommitted changes are tested. The
# build cache lives in the Docker volume koi-certmesh-lab-target;
# KOI_LAB_SKIP_BUILD=1 reuses the koi already in koi-certmesh-lab-bin.
set -eu
export MSYS_NO_PATHCONV=1
cd "$(git rev-parse --show-toplevel)"
echo "tree at $(git rev-parse --short HEAD), with working changes"
docker volume create koi-certmesh-lab-bin >/dev/null
[ "${KOI_LAB_SKIP_BUILD:-}" = 1 ] ||
tar --exclude=./.git --exclude=./target --exclude=./fuzz/target -cf - . |
  docker run --rm -i -v koi-certmesh-lab-target:/target -v koi-certmesh-lab-bin:/bin-out \
    -e CARGO_TARGET_DIR=/target rust:slim sh -c '
      set -e
      rm -rf /src && mkdir /src && tar -x -C /src && cd /src
      cargo build --locked -q -p koi-net --bin koi
      cp /target/debug/koi /bin-out/koi'

docker build -q -t koi-certmesh-systemd-fw:1 - >/dev/null <<'DOCKERFILE'
FROM debian:trixie
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y \
    --no-install-recommends systemd systemd-sysv dbus tcpdump python3 procps \
    ca-certificates ufw iptables && rm -rf /var/lib/apt/lists/*
DOCKERFILE

run=$$
net=koi-certmesh-join-$run
docker network create "$net" >/dev/null
cleanup() {
  for m in a b c; do docker rm -f "koi-join-$m-$run" >/dev/null 2>&1 || true; done
  docker network rm "$net" >/dev/null 2>&1 || true
}
trap cleanup EXIT
for m in a b c; do
  docker run -d --name "koi-join-$m-$run" --hostname "$m" --network "$net" \
    --privileged --cgroupns=private --tmpfs /run --tmpfs /run/lock \
    -v koi-certmesh-lab-bin:/opt/koi:ro koi-certmesh-systemd-fw:1 /lib/systemd/systemd >/dev/null
done
for m in a b c; do
  for _ in $(seq 1 30); do
    state=$(docker exec "koi-join-$m-$run" systemctl is-system-running 2>/dev/null || true)
    case "$state" in running|degraded) break ;; esac
    sleep 1
  done
  # A container's mounts are private; systemd mounts each service's
  # credentials in a namespace of its own and needs them shared.
  docker exec "koi-join-$m-$run" sh -c \
    'mount --make-rshared / && install -m 0755 /opt/koi/koi /usr/local/bin/koi'
done
A=koi-join-a-$run B=koi-join-b-$run C=koi-join-c-$run
on() { docker exec -i "$@"; }
say() { echo "$1: $2"; }

# Python inside a container, with the shared helpers.
py() {
  m=$1; shift
  { cat <<'HELPERS'
import json, os, re, subprocess, sys, time, glob, base64
def sh(cmd, check=True, **kw):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True, **kw)
    if check and r.returncode != 0:
        sys.exit(f"FAILED: {cmd}\n{r.stdout}{r.stderr}")
    return r
def wait(what, limit, probe):
    end = time.time() + limit
    while time.time() < end:
        v = probe()
        if v:
            return v
        time.sleep(0.5)
    sys.exit(f"FAILED: {what} not within {limit}s")
def status():
    return json.loads(sh("koi --json certmesh status").stdout)
HELPERS
  cat; } | on "$m" env "$@" python3 -
}

say systemd "$(on "$A" systemctl --version | head -1)"

# ---- A: install for the whole machine and found the mesh.
on "$A" koi install --machine >/dev/null
py "$A" <<'PY'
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
words.clear()
print("A founded the mesh as root, as the service account koi runs it")
sh("koi certmesh window open --hours 1", input="yes\n")
print("A opened a join window: one hour, 64 requests")
PY
for_b=$(on "$A" koi --json certmesh invite b | python3 -c 'import json,sys; print(json.load(sys.stdin)["join_string"])')
for_c=$(on "$A" koi --json certmesh invite c | python3 -c 'import json,sys; print(json.load(sys.stdin)["join_string"])')
invite_b=$(printf '%s' "$for_b" | sed -n 's/^[^+]*+\([^@]*\).*$/\1/p')
invite_c=$(printf '%s' "$for_c" | sed -n 's/^[^+]*+\([^@]*\).*$/\1/p')
[ -n "$invite_b" ] && [ -n "$invite_c" ] || { echo "FAILED: no invite in a string"; exit 1; }
say "join strings" "one per machine, each with its own invite (not printed); $(printf '%s' "$for_b" | sed 's/+[^@]*/+.../')"
on "$A" sh -c 'tcpdump -i any -U -w /tmp/join.pcap >/dev/null 2>&1 & echo $! > /tmp/tcpdump.pid'
sleep 1

# ---- B: UFW on, then an install that carries the join string.
on "$B" sh -c 'ufw --force enable >/dev/null && ufw status | head -1'
out=$(printf '%s\n' "$for_b" | on "$B" koi install --join - 2>&1) ||
  { printf '%s\n' "$out" | tail -40; echo "FAILED: B's install"; exit 1; }
printf '%s\n' "$out" | grep -i "firewall" || true
say "B ufw" "$(on "$B" ufw status | grep -c koi-certmesh-peer) rules named koi-certmesh-peer"

# ---- C: the same, with the firewall left alone.
on "$C" sh -c 'ufw --force enable >/dev/null'
out=$(printf '%s\n' "$for_c" | on "$C" koi install --join - --no-firewall 2>&1) ||
  { printf '%s\n' "$out" | tail -40; echo "FAILED: C's install"; exit 1; }
printf '%s\n' "$out" | grep -i "firewall" || true
on "$C" test ! -e /etc/koi/firewall-step.json && say "C firewall" "left alone, nothing recorded"

# B's and C's requests, saved before admission: their public keys are in
# them and may appear in the capture; the private keys must not.
for m in "$B" "$C"; do
  on "$m" sh -c 'python3 -c "import json,base64; print(json.load(open(\"/var/lib/koi/state/certmesh/roster-journal-v1.json\"))[\"request\"])" | base64 -d > /root/request.bin'
done

py "$A" <<'PY'
w = wait("A holds both requests", 60, lambda: (lambda l: l if len(l) == 2 else None)(status().get("waiting") or []))
for e in w:
    print(f"waiting: {e['name']} from {e['from']}, peer port answers: {e['port_answers']}, invite: {e['invite']}")
    assert e["invite"], e
    assert e["port_answers"] == (e["name"] == "b"), e
PY
on "$A" koi certmesh admit <<'EOF' | tail -3
yes
EOF
started=$(date +%s)
for m in "$B" "$C"; do
  py "$m" <<'PY'
s = wait("a member", 60, lambda: (lambda s: s if (s.get("number") or 0) >= 2 and not s.get("joining") else None)(status()))
print(f"{os.uname().nodename}: member, roster {s['number']}")
pin = open("/etc/koi/certmesh.pin").read().strip()
print(f"{os.uname().nodename}: /etc/koi/certmesh.pin written by root: {len(pin)} hex characters")
PY
done
say "admitted to members" "$(( $(date +%s) - started )) s"
pin_a=$(on "$A" cat /etc/koi/certmesh.pin)
[ "$pin_a" = "$(on "$B" cat /etc/koi/certmesh.pin)" ] && [ "$pin_a" = "$(on "$C" cat /etc/koi/certmesh.pin)" ] &&
  say "pins" "B and C record A's pin"
on "$A" koi --json certmesh status | python3 -c '
import json,sys; s=json.load(sys.stdin); assert not s.get("waiting"), s; print("A: waiting list empty after admission")'
py "$C" <<'PY'
s = wait("C says it cannot be called", 120,
         lambda: (lambda s: s if "cannot call this machine" in (s.get("state_reason") or "") else None)(status()))
print(f"C says: {s['state_reason']}")
PY

sleep 1
on "$A" sh -c 'kill $(cat /tmp/tcpdump.pid); sleep 1'

# ---- J6: the capture, the folders and the journals hold no private key
# and no invite.
for m in "$B" "$C"; do
  docker exec "$A" cat /tmp/join.pcap | on "$m" sh -c 'cat > /root/join.pcap'
  py "$m" INVITE_B="$invite_b" INVITE_C="$invite_c" <<'PY'
key = open("/var/lib/koi/state/certmesh/roster-machine-key.p8", "rb").read()
public = open("/root/request.bin", "rb").read()
# The private key file is PKCS#8 around a 32-byte seed. Every 16-byte run
# of it not also in the public request, and the seed raw, in hex and in
# base64, and the whole file in base64.
seed = key[-32:]
needles = {f"key bytes {i}-{i + 16}": key[i:i + 16] for i in range(len(key) - 15)
           if key[i:i + 16] not in public}
needles.update({"seed": seed, "seed hex": seed.hex().encode(),
                "seed base64": base64.b64encode(seed), "key base64": base64.b64encode(key)})
print(f"{os.uname().nodename}: private key file {len(key)} bytes")
needles["B's invite"] = os.environ["INVITE_B"].encode()
needles["C's invite"] = os.environ["INVITE_C"].encode()
blobs = [("capture", open("/root/join.pcap", "rb").read())]
blobs.append(("journal", sh("journalctl --no-pager -o cat").stdout.encode()))
for root in ["/var/lib/koi", "/run/koi", "/etc/koi", "/tmp"]:
    for path in glob.glob(root + "/**", recursive=True):
        if os.path.isfile(path) and not path.endswith(".p8"):
            blobs.append((path, open(path, "rb").read()))
total = 0
for name, data in blobs:
    total += len(data)
    for what, needle in needles.items():
        assert needle not in data, f"{what} found in {name}"
print(f"{os.uname().nodename}: {len(needles)} needles, {len(blobs)} files and streams, "
      f"{total} bytes, capture {len(blobs[0][1])} bytes: no private key, no invite")
os.remove("/root/join.pcap"); os.remove("/root/request.bin")
PY
done

# ---- The firewall step closes what it opened.
on "$B" koi uninstall >/dev/null
say "B ufw after uninstall" "$(on "$B" ufw status | grep -c koi-certmesh-peer || true) rules named koi-certmesh-peer"
[ "$(on "$B" ufw status | grep -c koi-certmesh-peer || true)" = 0 ]
on "$B" test ! -e /etc/koi/firewall-step.json
echo "PASSED (Linux, in a container)"
