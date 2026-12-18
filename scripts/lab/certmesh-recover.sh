#!/bin/sh
# Certmesh Gate 6 lines 1 and 9, Linux in containers: recovery and leaving
# with the installed service.
#
# Builds koi, then boots Debian containers with systemd as their first
# process on a private Docker network and, inside them only:
#   - A: `koi install --machine` (the service runs as `koi`), founds a mesh
#     as root with the type-back, opens a join window and invites B;
#   - B: `koi install --join -`, admitted by A's one approval;
#   - A is then wiped: its container is removed, keys and all;
#   - D, a fresh container standing in for the new computer:
#     `koi install --machine`, then `koi certmesh recover` as root with the
#     words typed on standard input, while D captures every interface. D
#     becomes the operator computer and a member; B adopts the recovery
#     roster with no command run on it; the pin is unchanged and D records
#     it; D approves a change and B takes it;
#   - the words are in no file under D's or B's Koi folders, /tmp, the
#     journal or the capture;
#   - B, with D stopped: `koi certmesh leave --yes` removes the machine key,
#     the roster, the kept rosters and /etc/koi/certmesh.pin. This image has
#     no resolver or browsers: the web root, the browsers' policies and the
#     name rule going with leave run in scripts/lab/certmesh-web.sh.
# Nothing is installed or changed on the host. The containers are
# privileged because systemd needs it; they are removed at the end.
#
#   sh scripts/lab/certmesh-recover.sh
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

docker build -q -t koi-certmesh-systemd:1 - >/dev/null <<'DOCKERFILE'
FROM debian:trixie
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y \
    --no-install-recommends systemd systemd-sysv dbus tcpdump python3 procps \
    ca-certificates && rm -rf /var/lib/apt/lists/*
DOCKERFILE

run=$$
net=koi-certmesh-recover-$run
docker network create "$net" >/dev/null
cleanup() {
  for m in a b d; do docker rm -f "koi-recover-$m-$run" >/dev/null 2>&1 || true; done
  docker network rm "$net" >/dev/null 2>&1 || true
}
trap cleanup EXIT
boot() {
  docker run -d --name "koi-recover-$1-$run" --hostname "$1" --network "$net" \
    --privileged --cgroupns=private --tmpfs /run --tmpfs /run/lock \
    -v koi-certmesh-lab-bin:/opt/koi:ro koi-certmesh-systemd:1 /lib/systemd/systemd >/dev/null
  for _ in $(seq 1 30); do
    state=$(docker exec "koi-recover-$1-$run" systemctl is-system-running 2>/dev/null || true)
    case "$state" in running|degraded) break ;; esac
    sleep 1
  done
  docker exec "koi-recover-$1-$run" sh -c \
    'mount --make-rshared / && install -m 0755 /opt/koi/koi /usr/local/bin/koi'
}
A=koi-recover-a-$run B=koi-recover-b-$run D=koi-recover-d-$run
on() { docker exec -i "$@"; }
py() {
  m=$1; shift
  { cat <<'HELPERS'
import json, os, re, subprocess, sys, time, glob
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

boot a; boot b
echo "systemd: $(on "$A" systemctl --version | head -1)"

# ---- A founds the mesh; the words go to a file in A's /root, read once.
on "$A" koi install --machine >/dev/null
py "$A" <<'PY'
p = subprocess.Popen(["koi", "certmesh", "found", "--name", "a"], stdin=subprocess.PIPE,
                     stdout=subprocess.PIPE, stderr=subprocess.PIPE)
def read_until(stream, end):
    seen = b""
    while not seen.endswith(end):
        b = stream.read(1)
        if not b:
            sys.exit(f"FAILED: ended before {end!r}")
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
fd = os.open("/root/words", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
os.write(fd, " ".join(words).encode()); os.close(fd)
print("A founded the mesh as root; the service runs as koi")
sh("koi certmesh window open --hours 1", input="yes\n")
PY
for_b=$(on "$A" koi --json certmesh invite b | python3 -c 'import json,sys; print(json.load(sys.stdin)["join_string"])')
printf '%s\n' "$for_b" | on "$B" koi install --join - >/dev/null 2>&1 ||
  { echo "FAILED: B's install"; exit 1; }
py "$A" <<'PY'
wait("A holds B's request", 60, lambda: status().get("waiting"))
PY
on "$A" koi certmesh admit <<'EOF' >/dev/null 2>&1
yes
EOF
py "$B" <<'PY'
s = wait("B a member", 60, lambda: (lambda s: s if (s.get("number") or 0) >= 2 and not s.get("joining") else None)(status()))
print(f"B: member, epoch {s['epoch']}, roster {s['number']}")
PY
pin=$(on "$A" cat /etc/koi/certmesh.pin)
words=$(on "$A" cat /root/words)

# ---- A is wiped.
docker rm -f "$A" >/dev/null
echo "A wiped: its container is removed"

# ---- D, a fresh container, recovers with the words typed.
boot d
on "$D" koi install --machine >/dev/null
echo "D: fresh container; the service runs as $(on "$D" ps -o user= -C koi | sort -u | tr '\n' ' ')"
b_ip=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$net\").IPAddress}}" "$B")
b_port=$(on "$B" koi --json certmesh status | python3 -c 'import json,sys; print(json.load(sys.stdin)["listener"].rsplit(":",1)[1])')
on "$D" sh -c 'tcpdump -i any -U -w /tmp/recover.pcap >/dev/null 2>&1 & echo $! > /tmp/tcpdump.pid'
sleep 1
started=$(date +%s)
# What the command prints to standard error stays in D's /tmp, which the
# scan below reads.
# The empty line answers the history: nothing to undo after a loss.
out=$(printf '%s\n\nyes\n' "$words" |
  on "$D" sh -c "koi --json certmesh recover --name d --at $b_ip:$b_port 2>/tmp/recover.err") ||
  { on "$D" cat /tmp/recover.err; echo "FAILED: recover"; exit 1; }
on "$D" cat /tmp/recover.err | grep -oE "[0-9]+ of the [0-9]+ listed members answered\.|Epoch .*" || true
echo "recover took $(( $(date +%s) - started )) s"
printf '%s' "$out" | python3 -c '
import json,sys; r=json.load(sys.stdin); print("delivery:", r["delivery"]["summary"]); print("D applied:", r["here"]["applied"])'
py "$B" PIN="$pin" <<'PY'
s = wait("B on the recovery roster", 30, lambda: (lambda s: s if s.get("epoch") == 1 else None)(status()))
assert s["pin"] == os.environ["PIN"], s
assert open("/etc/koi/certmesh.pin").read().strip() == os.environ["PIN"]
print(f"B: epoch 1, roster {s['number']}, pin unchanged; no command was run on B")
PY
py "$D" PIN="$pin" <<'PY'
s = wait("D a member with the operator key", 30,
         lambda: (lambda s: s if s.get("epoch") == 1 and s.get("operator_key") else None)(status()))
assert s["pin"] == os.environ["PIN"] and open("/etc/koi/certmesh.pin").read().strip() == os.environ["PIN"]
print("D: member, operator computer, pin recorded by root and unchanged")
to = "manual" if s.get("mode") == "automatic" else "automatic"
sh(f"koi certmesh change --mode {to}", input="yes\n")
open("/tmp/mode", "w").write(to)
print(f"D approved a change: mode {to}")
PY
to=$(on "$D" cat /tmp/mode)
py "$B" TO="$to" <<'PY'
wait("B takes D's change", 30, lambda: status().get("mode") == os.environ["TO"])
print("B took D's change")
PY
on "$D" sh -c 'kill $(cat /tmp/tcpdump.pid); sleep 1'

# ---- No words: files, journal and the capture on D; files and journal on B.
for m in "$D" "$B"; do
  # The words reach the scan through its environment, in the container.
  py "$m" WORDS="$words" <<'PY'
words = os.environ["WORDS"].split()
assert len(words) == 24
needles = {f"words {i + 1}-{i + 3}": " ".join(words[i:i + 3]).encode() for i in range(22)}
blobs = [("journal", sh("journalctl --no-pager -o cat").stdout.encode())]
if os.path.exists("/tmp/recover.pcap"):
    blobs.append(("capture", open("/tmp/recover.pcap", "rb").read()))
for root in ["/var/lib/koi", "/run/koi", "/etc/koi", "/tmp", "/root"]:
    for path in glob.glob(root + "/**", recursive=True):
        if os.path.isfile(path):
            blobs.append((path, open(path, "rb").read()))
total = 0
for name, data in blobs:
    total += len(data)
    for what, needle in needles.items():
        assert needle not in data, f"{what} found in {name}"
print(f"{os.uname().nodename}: {len(blobs)} files and streams, {total} bytes: no words")
PY
done
words=""

# ---- B leaves with D off.
on "$D" systemctl stop koi
out=$(on "$B" koi --json certmesh leave --yes) || { echo "FAILED: leave"; exit 1; }
printf '%s' "$out" | python3 -c 'import json,sys; r=json.load(sys.stdin); print("B left; removed:", ", ".join(r["removed"]), "| here:", r["here"])'
py "$B" <<'PY'
st = "/var/lib/koi/state/certmesh"
for gone in ["roster-machine-key.p8", "roster-journal-v1.json", "roster-kept"]:
    assert not os.path.exists(os.path.join(st, gone)), gone
assert not os.path.exists("/etc/koi/certmesh.pin")
s = status()
assert not s.get("pin"), s
print("B: no machine key, roster, kept rosters or pin record; status names no pin")
PY
echo "PASSED (Linux, in containers)"
