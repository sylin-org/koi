#!/bin/sh
# Certmesh Gate 3, Linux container only: founding as the service account.
#
# Builds koi, then boots a Debian container with systemd as its first
# process and, inside it only:
#   - runs `koi install --machine`, which creates the account `koi` and a unit that
#     runs as it (StateDirectory=koi, mode 0700);
#   - founds a mesh with `koi certmesh found` and the type-back, as root,
#     while tcpdump captures every interface;
#   - shows status naming the account, an ordinary account and `koi`
#     refused a change at the local authority, and no account but root able
#     to open the sealed operator key (sealed with the host key by the
#     founding command, as root);
#   - scans the state folder, the runtime folder, the journal, the capture
#     and what the commands printed after the sheet for the words and the
#     recovery key;
#   - runs `koi uninstall` and shows the account removed.
# Nothing is installed or changed on the host. The container is privileged
# because systemd needs it; it is removed at the end.
#
#   sh scripts/lab/certmesh-found.sh
#
# The working tree is copied in, so uncommitted changes are tested. The
# build cache lives in the Docker volume koi-certmesh-lab-target.
set -eu
export MSYS_NO_PATHCONV=1
cd "$(git rev-parse --show-toplevel)"
echo "tree at $(git rev-parse --short HEAD), with working changes"
docker volume create koi-certmesh-lab-bin >/dev/null
# KOI_LAB_SKIP_BUILD=1 reuses the koi already in koi-certmesh-lab-bin.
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

name=koi-certmesh-found-$$
docker run -d --name "$name" --privileged --cgroupns=private \
  --tmpfs /run --tmpfs /run/lock -v koi-certmesh-lab-bin:/opt/koi:ro \
  koi-certmesh-systemd:1 /lib/systemd/systemd >/dev/null
trap 'docker rm -f "$name" >/dev/null 2>&1' EXIT
for _ in $(seq 1 30); do
  state=$(docker exec "$name" systemctl is-system-running 2>/dev/null || true)
  case "$state" in running|degraded) break ;; esac
  sleep 1
done
docker exec -i "$name" python3 - <<'PYTHON'
import os, re, subprocess, sys, time, glob, base64

def sh(cmd, check=True, **kw):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True, **kw)
    if check and r.returncode != 0:
        sys.exit(f"FAILED: {cmd}\n{r.stdout}{r.stderr}")
    return r

def line(label, value):
    print(f"{label}: {value}", flush=True)

line("systemd", sh("systemctl --version").stdout.splitlines()[0])
# A container's mounts are private; systemd mounts each service's
# credentials in a namespace of its own and needs them shared, as on a host.
sh("mount --make-rshared /")
sh("install -m 0755 /opt/koi/koi /usr/local/bin/koi-build")
install = sh("/usr/local/bin/koi-build install --machine", check=False)
print(install.stdout[-1500:], install.stderr[-1500:])
if install.returncode != 0:
    print(sh("journalctl -u koi --no-pager | tail -40", check=False).stdout)
    sys.exit("FAILED: koi install")
line("account", sh("id koi").stdout.strip())
line("unit User", sh("systemctl show -p User --value koi").stdout.strip())
pid = sh("systemctl show -p MainPID --value koi").stdout.strip()
line("process runs as", sh(f"ps -o user= -p {pid}").stdout.strip())
line("state folder", sh("stat -c '%U %a %n' /var/lib/koi").stdout.strip())
line("runtime folder", sh("stat -c '%U %a %n' /run/koi").stdout.strip())

cap = subprocess.Popen(["tcpdump", "-i", "any", "-U", "-w", "/tmp/found.pcap"],
                       stderr=subprocess.DEVNULL)
time.sleep(1)

# Founding, as an administrator (root), with the type-back.
p = subprocess.Popen(["koi", "certmesh", "found", "--name", "a", "--manual"],
                     stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                     stderr=subprocess.PIPE)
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
assert len(words) == 24, sheet
pin = re.search(r"Pin:\s+(\S+)", sheet).group(1)
for _ in range(3):
    prompt = read_until(p.stderr, b": ")
    n = int(re.search(r"Type word (\d+)", prompt).group(1))
    p.stdin.write((words[n - 1] + "\n").encode()); p.stdin.flush()
p.stdin.close()
rest_out = p.stdout.read().decode(); rest_err = p.stderr.read().decode()
if p.wait() != 0:
    sys.exit("FAILED: found: " + rest_err)
line("founded", "one command and the type-back of 3 words")

status = sh("koi certmesh status").stdout
line("status as root", re.sub(r"\s+", " ", status)[:600])
assert '"account": "koi (uid' in status, status
assert "Changes need an operator key" in status, status

check = sh("koi certmesh check-sheet", input=f"{pin}\n{' '.join(words)}\n")
line("sheet check, right words", check.stdout.strip().replace("\n", " "))

# An ordinary account, another system account and Koi's own account, at
# the local authority: they read, and only root changes the mesh.
sh("useradd -m alice; useradd -r other")
for who in ["alice", "other", "koi"]:
    r = sh(f"setpriv --reuid={who} --regid={who} --clear-groups koi certmesh change --mode automatic",
           check=False, input="yes\n")
    line(f"{who} approves", f"exit {r.returncode}: {r.stderr.strip()}")
    assert r.returncode != 0
r = sh("koi certmesh status")
assert '"number": 0' in r.stdout, r.stdout

# No account but root opens the sealed operator key, even given a copy;
# the service reads it only as systemd loads it at start.
sh("cp /var/lib/koi/sealed/koi-certmesh-operator-key-v1 /tmp/k && chmod 644 /tmp/k")
for who in ["other", "alice", "koi"]:
    r = sh(f"setpriv --reuid={who} --regid={who} --clear-groups systemd-creds decrypt "
           "--name=koi_koi-certmesh-operator-key-v1 /tmp/k - | wc -c", check=False)
    line(f"{who} opens the operator key", f"{r.stdout.strip()} bytes; {r.stderr.strip()}")
    assert r.stdout.strip() == "0"
os.remove("/tmp/k")

# Root approves: the mode changes.
r = sh("koi certmesh change --mode automatic", input="yes\n")
assert '"approved": true' in r.stdout, r.stdout
line("root approves the mode change", "approved")

time.sleep(1)
cap.terminate(); cap.wait()

needles = {}
for i in range(22):
    needles[f"words {i+1}-{i+3}"] = " ".join(words[i:i+3]).encode()
files = []
for root in ["/var/lib/koi", "/run/koi", "/tmp", "/etc/koi"]:
    for path in glob.glob(root + "/**", recursive=True):
        if os.path.isfile(path):
            files.append(path)
journal = sh("journalctl --no-pager -o cat").stdout.encode()
printed = (rest_out + rest_err).encode()
blobs = [(f, open(f, "rb").read()) for f in files]
blobs += [("journal", journal), ("printed after the sheet", printed)]
total = 0
for name, data in blobs:
    total += len(data)
    for what, needle in needles.items():
        assert needle not in data, f"{what} found in {name}"
line("scan", f"{len(blobs)} files and streams, {total} bytes, capture {os.path.getsize('/tmp/found.pcap')} bytes: no words")
words.clear()

r = sh("koi uninstall")
line("uninstall", "done")
r = sh("id koi", check=False)
line("account after uninstall", "removed" if r.returncode != 0 else r.stdout.strip())
assert r.returncode != 0
print("PASSED")
PYTHON
