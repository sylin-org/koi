#!/bin/sh
# Certmesh, the service account on Linux (rulings b, c and d after Phase 3),
# in a container only: Ubuntu 24.04, systemd 255 as its first process.
#
# Builds koi on Debian bookworm (an older C library than Ubuntu 24.04's),
# then, inside the container only:
#   - d) `koi install --machine` runs Koi as `koi`; founding as root seals the operator
#     key with the host key, the unit's LoadCredentialEncrypted= opens it
#     after a restart, and an approval signs; the code's secret the same way;
#     another account cannot open either sealed file;
#   - c) the local sockets are 0666 in /run/koi; a non-root account reads
#     status and is refused a change, and so is `koi`; on the local-control
#     socket it gets `info` and not the access token;
#   - b) with a Docker socket that refuses `koi`, status gives the one step
#     and `koi` is in no docker group; `koi trust install` through the
#     service (as `koi`) cannot write the system trust store; the candidate,
#     a root-owned path unit running `koi certmesh install-web-root`,
#     installs the pinned mesh's root, replaces and removes it, and refuses
#     a bare certificate, a foreign mesh's root and a root an operator key
#     signed in, a replayed older proof and a link, each staged as `koi`;
#   - `koi uninstall` removes the account.
# Nothing is installed or changed on the host. The container is privileged
# because systemd needs it, and is removed at the end.
#
#   sh scripts/lab/certmesh-account.sh
#
# The working tree is copied in, so uncommitted changes are tested. The
# build cache lives in the Docker volume koi-certmesh-lab-target-bookworm.
set -eu
export MSYS_NO_PATHCONV=1
cd "$(git rev-parse --show-toplevel)"
echo "tree at $(git rev-parse --short HEAD), with working changes"
docker volume create koi-certmesh-lab-bin255 >/dev/null
[ "${KOI_LAB_SKIP_BUILD:-}" = 1 ] ||
tar --exclude=./.git --exclude=./target --exclude=./fuzz/target -cf - . |
  docker run --rm -i -v koi-certmesh-lab-target-bookworm:/target \
    -v koi-certmesh-lab-bin255:/bin-out -e CARGO_TARGET_DIR=/target \
    rust:slim-bookworm sh -c '
      set -e
      command -v cmake >/dev/null || { apt-get update -qq >/dev/null;
        apt-get install -y -qq cmake clang pkg-config >/dev/null 2>&1; }
      rm -rf /src && mkdir /src && tar -x -C /src && cd /src
      cargo build --locked -q -p koi-net --bin koi
      cp /target/debug/koi /bin-out/koi
      cargo test --locked -p koi-certmesh --lib --no-run 2>&1 |
        sed -n "s/.*Executable unittests src\/lib.rs (\(.*\))/\1/p" > /tmp/lib.path
      cp "$(cat /tmp/lib.path)" /bin-out/koi-certmesh-lib'

docker build -q -t koi-certmesh-systemd255:1 - >/dev/null <<'DOCKERFILE'
FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y \
    --no-install-recommends systemd systemd-sysv dbus python3 procps \
    ca-certificates openssl && rm -rf /var/lib/apt/lists/*
DOCKERFILE

name=koi-certmesh-account-$$
docker run -d --name "$name" --privileged --cgroupns=private \
  --tmpfs /run --tmpfs /run/lock -v koi-certmesh-lab-bin255:/opt/koi:ro \
  koi-certmesh-systemd255:1 /lib/systemd/systemd >/dev/null
trap 'docker rm -f "$name" >/dev/null 2>&1' EXIT
for _ in $(seq 1 30); do
  state=$(docker exec "$name" systemctl is-system-running 2>/dev/null || true)
  case "$state" in running|degraded) break ;; esac
  sleep 1
done
docker exec -i "$name" python3 - <<'PYTHON'
import base64, hashlib, hmac, json, os, re, struct, subprocess, sys, time

def sh(cmd, check=True, **kw):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True, **kw)
    if check and r.returncode != 0:
        sys.exit(f"FAILED: {cmd}\n{r.stdout}{r.stderr}")
    return r

def line(label, value):
    print(f"{label}: {value}", flush=True)

def as_user(who, cmd):
    return f"setpriv --reuid={who} --regid={who} --clear-groups {cmd}"

line("systemd", sh("systemctl --version").stdout.splitlines()[0])
# A container's mounts are private; systemd mounts each service's
# credentials in a namespace of its own and needs them shared, as they are
# on a host.
sh("mount --make-rshared /")

# b) A Docker socket as Docker makes it: root and the docker group, 0660.
sh("groupadd --system docker")
docker = subprocess.Popen(["python3", "-c", """
import socket, os, time
s = socket.socket(socket.AF_UNIX); s.bind('/var/run/docker.sock')
os.chown('/var/run/docker.sock', 0, int(os.popen('getent group docker').read().split(':')[2]))
os.chmod('/var/run/docker.sock', 0o660); s.listen(1); time.sleep(100000)
"""])
time.sleep(1)

sh("install -m 0755 /opt/koi/koi /usr/local/bin/koi-build")
install = sh("/usr/local/bin/koi-build install --machine", check=False)
print(install.stdout[-900:], install.stderr[-600:])
if install.returncode != 0:
    print(sh("journalctl -u koi --no-pager | tail -40", check=False).stdout)
    sys.exit("FAILED: koi install")
line("account", sh("id koi").stdout.strip())
line("unit", " ".join(l for l in sh("systemctl cat koi").stdout.splitlines()
                      if l.startswith(("User=", "StateDirectory=", "LoadCredentialEncrypted="))))
line("sealed folder", sh("stat -c '%U %a %n' /var/lib/koi/sealed").stdout.strip())

# b) Docker: offered, never automatic.
status = sh("koi status").stdout
m = re.search(r"Docker's socket refuses[^\n]*", status)
line("docker in status", m.group(0) if m else status)
assert m and "usermod -aG docker koi" in m.group(0), status
assert "docker" not in sh("id -nG koi").stdout.split(), "koi was added to docker"
line("koi's groups", sh("id -nG koi").stdout.strip())
docker.terminate()

# c) One gate on each local socket.
line("sockets", " | ".join(sh("stat -c '%A %U %n' /run/koi/koi.sock /run/koi/certmesh.sock")
                           .stdout.strip().splitlines()))
sh("useradd -m alice")
probe = """
import json, socket, sys
s = socket.socket(socket.AF_UNIX); s.connect('/run/koi/koi.sock')
f = s.makefile('rw')
for req in ('info', 'access'):
    f.write(json.dumps({'request': req, 'version': 1}) + '\\n'); f.flush()
    a = json.loads(f.readline())
    print(req, '->', a.get('response'), a.get('code', ''))
"""
r = sh(as_user("alice", f"python3 -c \"{probe}\""))
line("alice on koi.sock", r.stdout.strip().replace("\n", "; "))
assert "info -> info" in r.stdout and "access -> error not_permitted" in r.stdout, r.stdout

# d) Founding, as root, with the type-back.
p = subprocess.Popen(["koi", "certmesh", "found", "--name", "a", "--manual"],
                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
def read_until(stream, end):
    seen = b""
    while not seen.endswith(end):
        b = stream.read(1)
        if not b:
            sys.exit(f"FAILED: ended before {end!r}: {seen!r} {p.stderr.read()!r}")
        seen += b
    return seen.decode()
sheet = read_until(p.stdout, b"can take over the mesh.\n")
words = re.findall(r"\d+\. (\S+)", sheet.split("Words:")[1])
for _ in range(3):
    n = int(re.search(r"Type word (\d+)", read_until(p.stderr, b": ")).group(1))
    p.stdin.write((words[n - 1] + "\n").encode()); p.stdin.flush()
p.stdin.close()
out = p.stdout.read().decode(); err = p.stderr.read().decode()
if p.wait() != 0:
    sys.exit("FAILED: found: " + err)
assert "secret" not in out and '"seal"' not in out, out
words.clear()
line("founded", "as root, three words typed back")
key = "/var/lib/koi/sealed/koi-certmesh-operator-key-v1"
line("sealed operator key", sh(f"stat -c '%U %a %s bytes' {key}").stdout.strip())
line("pin recorded", sh("stat -c '%U %a %n' /etc/koi/certmesh.pin").stdout.strip())

# c) Reads for any account; changes for root alone.
for who in ["alice", "koi"]:
    r = sh(as_user(who, "koi certmesh status"), check=False)
    line(f"{who} reads status", "ok" if r.returncode == 0 and '"state": "member"' in r.stdout
         else f"exit {r.returncode}: {r.stderr.strip()}")
    assert r.returncode == 0 and '"state": "member"' in r.stdout
    r = sh(as_user(who, "koi certmesh change --mode automatic"), check=False, input="yes\n")
    line(f"{who} changes", f"exit {r.returncode}: {r.stderr.strip()[:140]}")
    assert r.returncode != 0 and "only local administration may" in r.stderr
assert '"number": 0' in sh("koi certmesh status").stdout

# d) A restart, then the approval: systemd opens the sealed key for koi.
sh("systemctl restart koi")
for _ in range(30):
    if os.path.exists("/run/koi/certmesh.sock"):
        break
    time.sleep(1)
time.sleep(2)
pid = sh("systemctl show -p MainPID --value koi").stdout.strip()
creds = sh(f"ls /proc/{pid}/root/run/credentials/koi.service").stdout.split()
line("after restart, loaded for the service", " ".join(creds))
assert "koi_koi-certmesh-operator-key-v1" in creds
r = sh("koi certmesh change --mode automatic", input="yes\n")
assert '"approved": true' in r.stdout, r.stdout
line("root approves after the restart", "approved, roster 1")

# d) The code's secret: sealed the same way, opened after a restart.
r = sh("koi certmesh code enable")
enroll = json.loads(r.stdout)
assert "seal" not in enroll, enroll
b32 = re.search(r"secret=([A-Z2-7]+)", enroll["enroll"]).group(1)
secret = base64.b32decode(b32 + "=" * (-len(b32) % 8))
sh("systemctl restart koi"); time.sleep(4)
def totp(t):
    mac = hmac.new(secret, struct.pack(">Q", int(t) // 30), hashlib.sha1).digest()
    o = mac[-1] & 15
    return "%06d" % ((struct.unpack(">I", mac[o:o + 4])[0] & 0x7fffffff) % 1000000)
r = sh("koi certmesh change --mode manual", input=f"yes\n{totp(time.time())}\n")
assert '"approved": true' in r.stdout, r.stdout + r.stderr
line("root approves with a code after a restart", "approved, roster 2")

# d) Another account cannot open either sealed file, given a copy.
for label in ["koi-certmesh-operator-key-v1", "koi-certmesh-approval-code-v1"]:
    sh(f"cp /var/lib/koi/sealed/{label} /tmp/c && chmod 644 /tmp/c")
    for who in ["alice", "koi"]:
        r = sh(as_user(who, f"systemd-creds decrypt --name=koi_{label} /tmp/c - | wc -c"), check=False)
        line(f"{who} opens {label}", f"{r.stdout.strip()} bytes; {r.stderr.strip()}")
        assert r.stdout.strip() == "0"
os.remove("/tmp/c")

# b) The trust store, through the service, as koi.
sh("openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 "
   "-subj '/CN=Koi lab TEST root A' -keyout /tmp/a.key -out /tmp/a.pem 2>/dev/null")
r = sh("koi trust install /tmp/a.pem", check=False)
line("koi trust install (service as koi)", f"exit {r.returncode}: {(r.stdout + r.stderr).strip()[:220]}")
anchors = sh("ls /usr/local/share/ca-certificates").stdout.split()
line("system anchors after", anchors or "none")
assert r.returncode != 0 and not anchors

# b) The candidate: a root-owned path unit, only the pinned mesh's root.
os.makedirs("/tmp/web", exist_ok=True)
for letter in "ab":
    sh(f"openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 "
       f"-subj '/CN=Koi lab TEST web root {letter.upper()}' -keyout /tmp/web/{letter}.key "
       f"-outform DER -out /tmp/web/{letter}.der 2>/dev/null")
sh("KOI_LAB_WEB_ROOT=/tmp/web /opt/koi/koi-certmesh-lib --ignored --exact "
   "web_root::tests::lab_write_web_root_fixtures")
sh("install -m 0644 -o root -g root /tmp/web/pin /etc/koi/certmesh.pin")
open("/etc/systemd/system/koi-web-root.path", "w").write("""[Unit]
Description=Koi web root: installs only the pinned mesh's
[Path]
PathChanged=/var/lib/koi/web-root.proof
Unit=koi-web-root.service
[Install]
WantedBy=paths.target
""")
# No start limit: with systemd's default (five starts in ten seconds) a
# burst of stages leaves the path unit failed and deaf to the next stage.
# Each start reads at most a bounded file and verifies it.
open("/etc/systemd/system/koi-web-root.service", "w").write("""[Unit]
Description=Koi web root: installs only the pinned mesh's
StartLimitIntervalSec=0
[Service]
Type=oneshot
ExecStart=/usr/local/bin/koi certmesh install-web-root
""")
sh("systemctl daemon-reload && systemctl enable --now koi-web-root.path")
fp = {l: sh(f"openssl x509 -inform DER -in /tmp/web/{l}.der -noout -fingerprint -sha256")
      .stdout.strip().split("=")[1].replace(":", "").lower() for l in "ab"}
def present(letter):
    pem = sh(f"openssl x509 -inform DER -in /tmp/web/{letter}.der").stdout.strip()
    return pem in open("/etc/ssl/certs/ca-certificates.crt").read()
def stage(name):
    before = sh("systemctl show -p NRestarts,InvocationID --value koi-web-root.service").stdout
    if name is None:
        sh(as_user("koi", "rm -f /var/lib/koi/web-root.proof"))
    else:
        sh(f"cp /tmp/web/{name} /tmp/staged && chmod 644 /tmp/staged")
        sh(as_user("koi", "sh -c 'cat /tmp/staged > /var/lib/koi/web-root.proof'"))
    for _ in range(30):
        time.sleep(1)
        now = sh("systemctl show -p NRestarts,InvocationID --value koi-web-root.service").stdout
        active = sh("systemctl is-active koi-web-root.service", check=False).stdout.strip()
        if now != before and active in ("inactive", "failed"):
            break
    said = sh("journalctl -u koi-web-root.service --no-pager -o cat -n 8", check=False).stdout
    # What the step itself said, not systemd's own lines.
    return [l for l in said.splitlines() if l.startswith(("{", "Error"))][-1:]
for name in ["bare.json", "foreign.json", "forged.json"]:
    said = stage(name)
    line(f"staged {name} as koi", f"A {present('a')}, B {present('b')}; {said}")
    assert not present("a") and not present("b")
said = stage("a.json")
line("staged a.json as koi", f"A {present('a')}, B {present('b')}; {said}")
assert present("a") and not present("b")
said = stage("b.json")
line("staged b.json as koi (new epoch)", f"A {present('a')}, B {present('b')}; {said}")
assert present("b") and not present("a")
said = stage("a.json")
line("replayed a.json as koi (older roster)", f"A {present('a')}, B {present('b')}; {said}")
assert present("b") and not present("a")
sh(as_user("koi", "ln -sf /etc/shadow /var/lib/koi/web-root.proof"))
time.sleep(3)
said = sh("journalctl -u koi-web-root.service --no-pager -o cat -n 8", check=False).stdout
said = [l for l in said.splitlines() if l.startswith(("{", "Error"))][-1:]
line("a link staged as koi", f"A {present('a')}, B {present('b')}; {said}")
assert present("b") and not present("a")
said = stage(None)
line("stage removed as koi", f"A {present('a')}, B {present('b')}; {said}")
if present("b"):
    print(sh("journalctl -u koi-web-root.service --no-pager -o cat -n 14", check=False).stdout)
    print(sh("systemctl status koi-web-root.path --no-pager", check=False).stdout)
assert not present("a") and not present("b")
said = stage("a.json")
line("a.json replayed after removal", f"A {present('a')}, B {present('b')}; {said}")
assert not present("a") and not present("b")
r = sh(as_user("koi", "sh -c 'echo 00 > /etc/koi/certmesh.pin'"), check=False)
line("koi rewrites the pin", f"exit {r.returncode}: {r.stderr.strip()}")
assert r.returncode != 0

sh("koi uninstall")
r = sh("id koi", check=False)
line("account after uninstall", "removed" if r.returncode != 0 else r.stdout.strip())
assert r.returncode != 0
print("PASSED")
PYTHON
