#!/bin/sh
# Certmesh Gate 7, Linux in containers: the web branch for members, with
# Koi as its service account and real clients.
#
# Builds koi, then boots three Debian 13 containers (systemd, resolved,
# Chromium, Firefox ESR, curl, nginx) on a private Docker network and,
# inside them only:
#   - A founds a mesh as root (automatic mode, A the keeper); B and C join
#     with invites and A admits both. Each holds a machine web authority
#     signed at approval, its root step installs the web root (system
#     store, Chromium and Firefox policies) and the name rule for the suffix;
#   - an application on B behind `koi proxy add`: Chromium, Firefox and curl
#     on A open https://b.<suffix>/app with no step on A (line 1);
#   - nginx on B serves the same name from the files the branch writes and
#     reloads after the next certificate (line 2, re-issue on a chain change);
#   - lego on B gets b.<suffix> from Koi's local ACME endpoint, on the
#     `acme_port` B's config names (not the standard 5643), (dns-01
#     through Koi's DNS API) and renews it; nginx serves lego's files across
#     the renewal; lego asking B's endpoint for c.<suffix> is refused
#     (line 2, local ACME);
#   - a certificate B's machine authority signs for another machine's name,
#     a name outside the suffix and the bare suffix: every client on A
#     refuses each (line 7, W1, W2);
#   - C is removed: its name stops resolving on A and B, the revocation list
#     names its authority, and C's old chain, served by hand on C, is refused
#     where row 0.2 passed (Chromium's policy) and recorded where it did not
#     (line 8, W3);
#   - A recovers with the words and restores C (`recover --since --restore`,
#     operators kept): C's name resolves again, C makes a new web key by
#     itself and keeper A signs it, the new chain validates in Chromium,
#     Firefox and curl on A, and its revoked chain stays refused in Chromium
#     (row 0.2's system-wide distrust) (line 9);
#   - A recovers again, retiring the operator keys: the web root is
#     replaced (L2) and every member installs the new one by itself;
#   - the web root is replaced with the words: A and B trust the new root and
#     not the old one with no step on them, and B serves under it (line 11);
#   - C leaves: the web root, the browsers' policies and the name rule go
#     (Gate 6 line 9, the web half);
#   - names outside the suffix resolve as before; uninstalling Koi on B
#     removes the root, the browsers' policies and the name rule (line 12).
# Clocks are not advanced here: the daemon reads only the wall clock, so
# lines 3, 4, 6, 10 and the keeper half of 5 are in-crate with an injected
# clock (`koi_certmesh::web::tests`).
# Nothing is installed or changed on the host. The containers are
# privileged because systemd needs it; they are removed at the end.
#
#   sh scripts/lab/certmesh-web.sh
#
# The working tree is copied in, so uncommitted changes are tested. The
# build cache lives in the Docker volume koi-certmesh-web-target;
# KOI_LAB_SKIP_BUILD=1 reuses the koi already in koi-certmesh-web-bin.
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

docker build -q -t koi-certmesh-web-lab:2 - >/dev/null <<'DOCKERFILE'
FROM debian:trixie
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y \
    --no-install-recommends systemd systemd-sysv systemd-resolved libnss-resolve dbus \
    python3 procps iproute2 ca-certificates openssl curl chromium firefox-esr \
    nginx-light lego && rm -rf /var/lib/apt/lists/* && useradd -m browser \
 && systemctl disable nginx
STOPSIGNAL SIGRTMIN+3
DOCKERFILE

run=$$
net=koi-certmesh-web-$run
docker network create "$net" >/dev/null
cleanup() {
  rc=$?
  # A failed run shows each member's last Certmesh log lines first.
  if [ "$rc" != 0 ]; then
    for m in a b c; do
      echo "--- koi on $m, its last Certmesh lines (the run failed)"
      docker exec "koi-web-$m-$run" sh -c \
        "journalctl -u koi --no-pager -o cat | grep -iE 'certmesh|web' | tail -n 25" 2>/dev/null || true
    done
  fi
  for m in a b c; do docker rm -f "koi-web-$m-$run" >/dev/null 2>&1 || true; done
  docker network rm "$net" >/dev/null 2>&1 || true
}
[ "${KOI_LAB_KEEP:-}" = 1 ] || trap cleanup EXIT
for m in a b c; do
  docker run -d --name "koi-web-$m-$run" --hostname "$m" --network "$net" \
    --privileged --cgroupns=private --tmpfs /run --tmpfs /run/lock \
    -v koi-certmesh-web-bin:/opt/koi:ro koi-certmesh-web-lab:2 /lib/systemd/systemd >/dev/null
done
for m in a b c; do
  for _ in $(seq 1 30); do
    state=$(docker exec "koi-web-$m-$run" systemctl is-system-running 2>/dev/null || true)
    case "$state" in running|degraded) break ;; esac
    sleep 1
  done
  docker exec "koi-web-$m-$run" sh -c \
    'mount --make-rshared / && install -m 0755 /opt/koi/koi /usr/local/bin/koi'
done
A=koi-web-a-$run B=koi-web-b-$run C=koi-web-c-$run
ip_of() { docker inspect -f "{{(index .NetworkSettings.Networks \"$net\").IPAddress}}" "$1"; }
IP_A=$(ip_of "$A") IP_B=$(ip_of "$B") IP_C=$(ip_of "$C")
on() { docker exec -i "$@"; }
say() { echo "$1: $2"; }

py() {
  m=$1; shift
  { cat <<'HELPERS'
import json, os, re, subprocess, sys, time, glob, base64
SUFFIX = "home.internal"
def sh(cmd, check=True, **kw):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True, **kw)
    if check and r.returncode != 0:
        sys.exit(f"FAILED: {cmd}\n{r.stdout}{r.stderr}")
    return r
def wait(what, limit, probe, step=0.5):
    end = time.time() + limit
    while time.time() < end:
        v = probe()
        if v:
            return v
        time.sleep(step)
    sys.exit(f"FAILED: {what} not within {limit}s")
def status():
    return json.loads(sh("koi --json certmesh status").stdout)
def web():
    return json.loads(sh("koi --json certmesh web status").stdout)["web"]
def resolves(name):
    r = sh(f"getent ahostsv4 {name}", check=False)
    return r.stdout.split()[0] if r.returncode == 0 and r.stdout else None
HITS = "/tmp/hits"
def chromium(url, extra=""):
    r = sh(f"su browser -s /bin/sh -c 'timeout 40 chromium --headless=new --no-sandbox "
           f"--disable-gpu --no-first-run --user-data-dir=$(mktemp -d) {extra} "
           f"--dump-dom {url} 2>/dev/null'", check=False)
    return "KOI-APP-OK" in r.stdout
def firefox(url):
    # Firefox's screenshot mode prints nothing useful: the server's log of
    # its request is the answer, so the backend records each User-Agent.
    sh(f"su browser -s /bin/sh -c 'cd /tmp && p=$(mktemp -d) && timeout 60 firefox-esr "
       f"--headless --no-remote --profile $p --screenshot /tmp/ff.png {url} >/dev/null 2>&1'",
       check=False)
def curl(url, extra=""):
    r = sh(f"su browser -s /bin/sh -c 'curl -s --max-time 10 {extra} {url}'", check=False)
    return "KOI-APP-OK" in r.stdout
def versions():
    return {
        "chromium": sh("chromium --version").stdout.strip(),
        "firefox": sh("firefox-esr --version").stdout.strip(),
        "curl": sh("curl --version").stdout.splitlines()[0],
    }
HELPERS
  cat; } | on "$m" env "$@" python3 -
}

# A backend that logs each request's User-Agent and answers KOI-APP-OK.
backend() {
  on "$1" sh -c "cat > /root/app.py && (setsid python3 /root/app.py $2 >/dev/null 2>&1 &)" <<'APP'
import http.server, ssl, sys
port = int(sys.argv[1]); tls = sys.argv[2:]
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        open(f"/tmp/hits-{port}", "a").write(self.headers.get("User-Agent", "?")[:60] + "\n")
        self.send_response(200); self.end_headers(); self.wfile.write(b"KOI-APP-OK " + self.path.encode())
    def log_message(self, *a): pass
s = http.server.ThreadingHTTPServer(("0.0.0.0" if tls else "127.0.0.1", port), H)
if tls:
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(tls[0], tls[1])
    s.socket = c.wrap_socket(s.socket, server_side=True)
s.serve_forever()
APP
}

say systemd "$(on "$A" systemctl --version | head -1)"

# ---- A founds; B and C join; A admits both.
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
# TEST words of a throwaway lab mesh, kept root-only in this container for
# the web-root replacement below.
fd = os.open("/root/lab-words", os.O_WRONLY | os.O_CREAT, 0o600)
os.write(fd, " ".join(words).encode()); os.close(fd)
sealed = sorted(os.listdir("/var/lib/koi/sealed"))
print(f"A founded the mesh as root; sealed: {', '.join(sealed)}")
assert "koi-certmesh-web-authority-key-v1" in sealed
w = web()
print(f"A web: chain {w['chain']}, keepers renew {w['keepers_renew']}, host {w['host']}")
sh("koi certmesh window open --hours 1", input="yes\n")
PY
for_b=$(on "$A" koi --json certmesh invite b | python3 -c 'import json,sys; print(json.load(sys.stdin)["join_string"])')
for_c=$(on "$A" koi --json certmesh invite c | python3 -c 'import json,sys; print(json.load(sys.stdin)["join_string"])')
printf '%s\n' "$for_b" | on "$B" koi install --join - >/dev/null 2>&1 || { echo "FAILED: B's install"; exit 1; }
printf '%s\n' "$for_c" | on "$C" koi install --join - >/dev/null 2>&1 || { echo "FAILED: C's install"; exit 1; }
py "$A" <<'PY'
wait("A holds both requests", 60, lambda: len(status().get("waiting") or []) == 2)
PY
on "$A" koi certmesh admit <<'EOF' | tail -1
yes
EOF
for m in "$A" "$B" "$C"; do
  py "$m" <<'PY'
host = os.uname().nodename
wait("a member with a chain", 90, lambda: (status().get("number") or 0) >= 2 and web()["chain"])
def root_step():
    pol = os.path.exists("/etc/chromium/policies/managed/koi-certmesh.json")
    ff = os.path.exists("/etc/firefox/policies/policies.json") and \
        "/etc/koi/certmesh-web-root.pem" in open("/etc/firefox/policies/policies.json").read()
    rule = sh("resolvectl domain koi0", check=False).stdout.strip()
    return (pol, ff, rule) if pol and ff and SUFFIX in rule else None
got = None
end = time.time() + 90
while time.time() < end and not got:
    got = root_step(); time.sleep(1)
if not got:
    print(sh("journalctl -u koi-web-root.service --no-pager -o cat | tail -30", check=False).stdout)
    sys.exit(f"FAILED: the root step on {host}")
pol, ff, rule = got
w = web()
print(f"{host}: chain {w['chain']}, authority until {time.strftime('%Y-%m-%d', time.gmtime(w['authority_until_ms']/1000))}, "
      f"deadline {w['deadline']}; root step: chromium policy {pol}, firefox policy {ff}; name rule: {rule}")
PY
done

# ---- Line 1: an application on B behind Koi's listener; clients on A.
backend "$B" 8080
on "$B" koi proxy add app --listen 443 --backend 127.0.0.1:8080 >/dev/null
py "$A" IP_B="$IP_B" <<'PY'
host = f"b.{SUFFIX}"
got = wait(f"{host} resolves on A", 60, lambda: resolves(host))
print(f"A resolves {host} -> {got} (B is {os.environ['IP_B']})")
assert got == os.environ["IP_B"]
url = f"https://{host}/app"
print("clients:", json.dumps(versions()))
ok = wait("B's listener serves the mesh certificate", 60, lambda: curl(url))
print(f"line 1: curl (system store) on A -> {url}: {'accepted' if ok else 'refused'}")
print(f"line 1: Chromium on A -> {url}: {'accepted' if chromium(url) else 'refused'}")
PY
before=$(on "$B" sh -c 'wc -l < /tmp/hits-8080')
py "$A" <<'PY'
firefox(f"https://b.{SUFFIX}/app")
PY
after=$(on "$B" sh -c 'wc -l < /tmp/hits-8080')
say "line 1: Firefox ESR on A -> https://b.home.internal/app" "$([ "$after" -gt "$before" ] && echo accepted || echo refused) ($(on "$B" tail -1 /tmp/hits-8080))"

# ---- Line 2: nginx on B from the branch's files, reloaded by root.
on "$B" sh -c 'install -d -o koi -g koi -m 0750 /var/lib/koi-web-files && cat > /etc/nginx/sites-enabled/default' <<'NGINX'
server {
    listen 8443 ssl;
    server_name b.home.internal;
    ssl_certificate /var/lib/koi-web-files/fullchain.pem;
    ssl_certificate_key /var/lib/koi-web-files/key.pem;
    location / { proxy_pass http://127.0.0.1:8080; }
}
NGINX
on "$B" sh -c 'cat > /etc/systemd/system/koi-web-files.path && cat > /etc/systemd/system/koi-web-files.service' <<'UNITS'
[Path]
PathChanged=/var/lib/koi-web-files/fullchain.pem
[Install]
WantedBy=paths.target
UNITS
on "$B" sh -c 'cat >> /etc/systemd/system/koi-web-files.service' <<'UNITS'
[Service]
Type=oneshot
ExecStart=/bin/sh -c 'systemctl reload-or-restart nginx'
UNITS
on "$B" sh -c 'systemctl daemon-reload && systemctl enable --now koi-web-files.path >/dev/null 2>&1'
on "$B" koi certmesh web files /var/lib/koi-web-files --reload 'true' >/dev/null
py "$B" <<'PY'
wait("files written", 30, lambda: os.path.exists("/var/lib/koi-web-files/fullchain.pem"))
sh("systemctl start nginx")
print("B: nginx", sh("nginx -v 2>&1").stdout.strip(), "serves from", sorted(os.listdir("/var/lib/koi-web-files")))
PY
serial() { on "$A" sh -c "echo | openssl s_client -connect $IP_B:8443 -servername b.home.internal 2>/dev/null | openssl x509 -noout -serial"; }
s1=$(serial)
py "$A" <<'PY'
url = f"https://b.{SUFFIX}:8443/app"
print(f"line 2: curl on A -> nginx on B {url}: {'accepted' if curl(url) else 'refused'}; Chromium: {'accepted' if chromium(url) else 'refused'}")
PY
say "line 2: nginx serves" "$s1"

# ---- Line 2, local ACME: lego on B, nginx serving lego's files.
on "$B" sh -c 'cat > /root/koi-txt.sh && chmod 700 /root/koi-txt.sh' <<'HOOK'
#!/bin/sh
# lego's exec provider (present|cleanup FQDN VALUE) through Koi's DNS API,
# with the daemon token root reads from the breadcrumb.
set -eu
url=$(sed -n 1p /run/koi/koi.endpoint); token=$(sed -n 's/^dat://p' /run/koi/koi.endpoint)
method=PUT; [ "$1" = cleanup ] && method=DELETE
curl -fsS -X "$method" "$url/v1/dns/txt" -H "x-koi-token: $token" \
  -H 'content-type: application/json' -d "{\"name\":\"${2%.}\",\"value\":\"$3\"}" >/dev/null
HOOK
on "$B" sh -c 'cat > /etc/nginx/sites-enabled/acme' <<'NGINX'
server {
    listen 8444 ssl;
    server_name b.home.internal;
    ssl_certificate /root/.lego/certificates/b.home.internal.crt;
    ssl_certificate_key /root/.lego/certificates/b.home.internal.key;
    location / { proxy_pass http://127.0.0.1:8080; }
}
NGINX
# B's config names another local ACME port; Koi serves there and not on 5643.
on "$B" sh -c 'f=/etc/koi/config.toml
  [ -f $f ] || echo "version = 1" > $f
  if grep -q "^acme_port" $f; then sed -i "s/^acme_port.*/acme_port = 5653/" $f; else echo "acme_port = 5653" >> $f; fi
  systemctl restart koi'
py "$B" <<'PY'
wait("B's chain after the restart", 90, lambda: web()["chain"])
listening = lambda: sh("ss -Hltn", check=False).stdout
wait("local ACME on 5653", 30, lambda: "127.0.0.1:5653" in listening())
print(f"B: config acme_port = 5653; local ACME listens on 127.0.0.1:5653: True, on 5643: "
      f"{':5643' in listening()}")
assert ":5643 " not in listening()
PY
LEGO='EXEC_PATH=/root/koi-txt.sh lego --server http://127.0.0.1:5653/acme/directory --accept-tos --email lab@example.invalid --dns exec --dns.disable-cp --path /root/.lego'
py "$B" LEGO="$LEGO" <<'PY'
lego = os.environ["LEGO"]
print("B:", sh("lego --version").stdout.strip())
r = sh(f"{lego} --domains b.{SUFFIX} run", check=False)
if r.returncode != 0:
    print(sh("journalctl -u koi --no-pager -o cat | tail -20", check=False).stdout)
    sys.exit(f"FAILED: lego run\n{r.stdout}{r.stderr}")
sh("systemctl reload nginx")
r = sh(f"{lego} --domains c.{SUFFIX} run", check=False)
why = (re.findall(r"(not this machine's name[^\"\n]*)", r.stdout + r.stderr) or ["?"])[0]
print(f"line 2 (hostile): lego asks B's endpoint for c.{SUFFIX}: "
      f"{'ISSUED' if r.returncode == 0 else 'refused'} ({why})")
assert r.returncode != 0
PY
acme_serial() { on "$A" sh -c "echo | openssl s_client -connect $IP_B:8444 -servername b.home.internal 2>/dev/null | openssl x509 -noout -serial -enddate | tr '\n' ' '"; }
a1=$(acme_serial)
py "$A" <<'PY'
url = f"https://b.{SUFFIX}:8444/app"
print(f"line 2 (ACME): curl on A -> nginx on B {url} from lego's files: {'accepted' if curl(url) else 'refused'}; "
      f"Chromium: {'accepted' if chromium(url) else 'refused'}")
PY
py "$B" LEGO="$LEGO" <<'PY'
r = sh(os.environ["LEGO"] + f" --domains b.{SUFFIX} renew --days 30 --renew-hook 'systemctl reload nginx'",
       check=False)
if r.returncode != 0:
    sys.exit(f"FAILED: lego renew\n{r.stdout}{r.stderr}")
print("B: lego renewed (a week's certificate is always within --days 30)")
PY
a2=$(acme_serial)
say "line 2 (ACME): nginx on B served, before and after lego's renewal" "$a1 -> $a2"
[ "$a1" != "$a2" ]
py "$A" <<'PY'
url = f"https://b.{SUFFIX}:8444/app"
print(f"line 2 (ACME): after the renewal, curl on A -> {url}: {'accepted' if curl(url) else 'refused'}; "
      f"Chromium: {'accepted' if chromium(url) else 'refused'}")
PY

# ---- Line 7, W1, W2: B's machine authority signs names it is not given.
on "$B" sh -c '
  set -e; cd "$(mktemp -d)"
  openssl pkey -inform DER -in /var/lib/koi/state/certmesh/web/key -out ma.key
  awk "/BEGIN/{n++} n==1" /var/lib/koi-web-files/chain.pem > ma.pem
  for n in b.home.internal c.home.internal b.example.com home.internal; do
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout $n.key -subj "/CN=$n" -out $n.csr 2>/dev/null
    printf "subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:false\n" $n > $n.ext
    openssl x509 -req -in $n.csr -CA ma.pem -CAkey ma.key -CAcreateserial -days 2 -extfile $n.ext -out $n.leaf 2>/dev/null
    cat $n.leaf /var/lib/koi-web-files/chain.pem > $n.chain
  done
  cp *.chain *.key /root/'
port=9440
on "$A" cp /etc/hosts /root/hosts.before
for n in b.home.internal c.home.internal b.example.com home.internal; do
  backend "$B" "$port /root/$n.chain /root/$n.key"
  py "$A" N="$n" PORT="$port" IP_B="$IP_B" <<'PY'
n, port, ip = os.environ["N"], os.environ["PORT"], os.environ["IP_B"]
url = f"https://{n}:{port}/app"
c = curl(url, f"--resolve {n}:{port}:{ip}")
ch = chromium(url, f"--host-resolver-rules=\"MAP {n} {ip}\"")
open("/etc/hosts", "a").write(f"{ip} {n}\n")
firefox(url)
what = {"b.home.internal": "control", "c.home.internal": "W2"}.get(n, "W1")
print(f"line 7 ({what}): a certificate for {n} under B's machine authority, signed by hand: "
      f"curl {'ACCEPTED' if c else 'refused'}, Chromium {'ACCEPTED' if ch else 'refused'}", end="")
PY
  hits=$(on "$B" sh -c "cat /tmp/hits-$port 2>/dev/null | grep -c Gecko || true")
  echo ", Firefox $([ "$hits" -gt 0 ] && echo ACCEPTED || echo refused)"
  port=$((port + 1))
done
on "$A" sh -c 'cat /root/hosts.before > /etc/hosts'

# ---- Line 8, W3: C is removed. Its chain kept by hand first.
on "$C" koi certmesh web files /var/lib/koi/state/c-files --reload 'true' >/dev/null
sleep 3
on "$C" sh -c 'cp /var/lib/koi/state/c-files/fullchain.pem /var/lib/koi/state/c-files/key.pem /root/'
py "$A" <<'PY'
wait("A resolves c", 30, lambda: resolves(f"c.{SUFFIX}"))
PY
py "$B" <<'PY'
wait("B resolves c", 30, lambda: resolves(f"c.{SUFFIX}"))
PY
# The minute recovery is later told the removal came after.
since=$(on "$A" python3 -c 'import time; time.sleep(61 - time.time() % 60); print(time.strftime("%Y-%m-%dT%H:%M", time.gmtime()))')
start_number=$(on "$A" koi --json certmesh status | python3 -c 'import json,sys; print(json.load(sys.stdin)["number"])')
for m in "$A" "$B"; do
  py "$m" N="$start_number" <<'PY' > /tmp/koi-web-watch-$m.out 2>&1 &
n0 = int(os.environ["N"])
adopted = wait("the removal", 120, lambda: (lambda s: time.time() if s["number"] > n0 else None)(status()), 0.05)
gone = wait("c stops resolving", 30, lambda: time.time() if not resolves(f"c.{SUFFIX}") else None, 0.05)
print(f"line 8: {os.uname().nodename} stopped resolving c.{SUFFIX} {gone - adopted:.2f} s after adopting the roster")
PY
done
on "$A" koi certmesh remove c <<'EOF' | tail -1
yes
EOF
wait
cat /tmp/koi-web-watch-*.out; rm -f /tmp/koi-web-watch-*.out
backend "$C" "443 /root/fullchain.pem /root/key.pem"
for m in "$A" "$B"; do
  py "$m" IP_C="$IP_C" <<'PY'
ip = os.environ["IP_C"]
rev = json.loads(sh("koi --json certmesh web revocations").stdout)["revocations"]
open("/tmp/crl.der", "wb").write(base64.b64decode(rev))
listed = sh("openssl crl -inform DER -in /tmp/crl.der -noout -text").stdout.count("Serial Number")
open("/tmp/crl-count", "w").write(str(listed))
url = f"https://c.{SUFFIX}/app"
host = os.uname().nodename
wait("the root step distrusts C", 30, lambda: "CADistrustedCertificates\": [\n" in
     open("/etc/chromium/policies/managed/koi-certmesh.json").read() or
     json.load(open("/etc/chromium/policies/managed/koi-certmesh.json"))["CADistrustedCertificates"])
c = curl(url, f"--resolve c.{SUFFIX}:443:{ip}")
ch = chromium(url, f"--host-resolver-rules=\"MAP c.{SUFFIX} {ip}\"")
print(f"line 8 / W3 on {host}: revocation list names {listed} serial(s); C's kept chain served by hand: "
      f"Chromium {'ACCEPTED' if ch else 'refused'} (policy distrust), curl/system store "
      f"{'accepted' if c else 'refused'} (no distrust in the system store; row 0.2)")
assert not ch
PY
done

# ---- Line 9: A recovers with the words and restores C, operators kept.
old_key=$(on "$C" sha256sum /var/lib/koi/state/certmesh/web/key | cut -c1-16)
c_port=$(on "$C" koi --json certmesh status | python3 -c 'import json,sys; print(json.load(sys.stdin)["listener"].rsplit(":",1)[1])')
py "$A" SINCE="$since" AT="$IP_C:$c_port" <<'PY'
words = open("/root/lab-words").read()
r = sh(f"koi --json certmesh recover --since {os.environ['SINCE']} --restore c --keep-operators "
       f"--at {os.environ['AT']}", input=words + "\nyes\n", check=False)
if r.returncode != 0:
    sys.exit(f"FAILED: recover --restore\n{r.stdout}{r.stderr}")
said = [l for l in r.stderr.splitlines() if l.startswith(("Since", "  ", "Epoch", "The web"))]
print("A recover --restore c:", " | ".join(said), "|", json.loads(r.stdout)["delivery"]["summary"])
PY
on "$C" sh -c 'pkill -f "app[.]py 443" || true'
backend "$C" 8080
py "$C" OLD_KEY="$old_key" <<'PY'
waiting = set()
def chain():
    w = web()
    if w.get("waiting"):
        waiting.add(w["waiting"])
    return w["chain"]
wait("C listed again, with a chain", 90, chain, 0.05)
key = sh("sha256sum /var/lib/koi/state/certmesh/web/key").stdout[:16]
print(f"C: its web key {os.environ['OLD_KEY']}... -> {key}... (made by itself); while it "
      f"waited, status said: {' / '.join(waiting) or '(not caught between looks)'}")
assert key != os.environ["OLD_KEY"]
sh("koi proxy add app --listen 443 --backend 127.0.0.1:8080")
w = web()
assert w["chain"] == "keeper", w
certs = lambda path: ["".join(c.split("-----")[2].split())
                      for c in open(path).read().split("-----END CERTIFICATE-----")[:-1]]
kept = certs("/root/fullchain.pem")[1]
now = wait("C's files rewritten", 30, lambda: (lambda c: c if c != kept else None)(
    certs("/var/lib/koi/state/c-files/chain.pem")[0]))
print(f"C: listed again, chain {w['chain']}; its machine authority is a new one: {now != kept}")
PY
py "$A" IP_C="$IP_C" <<'PY'
host = f"c.{SUFFIX}"
got = wait(f"{host} resolves on A again", 60, lambda: resolves(host))
print(f"line 9: A resolves {host} again -> {got}")
url = f"https://{host}/app"
ok = wait("C serves its new chain", 60, lambda: curl(url))
ch = chromium(url)
print(f"line 9: the new chain, under C's new key, A -> {url}: curl {'accepted' if ok else 'refused'}, "
      f"Chromium {'accepted' if ch else 'REFUSED'}")
assert ok and ch
PY
before=$(on "$C" sh -c 'wc -l < /tmp/hits-8080')
py "$A" <<'PY'
firefox(f"https://c.{SUFFIX}/app")
PY
after=$(on "$C" sh -c 'wc -l < /tmp/hits-8080')
say "line 9: Firefox ESR on A -> https://c.home.internal/app" "$([ "$after" -gt "$before" ] && echo accepted || echo refused)"
[ "$after" -gt "$before" ]
backend "$C" "9443 /root/fullchain.pem /root/key.pem"
py "$A" IP_C="$IP_C" <<'PY'
ip = os.environ["IP_C"]
url = f"https://c.{SUFFIX}:9443/app"
pol = json.load(open("/etc/chromium/policies/managed/koi-certmesh.json"))
rev = json.loads(sh("koi --json certmesh web revocations").stdout)["revocations"]
open("/tmp/crl.der", "wb").write(base64.b64decode(rev))
listed = sh("openssl crl -inform DER -in /tmp/crl.der -noout -text").stdout.count("Serial Number")
ch = chromium(url, f"--host-resolver-rules=\"MAP c.{SUFFIX} {ip}\"")
c = curl(url, f"--resolve c.{SUFFIX}:9443:{ip}")
firefox(url)
print(f"line 9: C's revoked chain, served by hand after the restore: Chromium "
      f"{'ACCEPTED' if ch else 'refused'} (policy distrust); curl/system store "
      f"{'accepted' if c else 'refused'} (no distrust there; row 0.2); distrust policy names "
      f"{len(pol['CADistrustedCertificates'])}; revocation list names {listed} serial(s), as after "
      f"the removal", end="")
assert not ch
assert listed == int(open("/tmp/crl-count").read()), "the restore revoked more"
PY
ff=$(on "$C" sh -c "grep -c Gecko /tmp/hits-9443 2>/dev/null || true")
echo "; Firefox $([ "${ff:-0}" -gt 0 ] && echo accepted || echo refused) (no system-wide distrust in Firefox; row 0.2)"

# ---- L2: A recovers again, retiring the operator keys: the web root is replaced.
old_fp=$(on "$A" sh -c "openssl x509 -in /etc/koi/certmesh-web-root.pem -noout -fingerprint -sha256")
py "$A" <<'PY'
words = open("/root/lab-words").read()
r = sh("koi --json certmesh recover", input=words + "\n\nyes\n", check=False)
if r.returncode != 0:
    sys.exit(f"FAILED: recover\n{r.stdout}{r.stderr}")
out = json.loads(r.stdout)
said = [l for l in r.stderr.splitlines() if l.startswith(("Epoch", "The web"))]
print("A recover (operators retired):", " | ".join(said), "| A's service keeps the new web "
      "authority key:", out["here"].get("web_authority_key"))
assert out["here"].get("web_authority_key") == "kept"
PY
for m in "$A" "$B" "$C"; do
  py "$m" OLD="$old_fp" <<'PY'
old = os.environ["OLD"]
fp = lambda: sh("openssl x509 -in /etc/koi/certmesh-web-root.pem -noout -fingerprint -sha256").stdout.strip()
new = wait("the new root installed", 90, lambda: (lambda f: f if f != old else None)(fp()))
print(f"L2 on {os.uname().nodename}: the root step installed the replaced root {new.split('=')[1][:23]}...")
PY
done
py "$A" <<'PY'
for h in ("b", "c"):
    url = f"https://{h}.{SUFFIX}/app"
    ok = wait(f"{h} serves under the replaced root", 90, lambda: curl(url))
    print(f"L2: A -> {url}: curl {'accepted' if ok else 'refused'}, Chromium {'accepted' if chromium(url) else 'refused'}")
PY

# ---- Line 11, L2: the web root is replaced with the words.
old_fp=$(on "$A" sh -c "openssl x509 -in /etc/koi/certmesh-web-root.pem -noout -fingerprint -sha256")
py "$A" <<'PY'
words = open("/root/lab-words").read()
r = sh("koi certmesh replace-web-root", input=words + "\nyes\n")
os.remove("/root/lab-words")
print("A replaced the web root:", json.loads(r.stdout).get("epoch"), "epoch")
PY
for m in "$A" "$B"; do
  py "$m" OLD="$old_fp" <<'PY'
old = os.environ["OLD"]
fp = lambda: sh("openssl x509 -in /etc/koi/certmesh-web-root.pem -noout -fingerprint -sha256").stdout.strip()
new = wait("the new root installed", 90, lambda: (lambda f: f if f != old else None)(fp()))
store = open("/etc/ssl/certs/ca-certificates.crt").read()
pem = lambda path: "".join(open(path).read().split("-----")[2].split())
print(f"line 11 on {os.uname().nodename}: root step installed {new.split('=')[1][:23]}..., old one gone from the system store: "
      f"{old.split('=')[1][:23] not in sh('ls /usr/local/share/ca-certificates').stdout}")
PY
done
py "$A" <<'PY'
url = f"https://b.{SUFFIX}/app"
ok = wait("B serves under the new root", 90, lambda: curl(url))
print(f"line 11: after the replacement, A -> {url}: curl {'accepted' if ok else 'refused'}, "
      f"Chromium {'accepted' if chromium(url) else 'refused'}")
PY

s2=$(serial)
say "line 2: after the next certificate (a re-issue under the new root), nginx serves" "$s2 (before: $s1)"
[ "$s1" != "$s2" ]
py "$A" <<'PY'
url = f"https://b.{SUFFIX}:8443/app"
print(f"line 2: curl on A -> nginx on B {url} after the reload: {'accepted' if curl(url) else 'refused'}")
PY

# ---- Gate 6 line 9, the web half: C leaves.
out=$(on "$C" koi --json certmesh leave --yes) || { echo "FAILED: leave"; exit 1; }
printf '%s' "$out" | python3 -c 'import json,sys; r=json.load(sys.stdin); print("C left; removed:", ", ".join(r["removed"]), "| here:", json.dumps(r["here"]))'
py "$C" <<'PY'
time.sleep(2)
left = {
    "system store": sh("ls /usr/local/share/ca-certificates").stdout.split(),
    "chromium policy": os.path.exists("/etc/chromium/policies/managed/koi-certmesh.json"),
    "firefox policy": os.path.exists("/etc/firefox/policies/policies.json") and
        "certmesh" in open("/etc/firefox/policies/policies.json").read(),
    "koi0": os.path.exists("/sys/class/net/koi0"),
    "record": os.path.exists("/etc/koi/certmesh-web-root.json"),
    "pin": os.path.exists("/etc/koi/certmesh.pin"),
}
print("Gate 6 line 9 (web): after `koi certmesh leave` on C:", json.dumps(left))
assert not any(v for v in left.values())
PY

# ---- Line 12: other names as before; uninstall removes it all.
py "$B" <<'PY'
print("line 12: B resolves a (Docker's DNS, outside the suffix):", resolves("a"))
PY
on "$B" koi uninstall >/dev/null 2>&1 || true
py "$B" <<'PY'
left = {
    "system store": sh("ls /usr/local/share/ca-certificates").stdout.split(),
    "chromium policy": os.path.exists("/etc/chromium/policies/managed/koi-certmesh.json"),
    "firefox pem": os.path.exists("/etc/koi/certmesh-web-root.pem"),
    "koi0": os.path.exists("/sys/class/net/koi0"),
}
print("line 12: after `koi uninstall` on B:", json.dumps(left), "; a resolves:", resolves("a"))
assert not left["system store"] and not left["chromium policy"] and not left["koi0"]
PY
echo "DONE (Linux, in containers)"
