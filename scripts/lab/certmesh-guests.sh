#!/bin/sh
# Certmesh Gate 8 on a Linux container standing in for the gateway: guests
# and appliances (plan Phase 8). Every line here is "passed on the
# stand-in; open on the gateway": the real gateway is row 0.9's, and the
# owner's kit for it is tools/certmesh-trials/gate8-opnsense.md.
#
# Builds koi, then boots three Debian 13 members (A, B, C: systemd, Koi as
# its service account, Chromium, curl) and two containers without Koi:
#   - G, a Linux container standing in for the gateway: lego (an ACME
#     client with external account binding and a custom directory URL),
#     unbound (its resolver, forwarding the suffix), nginx (its admin
#     page), and nothing of Koi;
#   - D, a device without Koi whose resolver is G's.
# Inside them only:
#   - A founds; B and C join. A gives C the guest-issuer duty and itself
#     the LAN-names duty, and adds G as the ACME guest gw;
#   - line 6: G's unbound forwards the suffix to A; D resolves a member's
#     and a guest's name through it;
#   - line 1: on G the root is imported and the directory, key id and HMAC
#     key pasted into lego, which obtains gw.<suffix> (dns-01, answered by
#     G's own unbound); G's admin page validates in Chromium and curl on A;
#   - line 2: G renews by itself on its own schedule (http-01);
#   - line 3, L3: the duty moves from C to B in one approval; G's next
#     renewal succeeds against B with nothing changed on G;
#   - line 4, W6: a binding for the guest nas (on D) works once, a second
#     use is refused, and a third binding cannot obtain another name;
#   - line 5, W7: C is removed; the list G fetches from the issuer names
#     C's machine and guest authorities; a certificate C's old guest
#     authority signs is accepted by a device that did not fetch the list
#     and refused once it checks the list; no member resolves the role
#     name to C; which of G's services act on the list is recorded;
#   - line 7: the signing-request route (printer) and the bundle route
#     (camera) each complete, and the bundle carries its label;
#   - line 8: every step done by hand on G is listed.
# The binding's expiry (W6) and the clocks are in process with an
# injected clock (`koi_certmesh::web::tests`). Nothing is installed or
# changed on the host. The containers are removed at the end, and so is
# the stand-in image unless KOI_LAB_KEEP=1.
#
#   sh scripts/lab/certmesh-guests.sh
#
# The working tree is copied in. The build cache is the Docker volume
# koi-certmesh-web-target; KOI_LAB_SKIP_BUILD=1 reuses the koi already in
# koi-certmesh-web-bin.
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
# The stand-in gateway: no systemd, no Koi.
GW_IMAGE=koi-certmesh-gw-standin:1
docker build -q -t "$GW_IMAGE" - >/dev/null <<'DOCKERFILE'
FROM debian:trixie
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y \
    --no-install-recommends unbound lego nginx-light curl openssl ca-certificates \
    python3 dnsutils procps iproute2 && rm -rf /var/lib/apt/lists/*
DOCKERFILE

run=$$
net=koi-certmesh-guests-$run
docker network create "$net" >/dev/null
cleanup() {
  for m in a b c g d; do docker rm -f "koi-guest-$m-$run" >/dev/null 2>&1 || true; done
  docker network rm "$net" >/dev/null 2>&1 || true
  [ "${KOI_LAB_KEEP:-}" = 1 ] || docker image rm "$GW_IMAGE" >/dev/null 2>&1 || true
}
[ "${KOI_LAB_KEEP:-}" = 1 ] || trap cleanup EXIT
for m in a b c; do
  docker run -d --name "koi-guest-$m-$run" --hostname "$m" --network "$net" \
    --privileged --cgroupns=private --tmpfs /run --tmpfs /run/lock \
    -v koi-certmesh-web-bin:/opt/koi:ro koi-certmesh-web-lab:2 /lib/systemd/systemd >/dev/null
done
for m in g d; do
  docker run -d --name "koi-guest-$m-$run" --hostname "$m" --network "$net" \
    "$GW_IMAGE" sleep infinity >/dev/null
done
for m in a b c; do
  for _ in $(seq 1 30); do
    state=$(docker exec "koi-guest-$m-$run" systemctl is-system-running 2>/dev/null || true)
    case "$state" in running|degraded) break ;; esac
    sleep 1
  done
  docker exec "koi-guest-$m-$run" sh -c \
    'mount --make-rshared / && install -m 0755 /opt/koi/koi /usr/local/bin/koi'
done
A=koi-guest-a-$run B=koi-guest-b-$run C=koi-guest-c-$run G=koi-guest-g-$run D=koi-guest-d-$run
ip_of() { docker inspect -f "{{(index .NetworkSettings.Networks \"$net\").IPAddress}}" "$1"; }
IP_A=$(ip_of "$A") IP_B=$(ip_of "$B") IP_C=$(ip_of "$C") IP_G=$(ip_of "$G") IP_D=$(ip_of "$D")
on() { docker exec -i "$@"; }
say() { echo "$1: $2"; }
# Steps done by hand on the stand-in gateway, for line 8.
BY_HAND=""
by_hand() { BY_HAND="$BY_HAND
  - $1"; }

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
def guests():
    return json.loads(sh("koi --json certmesh guest list").stdout)
def approve(cmd):
    r = sh(cmd, input="yes\n", check=False)
    if r.returncode != 0:
        sys.exit(f"FAILED: {cmd}\n{r.stdout}{r.stderr}")
    return r.stdout
def resolves(name):
    r = sh(f"getent ahostsv4 {name}", check=False)
    return r.stdout.split()[0] if r.returncode == 0 and r.stdout else None
def chromium(url, extra=""):
    r = sh(f"su browser -s /bin/sh -c 'timeout 40 chromium --headless=new --no-sandbox "
           f"--disable-gpu --no-first-run --user-data-dir=$(mktemp -d) {extra} "
           f"--dump-dom {url} 2>/dev/null'", check=False)
    return "KOI-APP-OK" in r.stdout
def curl(url, extra=""):
    r = sh(f"curl -s --max-time 10 {extra} {url}", check=False)
    return "KOI-APP-OK" in r.stdout
HELPERS
  cat; } | on "$m" env "$@" python3 -
}

# A TLS backend that answers KOI-APP-OK, on a container without systemd.
backend() {
  on "$1" sh -c "cat > /root/app.py && (setsid python3 /root/app.py $2 >/dev/null 2>&1 &)" <<'APP'
import http.server, ssl, sys
port = int(sys.argv[1]); tls = sys.argv[2:]
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b"KOI-APP-OK " + self.path.encode())
    def log_message(self, *a): pass
s = http.server.ThreadingHTTPServer(("0.0.0.0", port), H)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(tls[0], tls[1])
s.socket = c.wrap_socket(s.socket, server_side=True)
s.serve_forever()
APP
}

say "stand-in gateway" "a Linux container standing in for the gateway: $(on "$G" dpkg-query -W lego unbound nginx-light | tr '\n\t' '; ')"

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
sh("koi certmesh window open --hours 1", input="yes\n")
print("A founded the mesh as root")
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
wait("a member with a chain", 90, lambda: (status().get("number") or 0) >= 2 and web()["chain"])
PY
done
echo "A, B and C hold the roster and a chain"

# ---- The duties and the guest: one approval each.
py "$A" IP_G="$IP_G" <<'PY'
approve("koi certmesh guest issuer c")
approve("koi certmesh guest lan-names a")
out = approve(f"koi certmesh guest add gw {os.environ['IP_G']}")
g = guests()
print(f"approvals: guest issuer c, LAN names a, guest gw at {os.environ['IP_G']} (route acme)")
print("guest list:", json.dumps({k: g[k] for k in ("guests", "guest_issuer", "lan_names")}))
PY
py "$C" <<'PY'
w = wait("C serves the guest listener", 90, lambda: (lambda w: w if w.get("guest_directory") and w.get("guest_chain") else None)(web()))
wait("C listens on 5646", 30, lambda: ":5646" in sh("ss -Hltn", check=False).stdout)
print(f"C: guest issuer, directory {w['guest_directory']}, chain {w['guest_chain']}, "
      f"authority until {time.strftime('%Y-%m-%d', time.gmtime(w['guest_authority_until_ms']/1000))}")
PY

# ---- Line 6: G's resolver forwards the suffix to the LAN-names holder.
on "$G" sh -c "cat > /etc/unbound/unbound.conf" <<UNBOUND
server:
  interface: 0.0.0.0
  access-control: 0.0.0.0/0 allow
  module-config: "iterator"
  do-not-query-localhost: no
  domain-insecure: "home.internal"
  cache-max-ttl: 1
  username: ""
  chroot: ""
remote-control:
  control-enable: yes
  control-interface: 127.0.0.1
  control-use-cert: no
forward-zone:
  name: "home.internal"
  forward-addr: $IP_A
UNBOUND
on "$G" sh -c 'unbound-checkconf >/dev/null && unbound && echo "nameserver 127.0.0.1" > /etc/resolv.conf'
by_hand "forward the suffix home.internal to the LAN-names holder's address ($IP_A), port 53, in the resolver (unbound forward-zone)"
on "$D" sh -c "echo 'nameserver $IP_G' > /etc/resolv.conf"
for n in a.home.internal gw.home.internal acme.home.internal example.com; do
  got=$(on "$D" sh -c "getent ahostsv4 $n | head -1 | cut -d' ' -f1" || true)
  say "line 6: D (no Koi, resolver G) resolves $n" "${got:-nothing}"
done
[ "$(on "$D" sh -c 'getent ahostsv4 a.home.internal | head -1 | cut -d" " -f1')" = "$IP_A" ]
[ "$(on "$D" sh -c 'getent ahostsv4 gw.home.internal | head -1 | cut -d" " -f1')" = "$IP_G" ]
[ "$(on "$D" sh -c 'getent ahostsv4 acme.home.internal | head -1 | cut -d" " -f1')" = "$IP_C" ]

# ---- Line 1: the binding; on G one import and three pasted values.
binding=$(printf 'yes\n' | on "$A" koi --json certmesh guest binding gw)
field() { printf '%s' "$binding" | python3 -c "import json,sys; print(json.load(sys.stdin)['$1'])"; }
DIR=$(field directory) KID=$(field eab_kid) HMAC=$(field eab_hmac_key)
say "binding for gw" "directory $DIR, key id $KID, HMAC key (shown once, not printed here), until $(field until_ms)"
field root | on "$G" sh -c 'cat > /usr/local/share/ca-certificates/koi-mesh-root.crt && update-ca-certificates >/dev/null 2>&1'
by_hand "import the mesh's web root into the system trust store (one import)"
on "$G" sh -c 'cat > /root/unbound-txt.sh && chmod 700 /root/unbound-txt.sh' <<'HOOK'
#!/bin/sh
# lego's exec provider: dns-01 answered by the gateway's own resolver.
case "$1" in
  present) unbound-control local_data "$2 1 IN TXT \"$3\"" >/dev/null ;;
  cleanup) unbound-control local_data_remove "$2" >/dev/null ;;
esac
HOOK
r=0
out=$(on "$G" env EXEC_PATH=/root/unbound-txt.sh lego --server "$DIR" --accept-tos --email lab@example.invalid \
  --eab --kid "$KID" --hmac "$HMAC" --key-type ec256 --path /root/.lego \
  --domains gw.home.internal --dns exec --dns.resolvers 127.0.0.1:53 --dns.disable-cp run 2>&1) || r=$?
if [ "$r" != 0 ]; then
  printf '%s\n' "$out" | tail -15
  on "$C" journalctl -u koi --no-pager -o cat | tail -30
  echo "FAILED: lego run on G"; exit 1
fi
by_hand "paste the directory, the key id and the HMAC key into the ACME client, with the guest's name (three values)"
say "line 1: lego on G obtained gw.home.internal (challenge dns-01, answered by G's unbound)" "$(on "$G" openssl x509 -in /root/.lego/certificates/gw.home.internal.crt -noout -issuer -enddate | tr '\n' ' ')"
on "$G" sh -c 'cat > /etc/nginx/sites-enabled/default' <<'NGINX'
server {
    listen 443 ssl;
    server_name gw.home.internal;
    ssl_certificate /root/.lego/certificates/gw.home.internal.crt;
    ssl_certificate_key /root/.lego/certificates/gw.home.internal.key;
    location / { default_type text/plain; return 200 "KOI-APP-OK gateway admin page\n"; }
}
NGINX
on "$G" sh -c 'nginx'
by_hand "select the certificate for the admin page (nginx ssl_certificate)"
py "$A" IP_G="$IP_G" <<'PY'
host = f"gw.{SUFFIX}"
got = wait(f"{host} resolves on A", 30, lambda: resolves(host))
assert got == os.environ["IP_G"], got
url = f"https://{host}/"
print(f"line 1: on member A, {host} -> {got}; curl {'accepted' if curl(url) else 'REFUSED'}, "
      f"Chromium {'accepted' if chromium(url) else 'REFUSED'} ({sh('chromium --version').stdout.strip()})")
assert curl(url) and chromium(url)
PY

# ---- Line 2: G renews by itself, on its own schedule (http-01).
on "$G" sh -c "cat > /root/renew.sh && chmod 700 /root/renew.sh" <<RENEW
#!/bin/sh
# The gateway's own schedule: lego renew every 15 s; a 30-day certificate is
# always within --days 31, so each run renews (http-01, lego on port 80).
# lego 4.9.1 refuses to start against a server that requires a binding
# unless the binding's flags are given, even for an account it holds; the
# spent values are passed again and not used.
while true; do
  lego --server '$DIR' --accept-tos --email lab@example.invalid --key-type ec256 \
    --eab --kid '$KID' --hmac '$HMAC' \
    --path /root/.lego --domains gw.home.internal --http --http.port :80 \
    renew --days 31 --no-random-sleep --renew-hook 'nginx -s reload' >> /root/renew.log 2>&1 \
    && echo "\$(date +%s) ok" >> /root/renewals || echo "\$(date +%s) failed" >> /root/renewals
  sleep 15
done
RENEW
on "$G" sh -c '(setsid /root/renew.sh >/dev/null 2>&1 &)'
by_hand "schedule the ACME client's renewal (here a loop; on an appliance its own scheduler)"
served() { on "$A" sh -c "echo | openssl s_client -connect $IP_G:443 -servername gw.home.internal 2>/dev/null | openssl x509 -noout -issuer"; }
serial() { on "$A" sh -c "echo | openssl s_client -connect $IP_G:443 -servername gw.home.internal 2>/dev/null | openssl x509 -noout -serial"; }
s0=$(serial)
py "$G" <<'PY'
def two():
    return os.path.exists("/root/renewals") and open("/root/renewals").read().count(" ok") >= 2
end = time.time() + 90
while time.time() < end and not two():
    time.sleep(1)
if not two():
    print(open("/root/renew.log").read()[-3000:] if os.path.exists("/root/renew.log") else "no log")
    sys.exit("FAILED: two renewals by G's own schedule not within 90s")
print("G renewals:", open("/root/renewals").read().split())
PY
s1=$(serial)
say "line 2: G's admin page before and after renewing by itself (http-01)" "$s0 -> $s1"
[ "$s0" != "$s1" ]
say "line 2: chain served" "$(served)"

# ---- Line 3, L3: the duty moves from C to B; G changes nothing.
# Kept for W7 below: C's guest authority as G sees it, and C's guest key.
c_cert() { on "$G" sh -c "echo | openssl s_client -connect acme.home.internal:5646 -servername acme.home.internal -showcerts 2>/dev/null | awk '/BEGIN/{n++} n==$1' | sed -n '/BEGIN/,/END/p'"; }
c_cert 2 | on "$D" sh -c 'cat > /root/c-authority.pem'
c_cert 3 | on "$D" sh -c 'cat > /root/suffix.pem'
on "$C" cat /var/lib/koi/state/certmesh/web/guest.key | on "$D" sh -c 'cat > /root/c-guest.der'
before=$(on "$G" sh -c 'grep -c " ok" /root/renewals')
py "$A" <<'PY'
approve("koi certmesh guest issuer b")
g = guests()
gw = [x for x in g["guests"] if x["name"] == "gw"][0]
print(f"line 3: one approval moved the guest-issuer duty to {g['guest_issuer']['name']}, "
      f"and recorded gw's ACME account {gw['account']} from C")
assert g["guest_issuer"]["name"] == "b" and gw["account"]
PY
py "$B" <<'PY'
w = wait("B serves the guest listener", 90, lambda: (lambda w: w if w.get("guest_directory") and w.get("guest_chain") else None)(web()))
wait("B listens on 5646", 30, lambda: ":5646" in sh("ss -Hltn", check=False).stdout)
print(f"B: guest issuer, directory {w['guest_directory']}")
PY
py "$G" BEFORE="$before" IP_B="$IP_B" <<'PY'
wait("G resolves acme to B", 30, lambda: sh("getent ahostsv4 acme.home.internal", check=False).stdout.startswith(os.environ["IP_B"]))
n0 = int(os.environ["BEFORE"])
def renewed_at_b():
    lines = open("/root/renewals").read().split("\n")
    oks = [l for l in lines if l.endswith(" ok")]
    return len(oks) >= n0 + 2
wait("G's next renewals, unchanged, against B", 120, renewed_at_b, 1)
tail = open("/root/renewals").read().split()[-6:]
print("line 3: G renewals after the move (same command, same account, no change on G):", tail)
PY
say "line 3: chain G serves after the move" "$(served)"
on "$A" sh -c "echo | openssl s_client -connect $IP_G:443 -servername gw.home.internal -showcerts 2>/dev/null" | grep -q "guest authority b.home.internal" || { echo "FAILED: G's certificate is not from B"; exit 1; }

# ---- Line 4, W6: a binding works once and obtains no other name.
py "$A" IP_D="$IP_D" <<'PY'
approve(f"koi certmesh guest add nas {os.environ['IP_D']}")
print(f"guest nas added at {os.environ['IP_D']}")
PY
field root | on "$D" sh -c 'cat > /usr/local/share/ca-certificates/koi-mesh-root.crt && update-ca-certificates >/dev/null 2>&1'
w6() {
  on "$D" lego --server "$DIR" --accept-tos --email lab@example.invalid --eab --kid "$1" --hmac "$2" \
    --key-type ec256 --path "$3" --domains "$4" --http --http.port :80 run 2>&1 | tail -3 | tr '\n' ' '
}
binding=$(printf 'yes\n' | on "$A" koi --json certmesh guest binding nas)
K1=$(field eab_kid) H1=$(field eab_hmac_key)
out=$(w6 "$K1" "$H1" /root/lego-1 nas.home.internal) || true
on "$D" test -f /root/lego-1/certificates/nas.home.internal.crt && r1=obtained || r1=REFUSED
say "line 4 (W6): first use of nas's binding, http-01" "$r1"
[ "$r1" = obtained ]
out=$(w6 "$K1" "$H1" /root/lego-2 nas.home.internal) || true
on "$D" test -f /root/lego-2/certificates/nas.home.internal.crt && r2=OBTAINED || r2=refused
say "line 4 (W6): the same binding again, another account" "$r2 ($(printf '%s' "$out" | grep -o 'no such binding[^"]*' | head -1))"
[ "$r2" = refused ]
binding=$(printf 'yes\n' | on "$A" koi --json certmesh guest binding nas)
K3=$(field eab_kid) H3=$(field eab_hmac_key)
for other in a.home.internal gw.home.internal acme.home.internal; do
  out=$(w6 "$K3" "$H3" /root/lego-3 "$other") || true
  on "$D" test -f "/root/lego-3/certificates/$other.crt" && r3=OBTAINED || r3=refused
  say "line 4 (W6): nas's binding asks for $other" "$r3 ($(printf '%s' "$out" | grep -o "is not this guest's name[^\"]*" | head -1))"
  [ "$r3" = refused ]
done
say "line 4 (W6): a late binding" "in process only (the binding lasts an hour; the daemon reads the wall clock)"

# ---- Line 5, W7: C is removed.
c_machine=$(on "$C" sh -c "koi certmesh web files /var/lib/koi/state/c-files --reload true >/dev/null; sleep 3; openssl x509 -in /var/lib/koi/state/c-files/chain.pem -noout -serial")
c_guest=$(on "$D" openssl x509 -in /root/c-authority.pem -noout -serial)
on "$A" koi certmesh remove c <<'EOF' | tail -1
yes
EOF
py "$A" <<'PY'
wait("c stops resolving on A", 60, lambda: not resolves(f"c.{SUFFIX}"))
print(f"W7: A no longer resolves c.{SUFFIX}; acme.{SUFFIX} -> {resolves(f'acme.{SUFFIX}')}")
PY
crl=$(on "$G" sh -c "sleep 2; curl -fsS https://acme.home.internal:5646/revocations.crl -o /root/mesh.crl && openssl crl -inform DER -in /root/mesh.crl -noout -text")
by_hand "fetch the revocation list from https://acme.home.internal:5646/revocations.crl (no distribution point in the certificates)"
cm=$(printf '%s' "$c_machine" | sed 's/serial=//')
cg=$(printf '%s' "$c_guest" | sed 's/serial=//')
printf '%s' "$crl" | grep -qi "$cm" && lm=listed || lm=MISSING
printf '%s' "$crl" | grep -qi "$cg" && lg=listed || lg=MISSING
say "line 5: the list G fetched from the issuer (B)" "$(printf '%s\n' "$crl" | grep -c 'Serial Number') serials; C's machine authority $cm $lm; C's guest authority $cg $lg"
[ "$lm" = listed ] && [ "$lg" = listed ]
for m in "$D"; do
  got=$(on "$m" sh -c "getent ahostsv4 c.home.internal | head -1 | cut -d' ' -f1" || true)
  role=$(on "$m" sh -c "getent ahostsv4 acme.home.internal | head -1 | cut -d' ' -f1" || true)
  say "W7: D (resolver G) resolves c.home.internal / acme.home.internal" "${got:-nothing} / ${role:-nothing} (B is $IP_B, C was $IP_C)"
  [ -z "$got" ] && [ "$role" = "$IP_B" ]
done
# A certificate C's old guest authority signs, served on D.
field root | on "$D" sh -c 'cat > /root/root.pem'
on "$D" sh -c '
  set -e; cd /root
  openssl pkey -inform DER -in c-guest.der -out c-guest.key
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout gw-old.key -subj "/CN=gw.home.internal" -out gw-old.csr 2>/dev/null
  printf "subjectAltName=DNS:gw.home.internal\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:false\n" > gw.ext
  openssl x509 -req -in gw-old.csr -CA c-authority.pem -CAkey c-guest.key -CAcreateserial -days 2 -extfile gw.ext -out gw-old.pem 2>/dev/null
  cat gw-old.pem c-authority.pem suffix.pem > gw-old.chain'
backend "$D" "9443 /root/gw-old.chain /root/gw-old.key"
sleep 1
on "$G" sh -c "curl -s --max-time 5 --resolve gw.home.internal:9443:$IP_D https://gw.home.internal:9443/" | grep -q KOI-APP-OK && w7a=ACCEPTED || w7a=refused
say "W7: a device without Koi that has not fetched the list (curl on G) -> a certificate C's old guest authority signed" "$w7a (the limit the case records)"
on "$G" sh -c 'openssl crl -inform DER -in /root/mesh.crl -out /root/mesh.crl.pem'
on "$G" cat /root/mesh.crl.pem | on "$D" sh -c 'cat > /root/mesh.crl.pem'
w7b=$(on "$D" sh -c 'cd /root && openssl verify -crl_check -CAfile root.pem -untrusted suffix.pem -CRLfile mesh.crl.pem c-authority.pem 2>&1 | tr "\\n" " "' || true)
say "W7: the same device once it checks the list it fetched (openssl verify -crl_check, C's guest authority)" "$w7b"
printf '%s' "$w7b" | grep -q revoked
say "line 5: which services on the stand-in act on the list" "lego and nginx (server side) and unbound do not read it; curl and openssl act on it only when given it (--crlfile, -CRLfile). On the gateway: open"

# ---- Line 7: the signing-request and bundle routes.
py "$A" IP_D="$IP_D" <<'PY'
approve(f"koi certmesh guest add printer {os.environ['IP_D']} --route signing-request")
approve(f"koi certmesh guest add camera {os.environ['IP_D']} --route bundle")
for g in guests()["guests"]:
    print(f"guest list: {g['name']} {g['address']} route: {g['route']}")
PY
on "$D" sh -c 'cd /root && openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout printer.key -subj "/CN=printer.home.internal" -out printer.csr 2>/dev/null && cat printer.csr' | on "$A" sh -c 'cat > /root/printer.csr'
printf 'yes\n' | on "$A" koi certmesh guest sign printer /root/printer.csr --out /root/printer.pem >/dev/null 2>&1
on "$A" cat /root/printer.pem | on "$D" sh -c 'cat > /root/printer.pem'
printf 'yes\n' | on "$A" sh -c 'koi certmesh guest bundle camera /root/camera' 2>&1 | head -1 | sed 's/^/bundle: /'
for f in chain.pem key.pem; do on "$A" cat "/root/camera/$f" | on "$D" sh -c "cat > /root/camera-$f"; done
backend "$D" "9444 /root/printer.pem /root/printer.key"
backend "$D" "9445 /root/camera-chain.pem /root/camera-key.pem"
sleep 1
say "line 7: the bundle's certificate subject" "$(on "$D" openssl x509 -in /root/camera-chain.pem -noout -subject)"
on "$D" openssl x509 -in /root/camera-chain.pem -noout -subject | grep -q "crossed once"
py "$A" <<'PY'
for name, port in (("printer", 9444), ("camera", 9445)):
    host = f"{name}.{SUFFIX}"
    wait(f"{host} resolves", 30, lambda: resolves(host))
    url = f"https://{host}:{port}/"
    c, ch = curl(url), chromium(url)
    route = "signing request" if name == "printer" else "bundle"
    print(f"line 7: {route} route, {host} on D: curl on A {'accepted' if c else 'REFUSED'}, "
          f"Chromium {'accepted' if ch else 'REFUSED'}")
    assert c and ch
PY

# ---- Line 8: what was done by hand on the stand-in gateway.
echo "line 8: steps done by hand on the stand-in gateway G:$BY_HAND"
echo "effort: one approval (guest add), one import (the root) and three pasted values (directory, key id, HMAC key); the resolver forward and the renewal schedule are the appliance's own settings"
echo "all Gate 8 lines: passed on the stand-in; open on the gateway"
