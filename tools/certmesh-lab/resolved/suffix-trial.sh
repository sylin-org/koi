#!/bin/sh
# Row 0.7 on Linux, inside koi-roster-resolved:1 with systemd running.
# 1. Baseline: the resolver the container had (Docker's upstream) is set as
#    resolved's global DNS; names resolve through it.
# 2. Koi runs unprivileged with its loopback zone for home.internal.
# 3. The one privileged step: a dummy link that routes ~home.internal to
#    Koi's port and is never a default route.
# 4. An unprivileged browser and getent resolve the suffix; other names
#    resolve as before, and leaving (deleting the link) restores them.
set -u
SUFFIX=home.internal
upstream=$(awk '/^nameserver/{print $2; exit}' /run/docker-upstream.conf)
mkdir -p /etc/systemd/resolved.conf.d
printf '[Resolve]\nDNS=%s\nDomains=~.\n' "$upstream" > /etc/systemd/resolved.conf.d/baseline.conf
systemctl restart systemd-resolved
cat /run/systemd/resolve/stub-resolv.conf > /etc/resolv.conf  # Docker bind-mounts this file
sleep 1
before=$(getent ahostsv4 deb.debian.org | awk 'NR==1{print $1}')
echo "baseline: deb.debian.org -> ${before:-none}; b.$SUFFIX -> $(getent hosts b.$SUFFIX || echo none)"

# Koi, unprivileged, with its loopback zone.
R=$(python3 -c "import secrets; print(secrets.token_hex(32))")
A=$(python3 -c "import secrets; print(secrets.token_hex(32))")
P=$(python3 -c "import secrets; print(secrets.token_hex(32))")
su browser -s /bin/sh -c "cd ~ && KOI_PORT=0 KOI_READ_TOKEN=$R KOI_PUBLISH_TOKEN=$P KOI_ADMIN_TOKEN=$A KOI_MDNS_INTERFACE=off KOI_DNS_PORT=0 KOI_DNS_ZONE=$SUFFIX KOI_STATE_DIR=/home/browser/state /koi/koi serve > /tmp/koi.out 2>/tmp/koi.err &"
sleep 3
url=$(head -1 /tmp/koi.out | python3 -c 'import json,sys; print(json.load(sys.stdin)["url"])')
port=$(echo "$url" | sed 's#.*:\([0-9]*\).*#\1#')
dnsport=$(python3 - "$port" "$R" <<'PY'
import json, sys, urllib.request
req = urllib.request.Request(f"http://127.0.0.1:{sys.argv[1]}/v1/query", json.dumps({"source": "capabilities"}).encode(), {"Authorization": "Bearer " + sys.argv[2], "Content-Type": "application/json"})
rows = json.load(urllib.request.urlopen(req))["value"]
print([r for r in rows if r["name"] == "dns"][0]["listener"].split(":")[1])
PY
)
python3 - "$port" "$A" <<'PY'
import json, sys, urllib.request
req = urllib.request.Request(f"http://127.0.0.1:{sys.argv[1]}/v1/dns", json.dumps({"action": "add", "ip": "127.0.0.1", "ttl": 60, "name": "b"}).encode(), {"Authorization": "Bearer " + sys.argv[2], "Content-Type": "application/json"}, method="POST")
urllib.request.urlopen(req).read()
PY
echo "koi: unprivileged, zone $SUFFIX on 127.0.0.1:$dnsport"

# The one privileged step. resolved 257 without networkd gives a dummy
# link no DNS scope here ("Current Scopes: none"); a veth pair with an
# address is a relevant link. On a host, networkd or NetworkManager would
# hold this link persistently; a container has no udev, so networkd leaves
# links pending and persistence is not tested here.
ip link add koi0 type veth peer name koi0p && ip link set koi0p up && ip link set koi0 up
ip addr add 10.253.53.53/32 dev koi0
resolvectl dns koi0 "127.0.0.1:$dnsport"
resolvectl domain koi0 "~$SUFFIX"
resolvectl default-route koi0 false
sleep 1

# An unprivileged site and browser.
echo "who: koi and the browser run as $(id -un browser) (uid $(id -u browser)); the link step ran as root"
su browser -s /bin/sh -c "cd /tmp && python3 -m http.server 8080 --bind 127.0.0.1 >/dev/null 2>&1 &"
sleep 1
got=$(getent hosts b.$SUFFIX | awk '{print $1}')
echo "after: b.$SUFFIX -> ${got:-none} (getent, through nss-resolve and the stub)"
page=$(su browser -s /bin/sh -c "timeout 30 chromium --headless=new --no-sandbox --disable-gpu --no-first-run --user-data-dir=/tmp/chrome-b --dump-dom http://b.$SUFFIX:8080/ 2>/dev/null" | grep -c "Directory listing")
echo "unprivileged chromium http://b.$SUFFIX:8080/ -> $([ "$page" -gt 0 ] && echo loaded || echo failed)"
after=$(getent ahostsv4 deb.debian.org | awk 'NR==1{print $1}')
echo "other names: deb.debian.org -> ${after:-none} ($([ -n "$after" ] && echo resolves || echo FAILS))"

# Leaving.
ip link del koi0
sleep 1
echo "after leaving: b.$SUFFIX -> $(getent hosts b.$SUFFIX | awk '{print $1}' || true)$(getent hosts b.$SUFFIX >/dev/null || echo none); deb.debian.org -> $(getent ahostsv4 deb.debian.org | awk 'NR==1{print $1}')"
echo "versions: $(systemctl --version | head -1); $(chromium --version)"
