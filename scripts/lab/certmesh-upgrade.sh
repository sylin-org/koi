#!/bin/sh
# Certmesh Gate 9 line 3, second half, Linux in a container: an upgraded
# machine keeps every setting unrelated to Certmesh through upgrade and
# uninstall.
#
# Builds two koi binaries: OLD, the release before the signed-roster work
# (commit 2fcca529, taken with `git archive`), and NEW, this working tree.
# Then boots one Debian container with systemd as its first process and,
# inside it only:
#   - installs OLD for the machine (`koi install --operator labop`; that
#     commit's install is machine-wide and has no --machine flag);
#   - sets settings that have nothing to do with Certmesh: keys in
#     /etc/koi/config.toml (dns_zone, dns_qps, no_udp), two static DNS
#     entries, a proxy entry, a health check and the local operator; an
#     mDNS registration is shown to be a lease the daemon keeps in memory
#     only (a restart of OLD drops it), so it is recorded, not carried;
#   - upgrades the way docs/guides/install-and-service.md says: NEW's own
#     `koi install --machine`, which stages NEW over the installed binary;
#   - checks each setting still holds and works (Koi's DNS answers, the
#     proxy forwards, the health check is listed, the config file and the
#     state files are byte for byte the same) and lists what changed;
#   - uninstalls with `koi uninstall` and compares what remains with the
#     guide: the service goes, application data stays for reinstallation;
#   - reinstalls with `koi install --machine` over the kept data, which the
#     guide says that data is kept for.
# Findings (a setting lost, or the guide not met) print as FINDING lines;
# KOI_LAB_STRICT=1 makes them fail the run. Nothing is installed or changed
# on the host. The container is privileged because systemd needs it; it is
# removed at the end.
#
#   sh scripts/lab/certmesh-upgrade.sh
#
# The working tree is copied in, so uncommitted changes are tested. Build
# caches live in the Docker volumes koi-upgrade-lab-target-old and
# koi-upgrade-lab-target-new; KOI_LAB_SKIP_BUILD=1 reuses the binaries
# already in koi-upgrade-lab-bin.
set -eu
export MSYS_NO_PATHCONV=1
cd "$(git rev-parse --show-toplevel)"
OLD_COMMIT=2fcca529
started=$(date +%s)
echo "run $(date -u +%Y-%m-%dT%H:%M:%SZ); OLD = $(git rev-parse --short "$OLD_COMMIT"), NEW = tree at $(git rev-parse --short HEAD), with working changes"
docker volume create koi-upgrade-lab-bin >/dev/null
if [ "${KOI_LAB_SKIP_BUILD:-}" != 1 ]; then
  build() { # $1 old|new, archive on stdin
    docker run --rm -i -v "koi-upgrade-lab-target-$1:/target" -v koi-upgrade-lab-bin:/bin-out \
      -e CARGO_TARGET_DIR=/target rust:slim sh -c "
        set -e
        rm -rf /src && mkdir /src && tar -x -C /src && cd /src
        cargo build --locked -q -p koi-net --bin koi
        mkdir -p /bin-out/$1 && cp /target/debug/koi /bin-out/$1/koi"
  }
  git archive "$OLD_COMMIT" | build old
  tar --exclude=./.git --exclude=./target --exclude=./fuzz/target -cf - . | build new
fi

docker build -q -t koi-upgrade-lab-systemd:1 - >/dev/null <<'DOCKERFILE'
FROM debian:trixie
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y \
    --no-install-recommends systemd systemd-sysv dbus python3 procps \
    ca-certificates dnsutils curl && rm -rf /var/lib/apt/lists/*
DOCKERFILE

run=$$
M=koi-upgrade-lab-m-$run
net=koi-upgrade-lab-$run
docker network create "$net" >/dev/null
cleanup() {
  docker rm -f "$M" >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null 2>&1 || true
}
trap cleanup EXIT
docker run -d --name "$M" --hostname lab --network "$net" \
  --privileged --cgroupns=private --tmpfs /run --tmpfs /run/lock \
  -v koi-upgrade-lab-bin:/opt/koi:ro koi-upgrade-lab-systemd:1 /lib/systemd/systemd >/dev/null
for _ in $(seq 1 30); do
  state=$(docker exec "$M" systemctl is-system-running 2>/dev/null || true)
  case "$state" in running|degraded) break ;; esac
  sleep 1
done
on() { docker exec -i "$M" "$@"; }
on sh -c 'mount --make-rshared /'
echo "Linux, in a container: $(on sh -c '. /etc/os-release; echo "$PRETTY_NAME"'), $(on systemctl --version | head -1)"
echo "OLD $(on /opt/koi/old/koi version | tr '\n' ' ')"
echo "NEW $(on /opt/koi/new/koi version | tr '\n' ' ')"

findings=0
pass() { echo "  pass: $*"; }
fail() { echo "FAILED: $*"; exit 1; }
finding() {
  findings=$((findings + 1))
  echo "FINDING: $*"
  [ "${KOI_LAB_STRICT:-}" != 1 ] || exit 1
}
# Settings files compared byte for byte; local-access.json is compared by
# meaning below, because every install writes it anew.
KEPT="/etc/koi/config.toml /var/lib/koi/config.toml /var/lib/koi/state/dns.json \
/var/lib/koi/state/health.json /var/lib/koi/state/installation.json"
snapshot() { # $1 label
  echo "---- snapshot: $1"
  on sh -c 'find /etc/koi /var/lib/koi -exec ls -ldn {} + 2>/dev/null | awk "{print \$1, \$3\":\"\$4, \$5, \$NF}" | sort -k4'
  on sh -c 'find /etc/koi /var/lib/koi -type f -exec sha256sum {} + 2>/dev/null | sort -k2'
}
hashes() { on sh -c "sha256sum $KEPT"; }
operator_uid() {
  on python3 -c 'import json; print(json.load(open("/var/lib/koi/state/local-access.json"))["operator"]["uid"])'
}

# ---- OLD, installed for the machine with an operator named.
on sh -c 'useradd -m labop && install -m 0755 /opt/koi/old/koi /usr/local/bin/koi'
on koi install --operator labop >/dev/null || fail "OLD's install"
labop=$(on id -u labop)
echo "OLD installed: service $(on systemctl is-active koi), runs as $(on ps -o user= -C koi | sort -u)"

# ---- Settings unrelated to Certmesh.
# Config keys: the file `koi config init` writes, with three keys set.
on sh -c 'XDG_CONFIG_HOME=/etc koi config init >/dev/null && sed -i \
  -e "s/^#dns_zone = \"internal\"/dns_zone = \"lab\"/" \
  -e "s/^#dns_qps = 200/dns_qps = 150/" \
  -e "s/^#no_udp = false/no_udp = true/" /etc/koi/config.toml'
on systemctl restart koi
for _ in $(seq 1 40); do on koi status >/dev/null 2>&1 && break; sleep 0.5; done
# A backend for the proxy and the health check, outside Koi.
on sh -c 'mkdir -p /srv/www && echo lab-backend >/srv/www/index.html &&
  systemd-run -q --unit lab-backend python3 -m http.server 8080 --bind 127.0.0.1 --directory /srv/www'
# DNS: Koi serves a static entry only for a private or loopback address,
# so nas.lab names a loopback address and printer.lab a documentation
# address that Koi stores and does not serve.
on koi dns add nas.lab 127.0.0.10 >/dev/null
on koi dns add printer.lab 192.0.2.11 --ttl 120 >/dev/null
on koi proxy add web --listen 8443 --backend 127.0.0.1:8080 >/dev/null
on koi health add backend --tcp 127.0.0.1:8080 --interval 60 >/dev/null
echo "set: config dns_zone=lab dns_qps=150 no_udp=true; dns nas.lab->127.0.0.10, printer.lab->192.0.2.11 ttl 120; proxy web :8443->127.0.0.1:8080; health backend tcp 127.0.0.1:8080 every 60s; operator labop (uid $labop)"

# mDNS: the CLI's registration is a heartbeat lease held by the CLI; the
# daemon keeps registrations in memory, so even OLD's own restart drops it.
on sh -c 'systemd-run -q --unit lab-announce koi mdns announce "Lab Printer" _ipp._tcp 631 note=lab'
for _ in $(seq 1 20); do on koi mdns admin ls | grep -q "Lab Printer" && break; sleep 0.5; done
on koi mdns admin ls | grep "Lab Printer" || fail "the mDNS registration"
on systemctl stop lab-announce
on systemctl restart koi
for _ in $(seq 1 40); do on koi status >/dev/null 2>&1 && break; sleep 0.5; done
if on koi mdns admin ls | grep -q "Lab Printer"; then
  echo "mDNS: the registration outlived OLD's restart"
else
  echo "mDNS: the registration is a lease: OLD's own restart drops it; nothing of it persists to carry"
fi

check_settings() { # $1 label
  echo "---- settings, $1"
  on koi config show | grep -v '^#' | grep .
  out=$(on koi dns list); printf '%s\n' "$out"
  printf '%s\n' "$out" | grep -qx 'nas.lab.' && pass "dns list names nas.lab" || fail "nas.lab not listed"
  got=$(on dig +short @127.0.0.1 nas.lab A)
  [ "$got" = 127.0.0.10 ] && pass "Koi's DNS answers nas.lab = 127.0.0.10" || fail "nas.lab answered '$got'"
  # The machine's own name comes from mDNS a moment after a start.
  for _ in $(seq 1 30); do
    got=$(on dig +short @127.0.0.1 lab.lab A); [ -n "$got" ] && break; sleep 0.5
  done
  [ -n "$got" ] && pass "zone lab in effect (lab.lab = $got)" || fail "zone lab not in effect"
  on grep -q '"printer.lab."' /var/lib/koi/state/dns.json && pass "printer.lab kept in dns.json" || fail "printer.lab gone"
  out=$(on koi proxy list); printf '%s\n' "$out"
  [ "$out" = "web -> 127.0.0.1:8080 (listen 8443)" ] && pass "proxy entry listed" || fail "proxy entry"
  got=""
  for _ in $(seq 1 20); do
    got=$(on curl -sk https://127.0.0.1:8443/ || true)
    [ "$got" = lab-backend ] && break; sleep 0.5
  done
  [ "$got" = lab-backend ] && pass "proxy forwards :8443 to the backend" || fail "proxy answered '$got'"
  out=$(on koi health status); printf '%s\n' "$out"
  printf '%s\n' "$out" | grep -q 'backend -> 127.0.0.1:8080' && pass "health check listed" || fail "health check"
  on koi status | grep -q 'udp:  disabled' && pass "no_udp in effect" || fail "no_udp not in effect"
}
check_settings "OLD, before the upgrade"
before=$(hashes)
snapshot "OLD, before the upgrade"

# ---- Upgrade: NEW's own install recipe, as the install guide says.
echo "---- upgrade: /opt/koi/new/koi install --machine"
on /opt/koi/new/koi install --machine || fail "NEW's install over OLD"
[ "$(on koi version | tail -1)" = "$(on /opt/koi/new/koi version | tail -1)" ] &&
  pass "the installed binary is NEW" || fail "the installed binary is not NEW"
for _ in $(seq 1 40); do on koi status >/dev/null 2>&1 && break; sleep 0.5; done
check_settings "NEW, after the upgrade"
after=$(hashes)
[ "$before" = "$after" ] && pass "config file and settings files byte for byte the same" ||
  { printf 'before:\n%s\nafter:\n%s\n' "$before" "$after"; fail "a settings file changed"; }
uid=$(operator_uid)
[ "$uid" = "$labop" ] && pass "local operator is still labop" ||
  finding "the upgrade reset the local operator from labop (uid $labop) to uid $uid: \`koi install\` records the installing account (here root) unless --operator is given again"
snapshot "NEW, after the upgrade"
echo "changed by the upgrade (Certmesh, ADR-048 D1/0.10): service runs as $(on ps -o user= -C koi | sort -u);"
echo "  account $(on getent passwd koi); Koi's data now owned by koi; new $(on sh -c 'ls -d /var/lib/koi/sealed /var/lib/koi/state/certmesh 2>/dev/null | tr "\n" " "')"
echo "  units: $(on sh -c 'ls /etc/systemd/system | grep koi | tr "\n" " "')"

# ---- Uninstall, as the install guide says.
echo "---- uninstall: koi uninstall"
koi_uid=$(on id -u koi)
on koi uninstall || fail "uninstall"
on systemctl is-active koi >/dev/null 2>&1 && fail "the service still runs" || pass "the service is stopped"
[ -z "$(on sh -c 'ls /etc/systemd/system | grep koi' || true)" ] && pass "koi.service and the web-root units are gone" ||
  fail "units remain: $(on ls /etc/systemd/system | grep koi)"
on getent passwd koi >/dev/null && fail "the koi account remains" || pass "the koi account is removed"
on test -x /usr/local/bin/koi && pass "binary kept at /usr/local/bin/koi (the recipe says so)" || fail "binary removed"
left=$(hashes) || fail "a settings file is gone after uninstall"
[ "$before" = "$left" ] && pass "config file and settings files kept, byte for byte" || fail "a settings file changed at uninstall"
[ "$(operator_uid)" = "$uid" ] && pass "local operator record kept" || fail "local operator record changed at uninstall"
snapshot "after uninstall"
orphan=$(on find /var/lib/koi -uid "$koi_uid" | wc -l)
[ "$orphan" -eq 0 ] ||
  finding "$orphan entries under /var/lib/koi stay owned by uid $koi_uid, an account uninstall removed; a later account given that uid owns Koi's data"
echo "also left: $(on sh -c 'ls -d /etc/koi/certmesh-web-root.lock /var/lib/koi/sealed /var/lib/koi/state/certmesh/web 2>/dev/null | tr "\n" " "')(Certmesh)"

# ---- Reinstall over the kept data, which the guide keeps it for.
echo "---- reinstall: koi install --machine --operator labop"
if out=$(on koi install --machine --operator labop 2>&1); then
  pass "reinstall over the kept data"
  for _ in $(seq 1 40); do on koi status >/dev/null 2>&1 && break; sleep 0.5; done
  check_settings "NEW, reinstalled over the kept data"
else
  printf '%s\n' "$out" | tail -3
  finding "reinstall over the kept data fails: $(on journalctl -u koi --no-pager -o cat | grep -m1 'Error:'); $(on sh -c 'ls -ln /var/lib/koi/state/local-access.json' | awk '{print "local-access.json is", $3":"$4, $1}') while the service runs as koi: the installer writes it as root, and systemd re-owns the state folder only when its top is not koi's already"
fi

echo "done in $(( $(date +%s) - started ))s: $findings finding(s)"
echo "PASSED (Linux, in a container)"
