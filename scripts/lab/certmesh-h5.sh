#!/bin/sh
# Review H5's gate line on Linux: after a removal, is an authority a keeper
# signed before it refused? Run inside the web lab image, with the
# certificates `web::tests::h5_lab_export` wrote (KOI_H5_LAB_OUT=<pki>):
#
#   docker run --rm -v <pki>:/pki:ro -v "$PWD/scripts/lab:/lab:ro" \
#     koi-certmesh-web-lab:2 sh /lab/certmesh-h5.sh
#
# The root is trusted the way Koi trusts it on a member: the system store
# (curl, OpenSSL), Chromium's CACertificates policy and Firefox's
# Certificates.Install. Each case is served on its own port by the Gate 7
# stand-in server; a client accepts when its request reaches the server.
# Then, as Koi does on a member after the removal, Chromium's
# CADistrustedCertificates names the revoked authorities: the old renewal
# authority and the old guest authority. Every key was made for this run
# and goes away with the container.
set -eu
P=/pki
SERVE=/lab/certmesh-gate7-windows/tlsserve.py
cp $P/root.pem /usr/local/share/ca-certificates/koi-h5-root.crt
update-ca-certificates >/dev/null 2>&1
root=$(openssl x509 -in $P/root.pem -outform DER | base64 -w0)
old=$(openssl x509 -in $P/old-renewal.pem -outform DER | base64 -w0)
oldguest=$(openssl x509 -in $P/old-guest.pem -outform DER | base64 -w0)
mkdir -p /etc/chromium/policies/managed /etc/firefox/policies
chromium_policy() {
  printf '{"CACertificates":["%s"],"CADistrustedCertificates":[%s]}\n' "$root" "$1" \
    > /etc/chromium/policies/managed/koi-h5.json
}
chromium_policy ""
printf '{"policies":{"Certificates":{"Install":["%s"]}}}\n' $P/root.pem \
  > /etc/firefox/policies/policies.json
echo "127.0.0.1 b.home.internal c.home.internal gw.home.internal nas.home.internal" >> /etc/hosts
: > /tmp/cases
port=9500
while read -r case host; do
  port=$((port + 1))
  python3 -I $SERVE $P/$case.chain.pem $P/$case.key.pem - $port /tmp/hits-$case.log H5 &
  echo "$case $host $port" >> /tmp/cases
done < $P/cases.txt
sleep 2

hits() { grep -c "$2" /tmp/hits-$1.log || true; }
verdict() { [ "$1" -gt "$2" ] && echo ACCEPTED || echo refused; }
chromium_run() {
  su browser -s /bin/sh -c "timeout 40 chromium --headless=new --no-sandbox --disable-gpu \
    --no-first-run --user-data-dir=\$(mktemp -d) --dump-dom $1 2>/dev/null" | grep -q KOI-H5-OK \
    && echo ACCEPTED || echo refused
}
firefox_run() { # url profile
  su browser -s /bin/sh -c "cd /tmp && timeout 60 firefox-esr --headless --no-remote \
    --profile $2 --screenshot /tmp/ff.png $1 >/dev/null 2>&1" || true
}
echo "Chromium: $(chromium --version 2>/dev/null)"
echo "Firefox: $(firefox-esr --version 2>/dev/null)"
echo "curl: $(curl --version | head -1)"
echo "OpenSSL: $(openssl version)"
while read -r case host port; do
  url="https://$host:$port/"
  ch=$(chromium_run "$url")
  before=$(hits "$case" Firefox)
  prof=$(su browser -s /bin/sh -c 'mktemp -d')
  firefox_run "$url" "$prof"
  ff=$(verdict "$(hits "$case" Firefox)" "$before")
  cu=$(su browser -s /bin/sh -c "curl -s --max-time 10 $url" | grep -q KOI-H5-OK && echo ACCEPTED || echo refused)
  os=$(echo | openssl s_client -connect 127.0.0.1:$port -servername "$host" -verify_hostname "$host" \
    -verify_return_error -CApath /etc/ssl/certs 2>&1 | grep -q "Verify return code: 0 (ok)" \
    && echo ACCEPTED || echo refused)
  echo "$case ($host): Chromium $ch; Firefox $ff; curl $cu; openssl s_client $os"
done < /tmp/cases

# Firefox keeps intermediates it has seen in its profile: one profile that
# saw the new renewal authority (fresh) then opens relink-bare.
prof=$(su browser -s /bin/sh -c 'mktemp -d')
port() { grep "^$1 " /tmp/cases | cut -d' ' -f3; }
firefox_run "https://b.home.internal:$(port fresh)/" "$prof"
before=$(hits relink-bare Firefox)
firefox_run "https://c.home.internal:$(port relink-bare)/" "$prof"
echo "relink-bare in a Firefox profile that saw the new renewal authority: $(verdict "$(hits relink-bare Firefox)" "$before")"

# As on a member after the removal: Chromium distrusts the revoked authorities.
chromium_policy "\"$old\",\"$oldguest\""
for case in old relink fresh approval guest-old guest-relink guest-fresh; do
  host=$(grep "^$case " /tmp/cases | cut -d' ' -f2)
  echo "$case with the revoked authorities distrusted: Chromium $(chromium_run "https://$host:$(port $case)/")"
done
