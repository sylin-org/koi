#!/bin/bash
# As the person on a Linux member: open URL with curl and Firefox, each a
# fresh run; with IP, the host is mapped to it. Firefox's acceptance is read
# from the server's log by the caller; curl's from its exit and body.
url=$1; ip=$2
host=${url#https://}; host=${host%%/*}; port=443
if [[ $host == *:* ]]; then port=${host#*:}; host=${host%%:*}; fi
res=(); [ -n "$ip" ] && res=(--resolve "$host:$port:$ip")
body=$(curl -sS --max-time 15 "${res[@]}" "$url" 2>&1); code=$?
echo "  $(curl --version | head -1 | cut -d' ' -f1-2) (OpenSSL): $([ $code = 0 ] && echo "ACCEPTED: $body" || echo "refused, exit $code: ${body:0:110}")"
d=$(mktemp -d)
[ -n "$ip" ] && echo "user_pref(\"network.dns.forceResolve\", \"$ip\");" > "$d/user.js"
timeout 60 firefox --headless --no-remote --profile "$d" --screenshot "$d/shot.png" "$url" >/dev/null 2>&1; fx=$?
echo "  $(firefox --version 2>/dev/null): ran (exit $fx), acceptance from the server's log"
rm -rf "$d"
