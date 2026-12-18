#!/bin/sh
# Phase 0 rows 0.1, 0.2 and 0.8 on Linux, inside the lab container.
#
#   docker build -t koi-roster-lab:1 tools/certmesh-lab
#   docker run --rm --cap-add NET_ADMIN -v "$PWD/tools/certmesh-lab:/lab:ro" koi-roster-lab:1 sh /lab/web-limits.sh
#
# With -e KOI_EXPORT=/out and a volume at /out, it only generates the test
# PKI and the server script for the Windows trial kit (web-limits-windows.ps1)
# and exits. The exported keys are throwaway test keys.
#
# Every key is generated here for this run and discarded with the container.
# A client "accepts" a leaf when an HTTP request arrives over the TLS
# connection; the server logs it. A client that refuses aborts the handshake
# and never sends one. Names resolve through the container's own hosts file.
set -eu
work=$(mktemp -d)
cd "$work"
SUFFIX=home.internal

cat > ext.cnf <<EOF
[root]
basicConstraints=critical,CA:true
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
[suffix]
basicConstraints=critical,CA:true,pathlen:1
keyUsage=critical,keyCertSign,cRLSign
nameConstraints=critical,permitted;DNS:$SUFFIX,excluded;IP:0.0.0.0/0.0.0.0,excluded;IP:0:0:0:0:0:0:0:0/0:0:0:0:0:0:0:0
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
[machine_b]
basicConstraints=critical,CA:true,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
nameConstraints=critical,permitted;DNS:b.$SUFFIX,excluded;IP:0.0.0.0/0.0.0.0,excluded;IP:0:0:0:0:0:0:0:0/0:0:0:0:0:0:0:0
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
[leaf]
basicConstraints=critical,CA:false
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
EOF

ca() { # name subject extension issuer
  openssl req -new -newkey EC -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$1.key" -subj "/CN=$2" -out "$1.csr" 2>/dev/null
  if [ "$4" = self ]; then
    openssl x509 -req -in "$1.csr" -signkey "$1.key" -days 30 -extfile ext.cnf -extensions "$3" -out "$1.pem" 2>/dev/null
  else
    openssl x509 -req -in "$1.csr" -CA "$4.pem" -CAkey "$4.key" -CAcreateserial -days 30 -extfile ext.cnf -extensions "$3" -out "$1.pem" 2>/dev/null
  fi
}
leaf() { # name san issuer
  printf '[leaf]\nbasicConstraints=critical,CA:false\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=%s\n' "$2" > "$1.cnf"
  openssl req -new -newkey EC -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$1.key" -subj "/CN=Koi test leaf" -out "$1.csr" 2>/dev/null
  openssl x509 -req -in "$1.csr" -CA "$3.pem" -CAkey "$3.key" -CAcreateserial -days 7 -extfile "$1.cnf" -extensions leaf -out "$1.pem" 2>/dev/null
  cat "$1.pem" "$3.pem" suffix.pem > "$1.chain.pem"
}

ca root "Koi test web root" root self
ca suffix "Koi test suffix authority" suffix root
rm -f root.key # The installed root signs exactly one certificate.
ca machine_b "Koi test machine b" machine_b suffix
leaf right "DNS:b.$SUFFIX" machine_b
leaf outside "DNS:evil.example.com" machine_b
leaf other "DNS:c.$SUFFIX" machine_b
leaf address "IP:192.168.77.20" machine_b

# Row 0.8: an ML-DSA-65 chain, otherwise the same shape.
openssl req -x509 -newkey ML-DSA-65 -nodes -keyout pqroot.key -subj "/CN=Koi test ML-DSA root" -days 30 -addext "basicConstraints=critical,CA:true" -addext "keyUsage=critical,keyCertSign" -out pqroot.pem 2>/dev/null
printf '[leaf]\nbasicConstraints=critical,CA:false\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:pq.%s\n' "$SUFFIX" > pq.cnf
openssl req -new -newkey ML-DSA-65 -nodes -keyout pq.key -subj "/CN=Koi test ML-DSA leaf" -out pq.csr 2>/dev/null
openssl x509 -req -in pq.csr -CA pqroot.pem -CAkey pqroot.key -CAcreateserial -days 7 -extfile pq.cnf -extensions leaf -out pq.pem 2>/dev/null
cat pq.pem > pq.chain.pem

cat >> /etc/hosts <<EOF
127.0.0.1 b.$SUFFIX c.$SUFFIX evil.example.com pq.$SUFFIX
EOF
ip addr add 192.168.77.20/32 dev lo 2>/dev/null || true

cat > serve.py <<'EOF'
import http.server, ssl, sys, threading
log = open(sys.argv[1], "a", buffering=1)
def serve(port, chain, key):
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            log.write(f"GET {port}\n")
            self.send_response(200); self.send_header("Content-Type", "text/plain"); self.end_headers()
            self.wfile.write(b"koi-accepted\n")
        def log_message(self, *a): pass
    class S(http.server.ThreadingHTTPServer):
        def get_request(self):
            try:
                return super().get_request()
            except ssl.SSLError as e:
                log.write(f"ALERT {port} {e.reason}\n")
                raise
    httpd = S(("0.0.0.0", port), H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(chain, key)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
for spec in sys.argv[2:]:
    port, chain, key = spec.split(",")
    serve(int(port), chain, key)
threading.Event().wait()
EOF
if [ -n "${KOI_EXPORT:-}" ]; then
  leaf loopback "IP:127.0.0.1" machine_b  # the address case on a host with no lab network
  cp *.pem *.key serve.py "$KOI_EXPORT"/ && echo "exported the test PKI to $KOI_EXPORT"
  exit 0
fi
: > requests.log
python3 serve.py requests.log 8441,right.chain.pem,right.key 8442,outside.chain.pem,outside.key \
  8443,other.chain.pem,other.key 8444,address.chain.pem,address.key 8445,pq.chain.pem,pq.key \
  8446,right.chain.pem,right.key &
sleep 1

# Trust: NSS databases for Chromium and Firefox, a CA file for curl.
mkdir -p "$HOME/.pki/nssdb"
certutil -N -d "sql:$HOME/.pki/nssdb" --empty-password
certutil -A -d "sql:$HOME/.pki/nssdb" -n koi-root -t "C,," -i root.pem
certutil -A -d "sql:$HOME/.pki/nssdb" -n koi-pq-root -t "C,," -i pqroot.pem 2>/dev/null || echo "NSS refused to import the ML-DSA root" >> notes.txt
firefox-esr --headless --CreateProfile "koi $work/ff" >/dev/null 2>&1
certutil -N -d "sql:$work/ff" --empty-password 2>/dev/null || true
certutil -A -d "sql:$work/ff" -n koi-root -t "C,," -i root.pem
certutil -A -d "sql:$work/ff" -n koi-pq-root -t "C,," -i pqroot.pem 2>/dev/null || true
cat root.pem pqroot.pem > store.pem

try() { # client url port
  # The server holds requests.log open for appending: read only the
  # lines this attempt added and never rewrite the file.
  mark=$(wc -l < requests.log)
  case "$1" in
    chromium) timeout 30 chromium --headless=new --no-sandbox --disable-gpu --no-first-run --user-data-dir="$work/chrome" --dump-dom "$2" >/dev/null 2>&1 || true ;;
    firefox) timeout 40 firefox-esr --headless --profile "$work/ff" --screenshot "$work/shot.png" "$2" >/dev/null 2>&1 || true ;;
    curl) timeout 20 curl -s --cacert "${4:-store.pem}" -o /dev/null "$2" || true ;;
  esac
  sleep 1
  added=$(tail -n +$((mark + 1)) requests.log)
  alert=$(printf '%s\n' "$added" | grep "^ALERT $3 " | tail -1 | cut -d' ' -f3)
  if printf '%s\n' "$added" | grep -q "^GET $3\$"; then echo accepted; else echo "refused ${alert:-no-alert-logged}"; fi
}

echo "client,case,url,result"
for client in chromium firefox curl; do
  echo "$client,right name,b.$SUFFIX,$(try $client https://b.$SUFFIX:8441/ 8441)"
  echo "$client,outside the suffix,evil.example.com,$(try $client https://evil.example.com:8442/ 8442)"
  echo "$client,another machine,c.$SUFFIX,$(try $client https://c.$SUFFIX:8443/ 8443)"
  echo "$client,IP address,192.168.77.20,$(try $client https://192.168.77.20:8444/ 8444)"
  echo "$client,ML-DSA-65 chain (0.8),pq.$SUFFIX,$(try $client https://pq.$SUFFIX:8445/ 8445)"
done

# Row 0.2 control: the same chain on the same port, before any distrust.
for client in chromium firefox curl; do
  echo "$client,control before distrust (0.2),b.$SUFFIX,$(try $client https://b.$SUFFIX:8446/ 8446)"
done
# Row 0.2: distrust machine b's authority with what each store provides.
certutil -A -d "sql:$HOME/.pki/nssdb" -n koi-machine-b -t "p,p,p" -i machine_b.pem
certutil -A -d "sql:$work/ff" -n koi-machine-b -t "p,p,p" -i machine_b.pem
openssl x509 -in machine_b.pem -addreject serverAuth -trustout -out machine_b.rejected.pem 2>/dev/null
cat root.pem machine_b.rejected.pem > store-distrust.pem
for client in chromium firefox; do
  echo "$client,distrusted authority (0.2),b.$SUFFIX,$(try $client https://b.$SUFFIX:8446/ 8446)"
done
echo "curl,distrusted authority (0.2),b.$SUFFIX,$(try curl https://b.$SUFFIX:8446/ 8446 store-distrust.pem)"
cat notes.txt 2>/dev/null || true
echo "versions: $(chromium --version 2>/dev/null | head -1); $(firefox-esr --version 2>/dev/null); $(curl --version | head -1 | cut -d' ' -f1-5); $(openssl version)"
