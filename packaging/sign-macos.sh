#!/bin/bash
set -euo pipefail
if [[ -z "${P12_BASE64:-}${P12_PASSWORD:-}${DEVELOPER_ID:-}${API_KEY_BASE64:-}${API_ISSUER:-}${API_KEY_ID:-}" ]]; then
  echo 'No Developer ID configured. Building without Developer ID or notarization.'
  exit 0
fi
: "${P12_BASE64:?}" "${P12_PASSWORD:?}" "${DEVELOPER_ID:?}" "${API_KEY_BASE64:?}" "${API_ISSUER:?}" "${API_KEY_ID:?}"
umask 077
stage=$(mktemp -d "$RUNNER_TEMP/koi.XXXXXXXX")
keychain="$stage/signing.keychain-db"
cleanup() {
  security delete-keychain "$keychain" || true
  rm -f "$stage/cert.p12" "$stage/key.p8" "$stage/tools.zip"
  rmdir "$stage" || true
}
trap cleanup EXIT
printf %s "$P12_BASE64" | base64 -D > "$stage/cert.p12"
printf %s "$API_KEY_BASE64" | base64 -D > "$stage/key.p8"
password=$(openssl rand -hex 32)
security create-keychain -p "$password" "$keychain"
security unlock-keychain -p "$password" "$keychain"
security import "$stage/cert.p12" -k "$keychain" -P "$P12_PASSWORD" -T /usr/bin/codesign
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$password" "$keychain"
cd "target/$TARGET/release"
for bin in koi koi-k8s; do
  codesign --force --timestamp --options runtime --keychain "$keychain" --sign "$DEVELOPER_ID" "$bin"
  codesign --verify --strict "$bin"
done
zip -q "$stage/tools.zip" koi koi-k8s
xcrun notarytool submit "$stage/tools.zip" --key "$stage/key.p8" --issuer "$API_ISSUER" --key-id "$API_KEY_ID" --wait --output-format json |
  python3 -c 'import json,sys; r=json.load(sys.stdin); print(r["id"],r["status"]); sys.exit(r["status"]!="Accepted")'
