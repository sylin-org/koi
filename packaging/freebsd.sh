#!/usr/bin/env bash
# Source from the build shell. Requires clang, lld, cmake and the Rust FreeBSD target.
set -euo pipefail
release=15.1-RELEASE
sha=3768988b151c20f965679062b065c63a977d6bbb9f47fd83695ec2c40790c18f
work=$(mktemp -d)
base=${FREEBSD_BASE:-$work/base.txz}
if [[ ! -f "$base" ]]; then
  for url in "https://download.freebsd.org/releases/amd64/$release" \
             "https://archive.freebsd.org/old-releases/amd64/$release"; do
    if curl -fsSL --retry 2 --max-time 240 "$url/base.txz" -o "$work/download" &&
       echo "$sha  $work/download" | sha256sum -c -; then
      mv "$work/download" "$base"
      break
    fi
  done
fi
echo "$sha  $base" | sha256sum -c -
mkdir "$work/sysroot"
tar --warning=no-unknown-keyword -xJf "$base" -C "$work/sysroot" ./lib ./usr/lib ./usr/include
cat > "$work/cc" <<EOF
#!/bin/sh
exec clang --target=x86_64-unknown-freebsd15 --sysroot="$work/sysroot" -fuse-ld=lld -Wno-unused-command-line-argument "\$@"
EOF
chmod +x "$work/cc"
export CC_x86_64_unknown_freebsd="$work/cc"
export CARGO_TARGET_X86_64_UNKNOWN_FREEBSD_LINKER="$work/cc"
export CMAKE_C_COMPILER="$work/cc" CMAKE_ASM_COMPILER="$work/cc"
export CMAKE_SYSTEM_NAME=FreeBSD
