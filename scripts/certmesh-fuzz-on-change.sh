#!/usr/bin/env bash
# Fuzz the Certmesh readers whose code, format or limits changed (ADR-048
# plan, Gate 1). Each changed target runs for FUZZ_SECONDS (default 300)
# from its committed corpus in fuzz/corpus/<target>; inputs that reach new
# coverage are merged back into that corpus. A crash, a hang (one input
# over 10 s) or an allocation over the limit below fails the run.
#
# Usage:
#   scripts/certmesh-fuzz-on-change.sh <base-ref>
#       Fuzz each target whose paths differ from <base-ref>, counting
#       uncommitted and untracked files too.
#   scripts/certmesh-fuzz-on-change.sh --all
#       Fuzz every target.
#   scripts/certmesh-fuzz-on-change.sh --until-plateau 3600 --all
#       The release run: each target runs until it has gone that many
#       seconds with no input that reaches new coverage. Coverage is judged
#       per chunk of FUZZ_CHUNK_SECONDS (default 600), so a plateau is a run
#       of whole chunks.
#   scripts/certmesh-fuzz-on-change.sh --long --all
#       The Phase 10 run: --until-plateau 3600 with a cap of FUZZ_MAX_SECONDS
#       (default 14400) per target, FUZZ_JOBS targets at once (default 12).
#       Each target's libFuzzer output goes to FUZZ_LOG_DIR (a temporary
#       folder unless set), and one line per target reports its time,
#       edges (cov), features (ft), corpus size and peak RSS against the
#       limit. A target that reaches the cap before its plateau is reported
#       as "capped", which is not a pass.
#
# Linux runs the fuzzer directly, with $NIGHTLY and cargo-fuzz installed
# (CI does this). Any other system, or KOI_FUZZ_CONTAINER=1, runs it in a
# Linux container built from fuzz/Dockerfile, with its own target directory.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SECONDS_PER_TARGET="${FUZZ_SECONDS:-300}"
CHUNK="${FUZZ_CHUNK_SECONDS:-600}"
# Largest single allocation, and resident memory, a target may use. The
# biggest input any reader accepts is a 16 MiB proof.
MALLOC_LIMIT_MB=64
RSS_LIMIT_MB=2048
JOBS="${FUZZ_JOBS:-1}"
MAX_SECONDS="${FUZZ_MAX_SECONDS:-0}"
IMAGE="koi-certmesh-fuzz"
# The nightly the fuzzer is built with. fuzz/Dockerfile names the same one;
# a newer nightly once stopped the build, so it moves only on purpose.
# CI runs no fuzz (the owner's ruling, 2026-12-18): this script runs it, at
# boundaries.
NIGHTLY="${FUZZ_NIGHTLY:-nightly-2026-12-17}"

ALL_TARGETS=(document proof cosign container join_string messages web_root operation recovery web guests acme_eab)

# What each target reads. A change to any listed path, to the format page,
# or to the fuzz crate itself marks the target changed. document.rs holds the
# format's limits, and chain.rs the proof and memory limits.
SHARED=(
  docs/reference/certmesh-format.md
  crates/koi-certmesh/Cargo.toml
  crates/koi-certmesh/src/lib.rs
  crates/koi-certmesh/src/document.rs
  fuzz/Cargo.toml
  fuzz/Cargo.lock
  fuzz/Dockerfile
  fuzz/src/lib.rs
  scripts/certmesh-fuzz-on-change.sh
)
paths_for() {
  local src=crates/koi-certmesh/src
  case "$1" in
    document) echo "$src/document.rs" ;;
    proof) echo "$src/chain.rs $src/cosign.rs $src/request.rs" ;;
    cosign) echo "$src/cosign.rs" ;;
    container) echo "$src/container.rs" ;;
    join_string) echo "$src/join_string.rs $src/request.rs" ;;
    messages) echo "$src/messages.rs $src/chain.rs docs/reference/certmesh-links.md" ;;
    web_root) echo "$src/web_root.rs $src/chain.rs $src/web.rs $src/web/pki.rs" ;;
    operation) echo "$src/grants.rs" ;;
    recovery) echo "$src/recovery.rs $src/messages.rs $src/chain.rs $src/kept.rs" ;;
    web) echo "$src/web.rs $src/web/pki.rs $src/web/branch.rs $src/web_root.rs" ;;
    guests) echo "$src/web/guests.rs $src/web/pki.rs $src/web.rs" ;;
    acme_eab) echo "crates/koi-acme/src/jws.rs crates/koi-acme/src/router.rs" ;;
  esac
  echo "fuzz/fuzz_targets/$1.rs"
}

die() { echo "certmesh-fuzz: $*" >&2; exit 2; }

plateau=""
targets=()
base=""
direct=""
while [ $# -gt 0 ]; do
  case "$1" in
    --until-plateau) plateau="${2:?--until-plateau needs seconds}"; shift 2 ;;
    --all) targets=("${ALL_TARGETS[@]}"); shift ;;
    --targets) read -ra targets <<< "${2:?--targets needs a list}"; shift 2 ;;
    --direct) direct=1; shift ;;
    --long)
      plateau=3600
      JOBS="${FUZZ_JOBS:-12}"
      MAX_SECONDS="${FUZZ_MAX_SECONDS:-14400}"
      shift ;;
    -h|--help) sed -n '2,30p' "$0"; exit 0 ;;
    -*) die "unknown option $1" ;;
    *) base="$1"; shift ;;
  esac
done

if [ ${#targets[@]} -eq 0 ]; then
  [ -n "$base" ] || die "give a base ref, --all or --targets"
  cd "$ROOT"
  git rev-parse --verify --quiet "$base^{commit}" >/dev/null || die "unknown base ref $base"
  changed="$( {
    git diff --name-only "$(git merge-base "$base" HEAD)"
    git ls-files --others --exclude-standard
  } | sort -u)"
  is_changed() { grep -qxF "$1" <<< "$changed"; }
  any_shared=""
  for p in "${SHARED[@]}"; do is_changed "$p" && any_shared=1; done
  for t in "${ALL_TARGETS[@]}"; do
    hit="$any_shared"
    for p in $(paths_for "$t"); do is_changed "$p" && hit=1; done
    [ -n "$hit" ] && targets+=("$t")
  done
  if [ ${#targets[@]} -eq 0 ]; then
    echo "certmesh-fuzz: no reader, format or limit changed since $base; nothing to fuzz."
    exit 0
  fi
fi
echo "certmesh-fuzz: targets: ${targets[*]}"

# ------------------------------------------------------------ container

if [ -z "$direct" ] && { [ "$(uname -s)" != "Linux" ] || [ "${KOI_FUZZ_CONTAINER:-}" = "1" ]; }; then
  command -v docker >/dev/null || die "not Linux and no docker: the fuzzer runs only on Linux"
  docker build -q --build-arg NIGHTLY="$NIGHTLY" -f "$ROOT/fuzz/Dockerfile" -t "$IMAGE" "$ROOT/fuzz" >/dev/null
  # A Windows path for docker, and no path rewriting by Git Bash.
  host_root="$(cd "$ROOT" && { pwd -W 2>/dev/null || pwd; })"
  args=(--targets "${targets[*]}")
  [ -n "$plateau" ] && args=(--until-plateau "$plateau" "${args[@]}")
  logs=()
  if [ -n "${FUZZ_LOG_DIR:-}" ]; then
    mkdir -p "$FUZZ_LOG_DIR"
    logs=(-v "$(cd "$FUZZ_LOG_DIR" && { pwd -W 2>/dev/null || pwd; }):/fuzz-logs" -e FUZZ_LOG_DIR=/fuzz-logs)
  fi
  # The repository is mounted so the corpus merges back; builds and the
  # cargo cache live in volumes of their own, apart from any host build.
  MSYS_NO_PATHCONV=1 exec docker run --rm \
    -v "$host_root:/koi" \
    "${logs[@]}" \
    -e FUZZ_JOBS="$JOBS" \
    -e FUZZ_NIGHTLY="$NIGHTLY" \
    -e FUZZ_MAX_SECONDS="$MAX_SECONDS" \
    -v koi-certmesh-fuzz-target:/fuzz-target \
    -v koi-certmesh-fuzz-cargo:/usr/local/cargo/registry \
    -e CARGO_TARGET_DIR=/fuzz-target \
    -e FUZZ_SECONDS="$SECONDS_PER_TARGET" \
    -e FUZZ_CHUNK_SECONDS="$CHUNK" \
    -w /koi "$IMAGE" \
    bash scripts/certmesh-fuzz-on-change.sh --direct "${args[@]}"
fi

# ------------------------------------------------------------ direct (Linux)

[ "$(uname -s)" = "Linux" ] || die "the fuzzer runs only on Linux"
cd "$ROOT"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

fuzz() {
  # fuzz <target> <seconds> <new-corpus-dir>: libFuzzer writes new inputs to
  # the first directory and reads the committed corpus as well.
  cargo +"$NIGHTLY" fuzz run --fuzz-dir fuzz "$1" "$3" "fuzz/corpus/$1" -- \
    -max_total_time="$2" -timeout=10 \
    -malloc_limit_mb="$MALLOC_LIMIT_MB" -rss_limit_mb="$RSS_LIMIT_MB" \
    -print_final_stats=1
}

merge() {
  # merge <target> <new-corpus-dir>: keeps only inputs that add coverage.
  cargo +"$NIGHTLY" fuzz run --fuzz-dir fuzz "$1" "fuzz/corpus/$1" "$2" -- \
    -merge=1 -timeout=10 -malloc_limit_mb="$MALLOC_LIMIT_MB" -rss_limit_mb="$RSS_LIMIT_MB" \
    >/dev/null 2>&1
}

count() { find "fuzz/corpus/$1" -type f | wc -l; }

logdir="${FUZZ_LOG_DIR:-$work/logs}"
mkdir -p "$logdir"
rm -f "$logdir/STOP"

# stats <log>: the last coverage line's edges, features and corpus, and the
# chunk's peak RSS, from libFuzzer's output.
stats() {
  local line
  line="$(grep -E '^#[0-9]+.*cov: ' "$1" | tail -n 1)"
  echo "$(sed -nE 's/.*cov: ([0-9]+).*/\1/p' <<< "$line") \
$(sed -nE 's/.*ft: ([0-9]+).*/\1/p' <<< "$line") \
$(sed -nE 's/.*corp: ([0-9]+).*/\1/p' <<< "$line") \
$(sed -nE 's/^stat::peak_rss_mb: *([0-9]+).*/\1/p' "$1" | tail -n 1)"
}

# run_plateau <target>: chunks until a plateau or the cap; the result line
# goes to <logdir>/<target>.result.
run_plateau() {
  local t="$1" quiet=0 total=0 peak=0 before after new chunk_log cov ft corp rss status=plateau
  local log="$logdir/$t.log"
  : > "$log"
  while [ "$quiet" -lt "$plateau" ]; do
    # A finding in any target stops the others.
    if [ -e "$logdir/STOP" ]; then
      status=stopped
      break
    fi
    if [ "$MAX_SECONDS" -gt 0 ] && [ "$total" -ge "$MAX_SECONDS" ]; then
      status=capped
      break
    fi
    new="$work/$t-$total"
    chunk_log="$logdir/$t.chunk-$total.log"
    mkdir -p "$new"
    before="$(count "$t")"
    if ! fuzz "$t" "$CHUNK" "$new" > "$chunk_log" 2>&1; then
      status=FAILED
      touch "$logdir/STOP"
      cat "$chunk_log" >> "$log"
      tail -n 40 "$chunk_log" >&2
      break
    fi
    read -r cov ft corp rss <<< "$(stats "$chunk_log")"
    [ -n "$rss" ] && [ "$rss" -gt "$peak" ] && peak="$rss"
    rm -f "$chunk_log"
    merge "$t" "$new"
    rm -rf "$new"
    after="$(count "$t")"
    total=$((total + CHUNK))
    if [ "$after" -gt "$before" ]; then quiet=0; else quiet=$((quiet + CHUNK)); fi
    echo "certmesh-fuzz: $t ${total}s, cov $cov ft $ft, corpus $before -> $after, peak ${rss}MB, ${quiet}s without new coverage" | tee -a "$log"
  done
  echo "$t $status ${total}s cov=${cov:-?} ft=${ft:-?} corpus=$(count "$t") peak_rss=${peak}MB/${RSS_LIMIT_MB}MB" > "$logdir/$t.result"
  [ "$status" != FAILED ]
}

failed=()
for t in "${targets[@]}"; do
  mkdir -p "fuzz/corpus/$t"
  cargo +"$NIGHTLY" fuzz build --fuzz-dir fuzz "$t"
done
if [ -n "$plateau" ] && [ "$JOBS" -gt 1 ]; then
  # Parallel: at most JOBS targets at once.
  running=0
  for t in "${targets[@]}"; do
    if [ "$running" -ge "$JOBS" ]; then wait -n || true; running=$((running - 1)); fi
    run_plateau "$t" &
    running=$((running + 1))
  done
  wait || true
  for t in "${targets[@]}"; do
    cat "$logdir/$t.result"
    grep -q " FAILED " "$logdir/$t.result" && failed+=("$t")
  done
  echo "certmesh-fuzz: libFuzzer output of a failed target: $logdir/<target>.log"
else
for t in "${targets[@]}"; do
  if [ -z "$plateau" ]; then
    new="$work/$t"
    mkdir -p "$new"
    before="$(count "$t")"
    if ! fuzz "$t" "$SECONDS_PER_TARGET" "$new"; then
      failed+=("$t")
      continue
    fi
    merge "$t" "$new"
    echo "certmesh-fuzz: $t ran ${SECONDS_PER_TARGET}s; corpus $before -> $(count "$t")"
  else
    run_plateau "$t" || failed+=("$t")
    cat "$logdir/$t.result"
  fi
done
fi

if [ ${#failed[@]} -gt 0 ]; then
  echo "certmesh-fuzz: FAILED: ${failed[*]}. The input is under fuzz/artifacts/<target>/." >&2
  exit 1
fi
echo "certmesh-fuzz: OK: ${targets[*]}"
