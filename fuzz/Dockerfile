# Linux fuzzing for the Certmesh readers, used by
# scripts/certmesh-fuzz-on-change.sh on systems other than Linux. Build
# context: this folder.
#   docker build -f fuzz/Dockerfile -t koi-certmesh-fuzz fuzz
FROM rust:slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    clang cmake make git ca-certificates && rm -rf /var/lib/apt/lists/*
RUN rustup toolchain install nightly --profile minimal && cargo +nightly install cargo-fuzz --locked
WORKDIR /koi
