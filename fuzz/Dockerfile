# Linux fuzzing for the Certmesh readers, used by
# scripts/certmesh-fuzz-on-change.sh on systems other than Linux. Build
# context: this folder.
#   docker build -f fuzz/Dockerfile -t koi-certmesh-fuzz fuzz
FROM rust:slim
# The nightly scripts/certmesh-fuzz-on-change.sh names, which passes it.
ARG NIGHTLY=nightly-2026-12-17
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    clang cmake make git ca-certificates && rm -rf /var/lib/apt/lists/*
RUN rustup toolchain install "$NIGHTLY" --profile minimal && cargo +"$NIGHTLY" install cargo-fuzz --locked
WORKDIR /koi
