FROM debian:trixie
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    openssl ca-certificates curl chromium firefox-esr libnss3-tools python3 dnsutils tcpdump iproute2 gnutls-bin \
    && rm -rf /var/lib/apt/lists/*
