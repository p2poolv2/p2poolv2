# syntax=docker/dockerfile:1.20
FROM alpine:latest AS base

FROM base AS builder

# Install build dependencies
RUN apk add --no-cache \
    boost-dev \
    build-base \
    cmake \
    linux-headers \
    openssl-dev \
    libevent-dev \
    zeromq-dev \
    sqlite-dev \
    git \
    curl \
    python3 \
    capnproto \
    capnproto-dev

# Bitcoin Core source to build. Defaults to the latest release, which
# supports signet and testnet4. Testnet5 needs an unreleased build:
# override both at build time, e.g. with the branch from PR#35861 on core:
#   BITCOIN_REPO=https://github.com/fjahr/bitcoin.git
#   BITCOIN_REF=2026-07-t5-draft
ARG BITCOIN_REPO=https://github.com/bitcoin/bitcoin.git
# Keep in sync with the image tag default in docker-compose.yml.
ARG BITCOIN_REF=v30.2
ADD --keep-git-dir=true ${BITCOIN_REPO}#${BITCOIN_REF} /bitcoin

# Build Bitcoin Core
WORKDIR /bitcoin
RUN cmake -B build \
    -DWITH_MINIUPNPC=OFF \
    -DBUILD_GUI=OFF \
    -DBUILD_TESTS=OFF \
    -DBUILD_BENCH=OFF \
    -DENABLE_WALLET=ON \
    -DBUILD_FUZZ_BINARY=OFF \
    -DENABLE_IPC=ON \
    -DWITH_ZMQ=ON \
    -DBUILD_CLI=ON \
    -DBUILD_UTIL=ON \
    -DCMAKE_BUILD_TYPE=RelWithDebInfo
RUN cmake --build build -j$(nproc)

FROM base AS runtime

COPY --from=builder /bitcoin/build/bin/bitcoin* /usr/local/bin/
COPY --from=builder /bitcoin/contrib/signet/miner /usr/local/bin/signet-miner
COPY --from=builder /bitcoin/test/functional/test_framework /usr/local/lib/python3/test_framework

# Install runtime dependencies
RUN apk add --no-cache \
    boost-system \
    boost-filesystem \
    boost-thread \
    libevent \
    libzmq \
    libstdc++ \
    sqlite-libs \
    python3 \
    capnproto

# Create bitcoin user
RUN adduser -S bitcoin
RUN addgroup -S bitcoin

# Create data directory
RUN mkdir /data
RUN chown bitcoin:bitcoin /data

USER bitcoin
VOLUME ["/data"]

# Ports for signet
EXPOSE 38332 38333

# Ports for testnet4
EXPOSE 48332 48333

# Ports for testnet5
EXPOSE 18352 18353

COPY signet/bitcoin-signet.conf /etc/bitcoin/
COPY testnet4/bitcoin-testnet4.conf /etc/bitcoin/
COPY testnet5/bitcoin-testnet5.conf /etc/bitcoin/
COPY bcli /usr/local/bin/
COPY bootstrap.sh /usr/local/bin/

HEALTHCHECK --interval=10s --timeout=5s --start-period=600s --retries=3 \
    CMD ["ash", "-c", "HEIGHT=$(bitcoin-cli -datadir=/data/ -conf=/etc/bitcoin/bitcoin-${NETWORK:-signet}.conf getblockcount 2>/dev/null) && [ \"$HEIGHT\" -ge 32 ]"]

ENTRYPOINT ["bitcoind"]
