# syntax=docker/dockerfile:1

# ---- Web GUI: React + TypeScript, built to static files ----
FROM node:22-bookworm-slim AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

# ---- Build stage: has the Rust toolchain, discarded after the build ----
FROM rust:1.100-bookworm AS build
WORKDIR /src
COPY . .
# The GUI is embedded into the binary at compile time.
COPY --from=web /web/dist web/dist
# Cache mounts keep downloaded crates and compiled dependencies between
# builds, so a code change only recompiles Confvault itself.
# Cargo decides what to rebuild by file times; a cached target/ can look
# newer than freshly copied sources, so mark the workspace's own sources as
# changed (dependencies stay cached).
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    find crates -type f -exec touch {} + \
    && cargo build --release --locked \
    && cp target/release/confvault /confvault

# ---- Runtime stage: the binary, plus git and an SSH client for Git export ----
# Debian 13: its OpenSSH negotiates the post-quantum mlkem768x25519 key
# exchange by default, so Git pushes over SSH are quantum-safe too.
FROM debian:trixie-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git openssh-client \
    && rm -rf /var/lib/apt/lists/* \
    # A named user: ssh refuses to run for a uid with no passwd entry.
    && groupadd --gid 65532 nonroot \
    && useradd --uid 65532 --gid 65532 --home-dir /data --no-create-home --shell /usr/sbin/nologin nonroot \
    && mkdir -p /data && chown 65532:65532 /data
COPY --from=build /confvault /usr/local/bin/confvault
USER 65532:65532
WORKDIR /data
ENTRYPOINT ["/usr/local/bin/confvault"]
CMD ["--help"]
