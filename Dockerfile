# Cortex — dynamic memory layer over MCP.
#
# The image bundles the same `cortex` CLI used on bare metal, so there is one
# code path everywhere. Provide a config and data directory at runtime:
#
#   docker build -t cortex .
#   docker run --rm -it \
#     -v "$PWD/data:/data/data" \
#     -v "$PWD/cortex.yaml:/data/cortex.yaml:ro" \
#     cortex check
#
# The default command serves whatever transport cortex.yaml selects. For the
# usual headless HTTP deployment, publish 8765 behind a TLS-terminating proxy
# (docs/http-exposure.md). For a local stdio MCP client, run with `-i` and no
# TTY (see the `stdio` profile in docker-compose.yml).

# Build stage: the release binary from the Rust crate in rust/. Dependabot's
# docker ecosystem keeps both base images current; pin digests here as it
# proposes them.
FROM rust:1.97-slim-bookworm AS build

WORKDIR /src
# Fetch dependencies first so this layer caches across source-only changes.
COPY rust/Cargo.toml rust/Cargo.lock ./
RUN mkdir src && echo 'fn main() {}' > src/main.rs && touch src/lib.rs \
    && cargo fetch --locked \
    && rm -rf src
COPY rust/src ./src
RUN cargo build --release --locked --offline \
    && install -m 0755 target/release/cortex /usr/local/bin/cortex

FROM debian:bookworm-slim AS base

# git is required for the audit layer; curl drives the container healthcheck;
# ca-certificates lets LLM/embedding providers and ldaps:// verify TLS.
RUN apt-get update \
    && apt-get install -y --no-install-recommends git curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=build /usr/local/bin/cortex /usr/local/bin/cortex

# Non-root runtime user owning the data dir.
RUN useradd --system --create-home --home-dir /data cortex \
    && mkdir -p /data/data/vaults /data/data/indexes /data/data/archive \
    && chown -R cortex:cortex /data
USER cortex
WORKDIR /data

ENV CORTEX_CONFIG=/data/cortex.yaml \
    GIT_AUTHOR_NAME=cortex \
    GIT_COMMITTER_NAME=cortex

EXPOSE 8765

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD curl -fsS -o /dev/null --max-time 3 http://127.0.0.1:8765/healthz || exit 1

LABEL org.opencontainers.image.title="Cortex" \
      org.opencontainers.image.description="A governed Obsidian-vault memory layer for AI agents, served over MCP." \
      org.opencontainers.image.source="https://github.com/pixlflip/cortex" \
      org.opencontainers.image.licenses="Apache-2.0"

ENTRYPOINT ["cortex"]
CMD ["serve"]
