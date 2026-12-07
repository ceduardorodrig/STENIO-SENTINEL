# syntax=docker/dockerfile:1
# ── Stage 1: Build Binary in Rust 2024 ──────────────────────────────────────
FROM rust:latest AS builder

WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Dependency layer, first on purpose: the whole crate graph is compiled once
# against an empty `main`, so a PR that touches only `src/` reuses this layer
# instead of recompiling all 305 crates. Only Cargo.toml/Cargo.lock invalidates it.
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src \
    && printf 'fn main() {}\n' > src/main.rs \
    && cargo build --profile dist \
    && rm -rf src

COPY src ./src
COPY backlog-queues.toml ./
COPY templates ./templates

# A COPY keeps the mtime of the build context, which is older than the dummy
# build above; cargo compares mtimes, so without this the empty binary would
# still look fresh and be shipped. Touching forces the real compile.
RUN find src -type f -exec touch {} +

# Same artefact a tagged release publishes: `dist` carries the old release flags
# (thin LTO, one codegen unit) and strips in the profile, so no `strip` step.
RUN cargo build --profile dist

# ── Stage 2: Minimal Production Runtime ─────────────────────────────────────
FROM debian:trixie-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy stripped native binary
COPY --from=builder /app/target/dist/stenio /usr/local/bin/stenio

# The server only reads the mounted tree: no root.
USER 1000:1000

# Expose default MCP SSE Server port
EXPOSE 9099

# Native Healthcheck against Stenio's /health route
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD curl -f http://127.0.0.1:9099/health || exit 1

ENTRYPOINT ["stenio"]
CMD ["--mcp-sse", "--mcp-host", "0.0.0.0", "--mcp-port", "9099"]
