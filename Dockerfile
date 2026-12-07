# syntax=docker/dockerfile:1
# ── Stage 1: Build Binary in Rust 2024 ──────────────────────────────────────
FROM rust:1.97-bookworm@sha256:0e2bcaef56d041a486784e54104a81aebe0da44bd03019bd70bc0401e42e4a97 AS builder

WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config \
    libssl-dev \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY backlog-queues.toml ./
COPY templates ./templates

# Build optimized release binary with stripped debug symbols
RUN cargo build --release && strip target/release/stenio

# ── Stage 2: Minimal Production Runtime ─────────────────────────────────────
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy stripped native binary
COPY --from=builder /app/target/release/stenio /usr/local/bin/stenio

# The server only reads the mounted tree: no root.
USER 1000:1000

# Expose default MCP SSE Server port
EXPOSE 9099

# Native Healthcheck against Stenio's /health route
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD curl -f http://127.0.0.1:9099/health || exit 1

ENTRYPOINT ["stenio"]
CMD ["--mcp-sse", "--mcp-host", "0.0.0.0", "--mcp-port", "9099"]
