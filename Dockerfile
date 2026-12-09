# syntax=docker/dockerfile:1
# ── Stage 0: Shared Production Runtime Base ─────────────────────────────────
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS runtime-base

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# The server only reads the mounted tree: no root.
USER 1000:1000

# Expose default MCP SSE Server port
EXPOSE 9099

# Native Healthcheck against Stenio's /health route
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD curl -f http://127.0.0.1:9099/health || exit 1

ENTRYPOINT ["stenio"]
CMD ["--mcp-sse", "--mcp-host", "0.0.0.0", "--mcp-port", "9099"]

# ── Stage 1a: CI Prebuilt Runtime (no cargo compilation) ────────────────────
FROM runtime-base AS runtime-prebuilt
COPY --from=prebuilt --chmod=0755 stenio /usr/local/bin/stenio

# ── Stage 1b: Build Binary in Rust 2024 (local `docker build` fallback) ───────
FROM rust:1.97-bookworm@sha256:0e2bcaef56d041a486784e54104a81aebe0da44bd03019bd70bc0401e42e4a97 AS builder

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
COPY rules.toml ./
COPY templates ./templates

# A COPY keeps the mtime of the build context, which is older than the dummy
# build above; cargo compares mtimes, so without this the empty binary would
# still look fresh and be shipped. Touching forces the real compile.
RUN find src -type f -exec touch {} +

# Same artefact a tagged release publishes: `dist` carries the old release flags
# (thin LTO, one codegen unit) and strips in the profile, so no `strip` step.
RUN cargo build --profile dist

# ── Stage 2: Minimal Production Runtime (built from source) ─────────────────
FROM runtime-base AS runtime

# Copy stripped native binary
COPY --from=builder --chmod=0755 /app/target/dist/stenio /usr/local/bin/stenio
