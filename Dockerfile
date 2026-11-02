# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e

# Pin reviewed manifests so a mutable registry tag cannot silently change a
# production rebuild. Dependency and base-image updates remain explicit commits.
FROM rust:1.91.0-slim@sha256:d9ba8014603166915f7e0fcaa9af09df2a1fc30547e75a72c1d34165139f036a AS builder

WORKDIR /usr/src/recon-agent

# Install pkg-config and openssl (required for reqwest and sqlx)
RUN DEBIAN_FRONTEND=noninteractive apt-get update && \
    apt-get install -y --no-install-recommends pkg-config libssl-dev ca-certificates && \
    rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY migrations ./migrations

RUN --mount=type=cache,id=recon-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=recon-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=recon-cargo-target,target=/usr/src/recon-agent/target,sharing=locked \
    cargo build --locked --release && \
    install -m 0755 target/release/antigravity_loose /tmp/recon-agent

# Runtime Stage
FROM debian:trixie-slim@sha256:f6b08b09a05725f9431502d3b5714f5c4576e82c1a84fa1debe0c24a7e0c3ec4

WORKDIR /app

RUN DEBIAN_FRONTEND=noninteractive apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates curl && \
    rm -rf /var/lib/apt/lists/* && \
    useradd --uid 10001 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin appuser

COPY --from=builder --chown=10001:10001 /tmp/recon-agent /app/recon-agent
COPY --chown=10001:10001 frontend /app/frontend
COPY --from=builder --chown=10001:10001 /usr/src/recon-agent/migrations /app/migrations
USER appuser

# Environment variables should be injected at runtime via docker-compose or orchestrator.
# DO NOT bake credentials into the image.
ENV PORT=8088
ENV HOST=0.0.0.0

EXPOSE 8088

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl --fail --silent --show-error --max-time 3 "http://127.0.0.1:${PORT}/api/ready" || exit 1

CMD ["./recon-agent"]
