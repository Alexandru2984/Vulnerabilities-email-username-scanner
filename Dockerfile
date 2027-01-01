# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e

# Pin reviewed manifests so a mutable registry tag cannot silently change a
# production rebuild. Dependency and base-image updates remain explicit commits.
FROM rust:1.101.0-slim@sha256:80ef3a39857119e38e07dec5b547e64e0834a0454a94786fd3b4addf82d18f97 AS builder

WORKDIR /usr/src/recon-agent

# Install trust roots for dependency downloads.
RUN DEBIAN_FRONTEND=noninteractive apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates && \
    rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY migrations ./migrations

# Git-restored sources can be older than artifacts in the shared Cargo cache.
# Rebuild the application crate while retaining compiled dependencies.
RUN --mount=type=cache,id=recon-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=recon-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=recon-cargo-target,target=/usr/src/recon-agent/target,sharing=locked \
    cargo clean --release --package antigravity_loose && \
    cargo build --locked --release && \
    install -m 0755 target/release/antigravity_loose /tmp/recon-agent

# Use a signed shell-free runtime with the fixed glibc. The image includes
# libgcc, CA certificates and its scanned package metadata; use one coherent
# runtime library set rather than mixing packages from different distributions.
FROM cgr.dev/chainguard/glibc-dynamic:latest@sha256:8d154854285799e1f29d173513103a977f92d5445dd67477cda6d81c63f6042d

WORKDIR /app

COPY --from=builder --chown=65532:65532 /tmp/recon-agent /app/recon-agent
COPY --chown=65532:65532 frontend /app/frontend
COPY --from=builder --chown=65532:65532 /usr/src/recon-agent/migrations /app/migrations
USER 65532:65532

# Environment variables should be injected at runtime via docker-compose or orchestrator.
# DO NOT bake credentials into the image.
ENV PORT=8088
ENV HOST=0.0.0.0

EXPOSE 8088

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["/app/recon-agent", "--healthcheck"]

CMD ["/app/recon-agent"]
