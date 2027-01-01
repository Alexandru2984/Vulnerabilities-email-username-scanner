# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e

# Pin reviewed manifests so a mutable registry tag cannot silently change a
# production rebuild. Dependency and base-image updates remain explicit commits.
FROM rust:1.100.0-slim@sha256:24516ae4487ab804e3db145c93f7240e58e225587ab9b7c62ea31a218727bf67 AS builder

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
FROM cgr.dev/chainguard/glibc-dynamic:latest@sha256:3371bb1e032be3728ed6c2d511e1304224e1ab491698b9fb931300801fa84e72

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
