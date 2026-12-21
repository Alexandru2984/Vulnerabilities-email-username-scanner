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

# Source Rust's unwind library and its package metadata from the matching
# distroless release, without importing C++ or OpenSSL runtime dependencies.
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd AS runtime-libs

# Reqwest uses Rustls and SQLx has TLS disabled for the private database network.
# Keep glibc and CA certificates, without unused OpenSSL, zlib, or zstd libraries.
FROM gcr.io/distroless/base-nossl-debian13:nonroot@sha256:a6d287ece9070d33e24682f426e24c95f3ee30ca5a5ffc0826d6be87aba0441b

COPY --from=runtime-libs /usr/lib/*-linux-gnu/libgcc_s.so.1 /usr/lib/
COPY --from=runtime-libs /var/lib/dpkg/status.d/libgcc-s1 /var/lib/dpkg/status.d/libgcc-s1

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
