# Multi-platform OCI image for kfik
# Supports: linux/amd64, linux/arm64, darwin/arm64
#
# Usage:
#   docker buildx build --platform linux/amd64,linux/arm64,darwin/arm64 \
#     -t ghcr.io/kense-labs/kfik:latest -f deploy/Dockerfile --push .
#
# Note: darwin/arm64 is a macOS binary for Docker Desktop on Apple Silicon.
#       For native macOS, use Homebrew: brew install kense-labs/tap/kfik

# ── Linux: Alpine-based minimal image ────────────────────────────────────────────
FROM alpine:3 AS base
RUN apk add --no-cache ca-certificates tzdata && \
    addgroup -S -g 10001 gateway && adduser -S -u 10001 gateway -G gateway && \
    mkdir -p /var/lib/kfik /var/lib/kfik-control && \
    chown gateway:gateway /var/lib/kfik /var/lib/kfik-control

# ── Linux amd64 ────────────────────────────────────────────────────────────────
FROM base AS linux-amd64
COPY dist/kfik /usr/local/bin/kfik
USER gateway
ENTRYPOINT ["kfik"]

# ── Linux arm64 ────────────────────────────────────────────────────────────────
FROM base AS linux-arm64
COPY dist/kfik /usr/local/bin/kfik
USER gateway
ENTRYPOINT ["kfik"]

# ── macOS arm64 (Apple Silicon) ───────────────────────────────────────────────
# Packaged as standalone binary for Docker Desktop on Apple Silicon
FROM scratch AS darwin-arm64
COPY dist/kfik /kfik
ENTRYPOINT ["/kfik"]
