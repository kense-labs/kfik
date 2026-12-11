# Linux OCI image for kfik.
# Supply dist/kfik built for the requested Linux architecture.
#
#   docker buildx build --platform linux/amd64 -t kfik:local -f deploy/Dockerfile .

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
