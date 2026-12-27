# kfik OCI runtime image
#
# Multi-stage build that accepts a pre-built musl binary.
# Build context must contain the compiled Linux executable.
#
# Build example:
#   docker build -f Dockerfile \
#     --build-arg BINARY_NAME=kfik \
#     -t kfik:latest .

# ── Stage 1: Runtime ─────────────────────────────────────────────────────────
ARG ALPINE_BASE=alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
FROM ${ALPINE_BASE}

ARG BINARY_NAME=kfik
ENV BINARY_NAME=${BINARY_NAME}

# Install CA certificates for HTTPS and set timezone data
RUN apk upgrade --no-cache && apk add --no-cache ca-certificates tzdata && \
    addgroup -S -g 10001 gateway && adduser -S -u 10001 gateway -G gateway && \
    mkdir -p /var/lib/kfik /var/lib/kfik-control && \
    chown gateway:gateway /var/lib/kfik /var/lib/kfik-control

WORKDIR /

# Copy the pre-built binary
COPY --chmod=755 ${BINARY_NAME} /usr/local/bin/kfik

# Switch to non-root user
USER gateway

# Health check
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD wget -qO- http://localhost:8080/healthz || exit 1

EXPOSE 80 443 8080

ENTRYPOINT ["kfik"]
