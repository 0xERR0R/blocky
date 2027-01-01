# syntax=docker/dockerfile:1

ARG BINARY_STAGE=build

# ----------- stage: build
# Pin the build stage to the native build platform and cross-compile to the
# target platform. The build is CGO-free and the final stage is `scratch`, so
# nothing ever runs in the target arch at build time - this avoids compiling the
# Go toolchain under slow QEMU emulation for the arm targets.
FROM --platform=$BUILDPLATFORM golang:alpine AS build
RUN apk add --no-cache make coreutils libcap

# Arguments needed for dependency download
ARG GOPROXY=""
ARG OPTS=""

# setup go environment
ENV GO_SKIP_GENERATE=1\
  GO_BUILD_FLAGS="-tags static -v ${OPTS}" \
  CGO_ENABLED=0 \
  BIN_OUT_DIR="/bin" \
  GOPROXY=$GOPROXY

# Copy dependency files first for better caching
COPY go.mod go.sum ./

# Download dependencies (cached layer unless go.mod/go.sum change)
RUN go mod download

# Copy source code after dependencies are cached
COPY . .

# Arguments needed for build step only
ARG VERSION
ARG BUILD_TIME

# Target platform args populated automatically by BuildKit; cross-compile to them
ARG TARGETOS
ARG TARGETARCH
ARG TARGETVARIANT

RUN GOOS=${TARGETOS} GOARCH=${TARGETARCH} GOARM=${TARGETVARIANT#v} make build

# CI can supply a native Linux binary compiled with the runner's Go cache.
FROM --platform=$BUILDPLATFORM alpine AS prebuilt
RUN apk add --no-cache libcap
COPY blocky /bin/blocky

# Apply identical permissions to both binaries, before copying into scratch.
FROM ${BINARY_STAGE} AS package
RUN chown 100 /bin/blocky && setcap 'cap_net_bind_service=+p' /bin/blocky

# Empty dir, copied into the final stage to seed writable mount points. Docker
# propagates the ownership of an existing image directory to a fresh named
# volume mounted over it, so pre-creating these makes `-v blocky_cache:/app/cache`
# writable by the unprivileged container user without any host-side setup.
RUN mkdir -p /seed-dir

# ----------- stage: final
FROM scratch

ARG VERSION
ARG BUILD_TIME
ARG DOC_PATH

LABEL org.opencontainers.image.title="blocky" \
  org.opencontainers.image.vendor="0xERR0R" \
  org.opencontainers.image.licenses="Apache-2.0" \
  org.opencontainers.image.version="${VERSION}" \
  org.opencontainers.image.created="${BUILD_TIME}" \
  org.opencontainers.image.description="Fast and lightweight DNS proxy as ad-blocker for local network with many features" \
  org.opencontainers.image.url="https://github.com/0xERR0R/blocky#readme" \
  org.opencontainers.image.source="https://github.com/0xERR0R/blocky" \
  org.opencontainers.image.documentation="https://0xerr0r.github.io/blocky/${DOC_PATH}/"



COPY <<'EOF' /etc/passwd
blocky:x:100:0:Blocky:/app:/sbin/nologin
EOF
COPY <<'EOF' /etc/group
blocky:x:100:
EOF

USER 100
WORKDIR /app

COPY --from=package /bin/blocky /app/blocky

# Writable mount points owned by the container user (see comment in package stage).
COPY --from=package --chown=100:100 /seed-dir /app/cache
COPY --from=package --chown=100:100 /seed-dir /logs

ENV BLOCKY_CONFIG_FILE=/app/config.yml

# Number of consecutive failed healthchecks after which blocky exits, so that the
# restart policy starts it again. Disabled if less than 1.
ENV BLOCKY_EXIT_ON_UNHEALTHY=0

ENTRYPOINT ["/app/blocky"]

HEALTHCHECK --start-period=1m --timeout=3s CMD ["/app/blocky", "healthcheck"]
