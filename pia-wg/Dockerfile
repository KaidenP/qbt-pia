# Multi-stage build for pia-wg VPN gateway container
#
# Build stage: compile Go static binary
FROM golang:1.23-alpine AS builder

RUN apk add --no-cache gcc musl-dev

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o /pia-wg .

# Runtime stage: minimal Alpine with WireGuard tools
FROM alpine:3.21

RUN apk add --no-cache \
    wireguard-tools \
    iptables \
    iproute2 \
    ca-certificates \
    curl \
    tini

# Install WireGuard kernel module if available
RUN apk add --no-cache wireguard-modules 2>/dev/null || true

COPY --from=builder /pia-wg /usr/local/bin/pia-wg
COPY ca.rsa.4096.crt /etc/pia-wg/ca.rsa.4096.crt

# Health check
HEALTHCHECK --interval=30s --timeout=10s --retries=3 \
    CMD curl -sf http://localhost:8080/health | grep -q healthy || exit 1

# Use tini as init to handle signals properly
ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/pia-wg"]