# Multi-stage build for Open-NGFW
FROM rust:1.85-alpine AS builder

# Install build dependencies (including perl/make/gcc for vendored OpenSSL + SQLCipher)
RUN apk add --no-cache musl-dev pkgconfig perl make gcc

# Set working directory
WORKDIR /app

# Copy Cargo files
COPY Cargo.toml Cargo.lock ./

# Create dummy sources to cache dependency compilation
RUN mkdir -p src/bin && \
    echo "fn main() {}" > src/main.rs && \
    echo "fn main() {}" > src/bin/clean_logs.rs

# Build dependencies
RUN cargo build --release

# Remove dummy sources and copy real source + compile-time SQL schema
RUN rm -rf src
COPY src ./src
COPY static ./static
COPY database_schema.sql ./database_schema.sql

# Build the application (touch src files so Cargo rebuilds over dummy binary)
RUN find src -type f -exec touch {} + && cargo build --release

# Runtime stage
FROM alpine:latest

# Install runtime dependencies including network, firewall, LLDP, conntrack & diagnostics tools
RUN apk add --no-cache \
    ca-certificates \
    libc6-compat \
    bash \
    python3 \
    iproute2 \
    iptables \
    ip6tables \
    nftables \
    ethtool \
    pciutils \
    openssl \
    lldpd \
    conntrack-tools \
    bind-tools \
    iputils \
    libcap \
    arp-scan \
    net-snmp-tools

# Grant targeted network capabilities to non-root diagnostics & validation binaries
RUN setcap cap_net_raw+ep "$(readlink -f /bin/ping)" 2>/dev/null || \
    setcap cap_net_raw+ep "$(readlink -f /usr/bin/ping)" 2>/dev/null || true && \
    setcap cap_net_raw+ep "$(readlink -f /usr/bin/traceroute)" 2>/dev/null || true && \
    setcap cap_net_admin+ep "$(readlink -f /usr/sbin/conntrack)" 2>/dev/null || true && \
    setcap cap_net_admin+ep "$(readlink -f /usr/sbin/nft)" 2>/dev/null || true

# Create non-root user
RUN addgroup -g 1001 -S open-ngfw && \
    adduser -S open-ngfw -u 1001

# Set working directory
WORKDIR /app

# Copy binary from builder stage
COPY --from=builder /app/target/release/open-ngfw /app/open-ngfw

# Copy static files, preflight script and entrypoint
COPY --from=builder /app/static /app/static
COPY scripts/preflight.sh /app/scripts/preflight.sh
COPY docker-entrypoint.sh /app/docker-entrypoint.sh

RUN chmod +x /app/scripts/preflight.sh /app/docker-entrypoint.sh && \
    mkdir -p /app/data /app/logs /app/backups && \
    chown -R open-ngfw:open-ngfw /app && \
    chmod 700 /app/data /app/logs /app/backups

# Switch to non-root user
USER open-ngfw

# Expose port
EXPOSE 3000

# Health check (public liveness endpoint)
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD wget --no-verbose --tries=1 --spider http://127.0.0.1:3000/api/health || exit 1

ENTRYPOINT ["/app/docker-entrypoint.sh"]
CMD ["./open-ngfw"]
