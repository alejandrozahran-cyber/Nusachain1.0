FROM rust:alpine AS rust-builder

RUN apk add --no-cache musl-dev openssl-dev

ENV CARGO_NET_RETRY=10
ENV CARGO_HTTP_TIMEOUT=600
ENV CARGO_REGISTRIES_CRATES_IO_PROTOCOL=sparse

WORKDIR /app

COPY Cargo.toml ./
COPY Cargo.lock ./
COPY l2-vm/ ./l2-vm/
COPY pq-ffi/ ./pq-ffi/
COPY pq-signatures/ ./pq-signatures/

RUN cargo fetch --locked

COPY src/ ./src/

RUN cargo build --release --locked

FROM alpine:3.20

RUN apk --no-cache add ca-certificates curl libgcc \
    && addgroup -S -g 10001 nusa \
    && adduser -S -D -H -u 10001 -G nusa nusa \
    && mkdir -p /var/lib/nusa \
    && chown nusa:nusa /var/lib/nusa

WORKDIR /app

COPY --from=rust-builder /app/target/release/nusa-node /usr/local/bin/nusa-node

RUN chmod 755 /usr/local/bin/nusa-node

# Batch 85: never run the node as root. Named volumes inherit the
# /var/lib/nusa ownership above; for the root compose bind mount
# (./data) the host directory must be writable by uid 10001
# (chown 10001:10001 ./data) — see README.
USER 10001:10001

HEALTHCHECK --interval=10s --timeout=3s CMD curl -f http://localhost:8545/health || exit 1

EXPOSE 8545 30303

CMD ["nusa-node"]
