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

RUN cargo fetch --locked

COPY src/ ./src/

RUN cargo build --release --locked

FROM alpine:3.20

RUN apk --no-cache add ca-certificates curl libgcc

WORKDIR /root/

COPY --from=rust-builder /app/target/release/nusa-node .

RUN chmod +x nusa-node

HEALTHCHECK --interval=10s --timeout=3s CMD curl -f http://localhost:8545/health || exit 1

EXPOSE 8545 30303

CMD ["./nusa-node"]
