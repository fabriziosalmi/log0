# syntax=docker/dockerfile:1

FROM rust:1-bookworm AS builder

WORKDIR /src

# Cache dependency compilation separately from application source
COPY Cargo.toml Cargo.lock ./
COPY crates/log0-core/Cargo.toml crates/log0-core/Cargo.toml
COPY crates/log0-cli/Cargo.toml crates/log0-cli/Cargo.toml
COPY crates/log0-bench/Cargo.toml crates/log0-bench/Cargo.toml

RUN mkdir -p crates/log0-core/src crates/log0-cli/src crates/log0-bench/src \
    && echo "pub fn _stub() {}" > crates/log0-core/src/lib.rs \
    && echo "fn main() {}" > crates/log0-cli/src/main.rs \
    && echo "fn main() {}" > crates/log0-bench/src/main.rs \
    && cargo build --release --locked -p log0-cli \
    && rm -rf crates/log0-core/src crates/log0-cli/src crates/log0-bench/src

COPY crates ./crates

RUN touch crates/log0-core/src/lib.rs crates/log0-cli/src/main.rs \
    && cargo build --release --locked -p log0-cli \
    && strip /src/target/release/log0 \
    && mkdir -p /data \
    && chown 65532:65532 /data

FROM gcr.io/distroless/cc-debian12:nonroot

LABEL org.opencontainers.image.title="log0" \
      org.opencontainers.image.description="Single-node, NVMe-first, log-shaped data search engine" \
      org.opencontainers.image.source="https://github.com/fabriziosalmi/log0" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=builder /src/target/release/log0 /usr/local/bin/log0
COPY LICENSE NOTICE /usr/share/doc/log0/
COPY --from=builder --chown=65532:65532 /data /data

VOLUME ["/data"]

EXPOSE 9420/tcp 5514/udp

USER 65532:65532

ENTRYPOINT ["/usr/local/bin/log0"]
CMD ["serve", "--db", "/data", "--listen", "0.0.0.0:9420", "--syslog-udp", "0.0.0.0:5514"]
