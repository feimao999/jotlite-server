# Multi-stage static musl build for jot-server (< 15 MB final image)
# Uses Debian glibc builder so proc-macros (e.g. axum-macros) compile natively
# while cross-compiling jot-server statically against musl.
FROM rust:1-bookworm AS builder

ARG TARGETARCH

RUN apt-get update && \
    apt-get install -y --no-install-recommends musl-tools ca-certificates && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY Cargo.toml Cargo.lock* ./
COPY crates ./crates
COPY src ./src

RUN set -eux; \
    case "${TARGETARCH:-amd64}" in \
      amd64) RUST_TARGET="x86_64-unknown-linux-musl" ;; \
      arm64) RUST_TARGET="aarch64-unknown-linux-musl" ;; \
      *) echo "Unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    rustup target add "${RUST_TARGET}"; \
    cargo build --release --target "${RUST_TARGET}" --bin jot-server; \
    cp "target/${RUST_TARGET}/release/jot-server" /jot-server

FROM scratch

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /jot-server /jot-server

ENV JOT_LISTEN="0.0.0.0:22300" \
    JOT_DATA_DIR="/data" \
    RUST_LOG="info"

VOLUME ["/data"]
EXPOSE 22300

ENTRYPOINT ["/jot-server"]
CMD ["serve"]
