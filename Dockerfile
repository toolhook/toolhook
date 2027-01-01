# syntax=docker/dockerfile:1.7
FROM rust:alpine AS builder
RUN apk add --no-cache musl-dev build-base cmake perl
WORKDIR /src
COPY . .
RUN cargo build --release --locked --bin toolhook \
    && strip /src/target/release/toolhook

FROM scratch
USER 65532:65532
ENV HOME=/tmp
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /src/target/release/toolhook /toolhook
ENTRYPOINT ["/toolhook"]
