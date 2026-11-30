# syntax=docker/dockerfile:1
# Fullstack Honk SSR + Argon2id Auth starter (multi-stage, ~2s prebuilt Goose setup).
#
#   docker build -f examples/auth_ssr/Dockerfile -t honk:auth-ssr .
#   docker run --rm -p 18080:18080 honk:auth-ssr

FROM ubuntu:24.04 AS builder
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates gcc python3 libsqlite3-dev \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /honk
COPY honk.py honk honk.goose honk.build ./
RUN ./honk setup
COPY src/ ./src/
COPY sqlite/ ./sqlite/
COPY examples/auth_ssr/ ./examples/auth_ssr/
RUN ./goose_repo/build-linux/goose build examples/auth_ssr/app.goose \
      -o /honk/auth_ssr \
 && ls -lh /honk/auth_ssr

FROM debian:13-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends libsqlite3-0 \
 && rm -rf /var/lib/apt/lists/*
COPY --from=builder /honk/auth_ssr /usr/local/bin/auth_ssr
EXPOSE 18080
CMD ["/usr/local/bin/auth_ssr", "18080", "/tmp/auth.db"]
