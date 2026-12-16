# syntax=docker/dockerfile:1
# Fullstack Honk SSR + Argon2id Auth + SQLite starter on `FROM scratch` (~1.8 MB total).
#
#   docker build -f examples/auth_ssr/Dockerfile -t honk:auth-ssr .
#   docker run --rm -p 18080:18080 honk:auth-ssr

# ---- stage 1: pinned Goose (~2s via ./honk setup) emits standalone C ----
FROM ubuntu:24.04 AS goose
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates gcc python3 \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /honk
COPY honk.py honk honk.goose honk.build ./
RUN ./honk setup
COPY src/ ./src/
COPY sqlite/ ./sqlite/
COPY examples/auth_ssr/ ./examples/auth_ssr/
RUN ./goose_repo/build-linux/goose -o /honk/app.standalone.c --standalone examples/auth_ssr/app.goose

# ---- stage 2: static musl + static SQLite3 on Alpine ----
FROM alpine:3.21 AS cc
RUN apk add --no-cache gcc musl-dev sqlite-dev sqlite-static
WORKDIR /build
COPY --from=goose /honk/app.standalone.c /build/
COPY --from=goose /honk/src/shim/ /build/shim/
COPY --from=goose /honk/goose_repo/src/runtime/ /build/rt/
RUN gcc -O2 -static -s -I/build/shim -I/build/rt \
      /build/app.standalone.c /build/shim/honk_shim.c /build/shim/honk_supervisor.c /build/shim/picohttpparser.c /build/shim/honk_sqlite_shim.c \
      -o /build/auth_ssr -lsqlite3 -lm -lpthread \
 && mkdir -p /rootfs/tmp && chmod 1777 /rootfs/tmp \
 && ls -lh /build/auth_ssr

# ---- stage 3: scratch runtime (~1.8 MB total image, zero OS/shell) ----
FROM scratch AS runtime
COPY --from=cc /rootfs/tmp /tmp
COPY --from=cc /build/auth_ssr /auth_ssr
EXPOSE 18080
ENTRYPOINT ["/auth_ssr", "18080", "/tmp/auth.db"]
