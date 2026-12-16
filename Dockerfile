# syntax=docker/dockerfile:1
# Honk example server, zero-install: builds a 100% static musl binary (~167 KB)
# and ships it on `FROM scratch` (zero OS, zero shell, zero runtime deps).
#
#   docker build -t honk:quickstart . && docker run --rm -p 18080:18080 honk:quickstart
#   curl http://127.0.0.1:18080/
#
# Note: apps using runtime dlopen("libssl.so.3") (tls/, https://, Cloud DB TLS)
# should compile dynamically on Alpine (drop `-static`) and use:
#   FROM alpine:3.21 && RUN apk add --no-cache libssl3 ca-certificates   (~9 MB)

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
COPY examples/quickstart/ ./examples/quickstart/
RUN ./goose_repo/build-linux/goose -o /honk/app.standalone.c --standalone examples/quickstart/app.goose

# ---- stage 2: static musl C compile on Alpine ----
FROM alpine:3.21 AS cc
RUN apk add --no-cache gcc musl-dev
WORKDIR /build
COPY --from=goose /honk/app.standalone.c /build/
COPY --from=goose /honk/src/shim/ /build/shim/
COPY --from=goose /honk/goose_repo/src/runtime/ /build/rt/
RUN gcc -O2 -static -s -I/build/shim -I/build/rt \
      /build/app.standalone.c /build/shim/honk_shim.c /build/shim/honk_supervisor.c /build/shim/picohttpparser.c \
      -o /build/app -lm -lpthread \
 && ls -lh /build/app

# ---- stage 3: scratch runtime (~167 KB total image) ----
FROM scratch AS runtime
COPY --from=cc /build/app /app
# Numeric non-root user (scratch has no /etc/passwd); port 18080 needs no capability.
USER 65534:65534
EXPOSE 18080
ENTRYPOINT ["/app", "18080"]
