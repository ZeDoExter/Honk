# syntax=docker/dockerfile:1
# Microservices reference stack: gateway + users_svc.
# Runtime is Alpine (not scratch) because jwks/ and tls/ dlopen libcrypto/libssl.
#
#   docker build -f examples/microservices/Dockerfile -t honk-micro .
#   docker run --rm -p 18080:18080 -p 18081:18081 \
#     -v $PWD/jwks.json:/etc/honk/jwks.json honk-micro

FROM ubuntu:24.04 AS build
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates gcc python3 make \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /honk
COPY honk.py honk honk.goose honk.build ./
RUN ./honk setup
COPY src/ ./src/
COPY http/ ./http/
COPY jwks/ ./jwks/
COPY tls/ ./tls/
COPY grpc/ ./grpc/
COPY examples/microservices/ ./examples/microservices/
RUN ./honk build examples/microservices/gateway.goose \
 && ./honk build examples/microservices/users_svc.goose

FROM alpine:3.21
RUN apk add --no-cache libssl3 libcrypto3 ca-certificates \
 && addgroup -S honk && adduser -S -G honk honk
WORKDIR /app
COPY --from=build /honk/examples/microservices/dist/gateway /app/gateway
COPY --from=build /honk/examples/microservices/dist/users_svc /app/users_svc
USER honk
EXPOSE 18080 18081
ENTRYPOINT ["/app/gateway"]
CMD ["18080", "http://127.0.0.1:18081", "https://auth.example", "honk-api", "/etc/honk/jwks.json"]
