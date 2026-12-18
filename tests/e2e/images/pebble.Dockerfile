# Builds Pebble (ACME test server) from source — ghcr.io is not reachable
# from every environment, so we build from the GitHub repo instead.
# Pinned to a fixed commit (#28) so the e2e run stays reproducible.
FROM golang:1.26-bookworm AS build
RUN git init /src && git -C /src remote add origin https://github.com/letsencrypt/pebble.git \
    && git -C /src fetch --depth 1 origin e06fce8a9af1e101bbad86ee22601bdac30377e5 \
    && git -C /src checkout FETCH_HEAD
WORKDIR /src
RUN go build -o /out/pebble ./cmd/pebble \
    && go build -o /out/pebble-challtestsrv ./cmd/pebble-challtestsrv

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/pebble /usr/local/bin/pebble
COPY --from=build /out/pebble-challtestsrv /usr/local/bin/pebble-challtestsrv
# Pebble resolves test/certs and test/config relative to its working dir,
# so keep the upstream repo layout at /test.
COPY --from=build /src /test
WORKDIR /test
ENTRYPOINT ["pebble"]
