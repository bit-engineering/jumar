# Builds the jumar binaries; used by docker-compose for server and clients.
FROM rust:1-bookworm AS build
WORKDIR /app
COPY Cargo.toml ./Cargo.toml
COPY Cargo.lock ./Cargo.lock
COPY crates ./crates
RUN cargo build --release --workspace

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /app/target/release/jumar-server /usr/local/bin/jumar-server
COPY --from=build /app/target/release/jumar-client /usr/local/bin/jumar-client
