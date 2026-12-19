# Runtime image for jumar-server / jumar-client (#36).
#
# The binary is built OUTSIDE the image (cargo build --release, or the
# release workflow) and copied in via the BINARY build arg — this keeps
# multi-arch image builds fast (no in-docker cargo builds, no QEMU).
#
#   cargo build --release --workspace
#   mkdir -p out && cp target/release/jumar-server target/release/jumar-client out/
#   docker build --build-arg BINARY=jumar-server -t jumar-server .
#   docker run -v "$PWD/server.toml:/etc/jumar/server.toml:ro" \
#     -p 443:443 jumar-server /etc/jumar/server.toml
#
# The container runs as root by default so the server can bind :443;
# the client needs no ports. Config is passed as the first argument.
#
# Base image matches the CI build runners (ubuntu-24.04) so the glibc
# of the prebuilt binary always matches the image. Release binaries
# likewise require glibc 2.39+ (Ubuntu 24.04+, Debian 13+).
FROM ubuntu:24.04
# ca-certificates: TLS for ACME and provider APIs.
# curl + jq: so ACME DNS-01 hook scripts (dns_command) can talk to a
# provider's REST/JSON API out of the box (#53).
# dnsutils (dig): so hook scripts can wait until a published TXT record
# is served by the authoritative nameservers (#54).
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl jq dnsutils \
    && rm -rf /var/lib/apt/lists/*
ARG BINARY=jumar-server
COPY out/${BINARY} /usr/local/bin/jumar
ENTRYPOINT ["/usr/local/bin/jumar"]
