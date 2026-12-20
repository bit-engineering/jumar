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
#
# No system packages are installed: TLS roots are embedded (webpki), and
# the certificate lifecycle moved to external ACME clients running on the
# host (#56) — the ACME hook tooling (curl/jq/dnsutils, #53/#54) went with it.
FROM ubuntu:24.04
ARG BINARY=jumar-server
COPY out/${BINARY} /usr/local/bin/jumar
ENTRYPOINT ["/usr/local/bin/jumar"]
