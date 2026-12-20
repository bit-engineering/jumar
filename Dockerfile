# Runtime image for jumar-server / jumar-client (#36).
#
# The binary is built OUTSIDE the image (cargo build --release, or the
# release workflow) and copied in via the BINARY build arg — this keeps
# multi-arch image builds fast (no in-docker cargo builds, no QEMU).
#
#   cargo build --release --workspace
#   mkdir -p out && cp target/release/jumar-server target/release/jumar-client out/
#   docker build --build-arg BINARY=jumar-server -t jumar-server .
#   docker build --build-arg BINARY=jumar-client --build-arg RUN_USER=65534:65534 -t jumar-client .
#   docker run -v "$PWD/server.toml:/etc/jumar/server.toml:ro" \
#     -p 443:443 jumar-server /etc/jumar/server.toml
#
# The SERVER image runs as root (binds :443, reads root-owned certificate
# keys). The CLIENT image runs as uid/gid 65534 (nobody) — pass
# RUN_USER=65534:65534 when building with BINARY=jumar-client (#81); the
# release workflow does this automatically. A bind-mounted client config
# must be readable by that uid: root-owned 0600 files are not
# (chmod 644 or chown 65534:65534). Config is passed as the first argument.
#
# Base image matches the CI build runners (ubuntu-24.04) so the glibc
# of the prebuilt binary always matches the image. Release binaries
# likewise require glibc 2.39+ (Ubuntu 24.04+, Debian 13+).
#
# No system packages are installed: TLS roots are embedded (webpki), and
# the certificate lifecycle moved to external ACME clients running on the
# host (#56) — the ACME hook tooling (curl/jq/dnsutils, #53/#54) went with it.
# #81: pinned by digest (multi-arch index) so builds are reproducible.
# The pin does NOT follow tag updates — bump the digest deliberately
# when moving to a newer ubuntu:24.04 point release.
FROM ubuntu:24.04@sha256:b70dd3c4c01054b2d52f59986b17a9b070612a0a8eee1bc8a8dde885bd120e18
ARG BINARY=jumar-server
COPY out/${BINARY} /usr/local/bin/jumar
# #81: run as non-root for the client image. Default root matches the
# default BINARY=jumar-server; the release workflow passes
# RUN_USER=65534:65534 for client builds. Numeric ids — no /etc/passwd
# entry needed (65534 is nobody/nogroup on ubuntu:24.04 anyway).
ARG RUN_USER=root
USER ${RUN_USER}
ENTRYPOINT ["/usr/local/bin/jumar"]
