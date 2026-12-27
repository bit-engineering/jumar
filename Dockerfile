# Runtime image for jumar-server / jumar-client (#36).
#
# The binary is built OUTSIDE the image (cargo build --release, or the
# release workflow) and copied in via the BINARY build arg — this keeps
# multi-arch image builds fast (no in-docker cargo builds, no QEMU).
#
#   cargo build --release --workspace
#   mkdir -p out && cp target/release/jumar-server target/release/jumar-client out/
#   docker build --build-arg BINARY=jumar-server -t jumar-server .
#   docker build --build-arg BINARY=jumar-client -t jumar-client .
#   docker run -v "$PWD/server.toml:/etc/jumar/server.toml:ro" \
#     -p 443:443 jumar-server /etc/jumar/server.toml
#
# BOTH images run as the numeric non-root user 65534:65534 (#81 client,
# #198 server) — no /etc/passwd entry needed (65534 is nobody/nogroup on
# ubuntu:24.04 anyway). Consequences:
# - LOW-port binding (<1024, e.g. 443): the SERVER binary carries the
#   file capability cap_net_bind_service=+ep (set below), so the
#   non-root user can bind low ports out of the box on any Docker
#   version — `--cap-add NET_BIND_SERVICE` alone would NOT work (Docker
#   only widens the bounding set for non-root processes, it does not
#   make the capability effective). NET_BIND_SERVICE is in Docker's
#   default bounding set; operators can remove it with
#   `--cap-drop NET_BIND_SERVICE` (low ports then need
#   `--sysctl net.ipv4.ip_unprivileged_port_start=0`). The CLIENT never
#   binds, so it gets no capability. tests/image-smoke.sh verifies
#   high-port, low-port and cap-dropped-low-port (must fail) on every
#   release arch.
# - HARDENED CONTAINERS (#210): the file capability requires the default
#   bounding set and NO `no-new-privileges`. With `security_opt:
#   no-new-privileges:true` the kernel does not grant file capabilities
#   (binding :443 fails); with `cap_drop: [ALL]` the binary does not even
#   start (the file cap is not in the bounding set, exec fails with
#   EPERM). Hardened deployments should drop the capability entirely and
#   use `sysctls: net.ipv4.ip_unprivileged_port_start=0` (compose) /
#   `--sysctl net.ipv4.ip_unprivileged_port_start=0` (docker run), which
#   needs no capability at all.
# - Bind-mounted config/certificate files must be readable by uid 65534
#   (world-readable, or chown 65534:65534) — root-owned 0600 files are
#   not. Config is passed as the first argument.
#
# Base image matches the CI build runners (ubuntu-24.04) so the glibc
# of the prebuilt binary always matches the image. Release binaries
# likewise require glibc 2.39+ (Ubuntu 24.04+, Debian 13+).
#
# The only system package ever installed is libcap2-bin (to set the file
# capability above), purged in the same layer — the xattr persists on the
# binary. TLS roots are embedded (webpki), and the certificate lifecycle
# moved to external ACME clients running on the host (#56) — the ACME hook
# tooling (curl/jq/dnsutils, #53/#54) went with it.
# #81: pinned by digest (multi-arch index) so builds are reproducible.
# The pin does NOT follow tag updates — bump the digest deliberately
# when moving to a newer ubuntu:24.04 point release.
FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
ARG BINARY=jumar-server
COPY out/${BINARY} /usr/local/bin/jumar
# #202: actions/download-artifact does not preserve the executable bit
# (all images published since the #85 release split had a 0644 binary
# that nothing could exec). Guarantee the mode here, independent of how
# the binary arrived.
RUN chmod 0755 /usr/local/bin/jumar
# #198: file capability for the SERVER only (the client never binds) —
# see the header. Purged in the same layer; the security.capability
# xattr persists on the binary (verified by tests/image-smoke.sh).
RUN if [ "$BINARY" = "jumar-server" ]; then \
      apt-get update \
      && apt-get install -y --no-install-recommends libcap2-bin \
      && setcap 'cap_net_bind_service=+ep' /usr/local/bin/jumar \
      && apt-get purge -y libcap2-bin \
      && rm -rf /var/lib/apt/lists/*; \
    fi
# #81/#198: run as non-root for BOTH images. Numeric ids — no /etc/passwd
# entry needed. RUN_USER remains overridable for special deployments.
ARG RUN_USER=65534:65534
USER ${RUN_USER}
ENTRYPOINT ["/usr/local/bin/jumar"]
