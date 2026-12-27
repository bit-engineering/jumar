#!/bin/sh
# #198: release-image smoke test, run on the runner's NATIVE architecture
# (the release matrix builds/publishes per arch on native runners, so this
# covers amd64 and arm64). The image runs as the numeric non-root user
# 65534:65534 and the SERVER binary carries the file capability
# cap_net_bind_service=+ep; verify:
#   1. a HIGH port binds with no capability at all,
#   2. a LOW port (443) binds with the classic sysctl floor
#      (ip_unprivileged_port_start=1024) and NO run flags — the file
#      capability grants the bind (--cap-add alone would not work for a
#      non-root user; recent Docker defaults the sysctl to 0, older
#      ones to 1024, hence the explicit sysctl for determinism),
#   3. the same LOW port FAILS with --cap-drop NET_BIND_SERVICE —
#      proving the image is genuinely non-root and the capability is
#      what grants the bind,
#   4. the runtime user is the numeric non-root id and can read the
#      mounted config/certificate files (world-readable mount).
# Usage: sh tests/image-smoke.sh <image>
set -u

IMAGE="${1:?usage: sh tests/image-smoke.sh <image>}"
TMP="$(mktemp -d)"
trap 'docker rm -f smoke-high smoke-low-cap smoke-low-nocap >/dev/null 2>&1; rm -rf "$TMP"' EXIT

fail() { echo "SMOKE FAIL: $*"; exit 1; }
ok() { echo "smoke ok: $*"; }

# World-readable mount: the runtime uid (65534) must be able to read
# config and key — this mirrors the documented ownership requirement.
chmod 755 "$TMP"
openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$TMP/key.pem" -out "$TMP/cert.pem" -days 2 \
    -subj "/CN=edge.jumar.test" \
    -addext "subjectAltName=DNS:edge.jumar.test,DNS:*.jumar.test" \
    >/dev/null 2>&1 || fail "openssl cert generation"
chmod 644 "$TMP/cert.pem" "$TMP/key.pem"

write_config() {
    # $1 = port
    cat > "$TMP/server.toml" <<EOF
control = "edge.jumar.test:$1"

[[listeners]]
port = $1
mode = "sni"

[[certificates]]
zone = "*.jumar.test"
cert_file = "/etc/jumar/cert.pem"
key_file = "/etc/jumar/key.pem"

[[auth]]
token = "smoke-test-token-0123456789abcdef0123456789"
allowed_hostnames = ["app.jumar.test"]
EOF
    chmod 644 "$TMP/server.toml"
}

# start <name> <port> [extra docker run args...]
# Waits up to 10 s for "listening." in the logs; returns 0 when the
# server came up, 1 when it exited or never listened.
start() {
    name="$1"; port="$2"; shift 2
    write_config "$port"
    docker run -d --name "$name" \
        -v "$TMP:/etc/jumar:ro" "$@" \
        "$IMAGE" /etc/jumar/server.toml >/dev/null || return 1
    i=0
    while [ "$i" -lt 20 ]; do
        if docker logs "$name" 2>&1 | grep -q "listening\."; then
            return 0
        fi
        if [ "$(docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null)" != "true" ]; then
            return 1
        fi
        i=$((i + 1))
        sleep 0.5
    done
    return 1
}

USER_ID="$(docker inspect -f '{{.Config.User}}' "$IMAGE")"
[ "$USER_ID" = "65534:65534" ] \
    || fail "image user is '$USER_ID', expected 65534:65534 (#198)"
ok "image runs as numeric non-root user $USER_ID"

# 1. High port, no capability.
if start smoke-high 8443; then
    ok "high port 8443 binds with no capability"
else
    docker logs smoke-high 2>&1 | tail -5
    fail "high port 8443 did not come up"
fi
docker rm -f smoke-high >/dev/null 2>&1

# 2. Low port with the classic sysctl floor and NO run flags — the
#    file capability on the server binary must grant the bind.
if start smoke-low-cap 443 --sysctl net.ipv4.ip_unprivileged_port_start=1024; then
    ok "low port 443 binds as non-root via the file capability"
else
    docker logs smoke-low-cap 2>&1 | tail -5
    fail "low port 443 did not come up (file capability missing?)"
fi
docker rm -f smoke-low-cap >/dev/null 2>&1

# 3. Low port with the capability DROPPED from the bounding set must
#    fail — root would bind regardless, so this proves the image is
#    not running as root and that the capability grants the bind.
write_config 443
docker run -d --name smoke-low-nocap \
    --cap-drop NET_BIND_SERVICE \
    --sysctl net.ipv4.ip_unprivileged_port_start=1024 \
    -v "$TMP:/etc/jumar:ro" \
    "$IMAGE" /etc/jumar/server.toml >/dev/null \
    || fail "container did not start for the cap-dropped case"
i=0
while [ "$i" -lt 20 ]; do
    running="$(docker inspect -f '{{.State.Running}}' smoke-low-nocap 2>/dev/null)"
    [ "$running" != "true" ] && break
    i=$((i + 1))
    sleep 0.5
done
if docker logs smoke-low-nocap 2>&1 | grep -q "listening\."; then
    fail "low port 443 bound with the capability dropped — running as root?"
fi
running="$(docker inspect -f '{{.State.Running}}' smoke-low-nocap 2>/dev/null)"
[ "$running" != "true" ] \
    || fail "cap-dropped low-port container is still running"
ok "low port 443 with NET_BIND_SERVICE dropped is refused"

echo "SMOKE PASS: $IMAGE"
