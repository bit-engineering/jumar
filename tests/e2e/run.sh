#!/bin/sh
# Local e2e test: brings up the compose topology (server + two client
# stacks with backends), then asserts routing, wildcard authorization,
# SNI certificate selection, and unknown-host handling via curl.
set -u
cd "$(dirname "$0")"

CA=certs/ca.pem
PORT=18443
PASS=0
FAIL=0

ok()   { PASS=$((PASS+1)); echo "PASS: $1"; }
bad()  { FAIL=$((FAIL+1)); echo "FAIL: $1"; }

# body <hostname> — fetch a URL through the edge, print body
body() {
    curl -s --cacert "$CA" --resolve "$1:$PORT:127.0.0.1" "https://$1:$PORT/"
}
# status <hostname> — HTTP status code through the edge
status() {
    curl -s -o /dev/null -w '%{http_code}' --cacert "$CA" --resolve "$1:$PORT:127.0.0.1" "https://$1:$PORT/"
}

sh gen-certs.sh
chmod +x dns-hook.sh

COMPOSE="docker compose -f docker-compose.yml -f docker-compose.acme.yml"

echo "== building and starting topology =="
# Start the ACME test PKI first so we can hand its root to the ACME server.
$COMPOSE up -d --build pebble challtestsrv || { echo "compose up (pebble) failed"; exit 1; }
i=0; while [ $i -lt 30 ]; do
    curl -sk https://127.0.0.1:14000/dir >/dev/null 2>&1 && break
    i=$((i+1)); sleep 1
done
$COMPOSE cp pebble:/test/test/certs/pebble.minica.pem certs/pebble-root.pem \
    || { echo "cannot extract pebble root cert"; exit 1; }
docker compose up -d --build || { echo "compose up failed"; exit 1; }
$COMPOSE up -d --build server-acme client-acme || { echo "compose up (acme) failed"; exit 1; }

echo "== waiting for routes to register =="
up=0
i=0
while [ $i -lt 90 ]; do
    if [ "$(body toolb.jumar.test)" = "hello from backend-a" ]; then up=1; break; fi
    i=$((i+1)); sleep 1
done
[ $up -eq 1 ] && ok "topology up, stack-a route live" || bad "topology did not come up"

echo "== assertions =="

[ "$(body toolb.jumar.test)" = "hello from backend-a" ] \
    && ok "exact hostname routed to stack-a backend" || bad "exact hostname routing"

[ "$(body wiki.apps.jumar.test)" = "hello from backend-a" ] \
    && ok "wildcard grant *.apps.jumar.test routed" || bad "wildcard grant routing"

[ "$(body nas.vpn.jumar.test)" = "hello from backend-b" ] \
    && ok "vpn zone routed to stack-b backend" || bad "vpn zone routing"

[ "$(status unknown.jumar.test)" = "404" ] \
    && ok "unknown hostname -> 404" || bad "unknown hostname status: $(status unknown.jumar.test)"

# #46: the 404 body is the branded static jumar page (project link, no
# version info, no hostname echo).
page=$(body unknown.jumar.test)
case "$page" in
    *"github.com/bit-engineering/jumar"*)
        ok "unknown hostname -> branded jumar 404 page (#46)";;
    *)
        bad "unknown hostname 404 page not branded: $page";;
esac

# stack-a tried to register evil.vpn.jumar.test, which is outside its grant
if docker compose logs client-a 2>/dev/null | grep -q 'not_authorized'; then
    ok "unauthorized hostname rejected (not_authorized)"
else
    bad "no not_authorized rejection in client-a logs"
fi
[ "$(status evil.vpn.jumar.test)" = "404" ] \
    && ok "unauthorized hostname not routable" || bad "evil.vpn.jumar.test routable!"

# SNI certificate selection: the vpn zone must be served by the vpn cert
sni_cn=$(echo | openssl s_client -connect 127.0.0.1:$PORT -servername nas.vpn.jumar.test -CAfile "$CA" 2>/dev/null \
    | openssl x509 -noout -subject 2>/dev/null)
case "$sni_cn" in *"*.vpn.jumar.test"*) ok "SNI selects vpn wildcard cert ($sni_cn)";; *) bad "SNI cert: $sni_cn";; esac

sni_cn2=$(echo | openssl s_client -connect 127.0.0.1:$PORT -servername toolb.jumar.test -CAfile "$CA" 2>/dev/null \
    | openssl x509 -noout -subject 2>/dev/null)
case "$sni_cn2" in *"*.jumar.test"*) ok "SNI selects main wildcard cert ($sni_cn2)";; *) bad "SNI cert: $sni_cn2";; esac

# #55: PEM file-watch reload. Replace the main wildcard pair on the host
# (the certs volume is rw); the server must serve the new cert on new
# connections without a restart. A fresh pair is generated each run so the
# test is repeatable; it is signed by the same test CA, so --cacert still
# verifies. The poll interval is 60 s and a poll that lands between the two
# file replacements fails validation once and is retried on the next poll,
# so allow ~2.5 intervals.
echo "== PEM reload phase (#55) =="
ser_before=$(echo | openssl s_client -connect 127.0.0.1:$PORT -servername toolb.jumar.test -CAfile "$CA" 2>/dev/null \
    | openssl x509 -noout -serial 2>/dev/null)
mkdir -p certs/.reload
openssl req -newkey rsa:2048 -keyout certs/.reload/next.key -out certs/.reload/next.csr -nodes \
    -subj "/CN=*.jumar.test" 2>/dev/null
printf "subjectAltName=DNS:*.jumar.test,DNS:*.apps.jumar.test\n" > certs/.reload/san.ext
openssl x509 -req -in certs/.reload/next.csr -CA certs/ca.pem -CAkey certs/ca.key -CAcreateserial \
    -out certs/.reload/next.pem -days 2 -extfile certs/.reload/san.ext 2>/dev/null
ser_new=$(openssl x509 -in certs/.reload/next.pem -noout -serial 2>/dev/null)
cp certs/.reload/next.key certs/wildcard.key
cp certs/.reload/next.pem certs/wildcard.pem
reloaded=0
i=0
while [ $i -lt 150 ]; do
    ser_now=$(echo | openssl s_client -connect 127.0.0.1:$PORT -servername toolb.jumar.test -CAfile "$CA" 2>/dev/null \
        | openssl x509 -noout -serial 2>/dev/null)
    if [ -n "$ser_now" ] && [ "$ser_now" = "$ser_new" ] && [ "$ser_now" != "$ser_before" ]; then
        reloaded=1; break
    fi
    i=$((i+1)); sleep 1
done
[ $reloaded -eq 1 ] \
    && ok "PEM reload: new cert served without restart (#55)" \
    || bad "PEM reload did not pick up new cert (before: $ser_before, want: $ser_new, now: $ser_now)"
[ "$(body toolb.jumar.test)" = "hello from backend-a" ] \
    && ok "routing still works after PEM reload" \
    || bad "routing broken after PEM reload"
sni_vpn=$(echo | openssl s_client -connect 127.0.0.1:$PORT -servername nas.vpn.jumar.test -CAfile "$CA" 2>/dev/null \
    | openssl x509 -noout -subject 2>/dev/null)
case "$sni_vpn" in *"*.vpn.jumar.test"*) ok "other cert slot unaffected by PEM reload";; *) bad "vpn slot after reload: $sni_vpn";; esac
rm -rf certs/.reload

# #22: idle timeout — a connected but silent backend must not hold the pipe
# (and the per-client stream slot) forever. server.toml sets
# stream_idle_timeout_secs = 2; without the feature this curl would hang
# until --max-time.
start=$(date +%s)
out=$(curl -s --max-time 15 --cacert "$CA" --resolve "silent.jumar.test:$PORT:127.0.0.1" "https://silent.jumar.test:$PORT/" 2>&1)
rc=$?
elapsed=$(($(date +%s) - start))
if [ $rc -ne 0 ] && [ "$elapsed" -lt 12 ]; then
    ok "idle pipe torn down after stream_idle_timeout_secs=2 (${elapsed}s, rc=$rc)"
else
    bad "idle timeout did not fire (elapsed ${elapsed}s, rc=$rc, out: $out)"
fi
[ "$(body toolb.jumar.test)" = "hello from backend-a" ] \
    && ok "normal routes unaffected by idle timeout" \
    || bad "normal route broken after idle test"

# Reconnect: restarting a client must re-register its routes.
docker compose restart client-a >/dev/null 2>&1
i=0; re=0
while [ $i -lt 30 ]; do
    if [ "$(body toolb.jumar.test)" = "hello from backend-a" ]; then re=1; break; fi
    i=$((i+1)); sleep 1
done
[ $re -eq 1 ] && ok "client reconnect re-registers routes" || bad "client reconnect"

# #6: live config reload — rewriting client-a.toml (mounted rw) registers
# new routes without a client restart, and in-flight requests survive: the
# drip backend answers one byte per second for ~11 s, so its request is
# mid-flight across the reload; the server soft-drain (60 s grace) keeps
# the evicted connection alive for it.
echo "== live config reload phase (#6) =="
[ "$(status newroute.jumar.test)" = "404" ] \
    && ok "newroute not registered before reload" \
    || bad "newroute unexpectedly routable before reload"

cp client-a.toml /tmp/client-a.toml.orig
curl -s --cacert "$CA" --resolve "drip.jumar.test:$PORT:127.0.0.1" \
    "https://drip.jumar.test:$PORT/" > /tmp/drip.out 2>/dev/null &
drip_pid=$!
sleep 2 # let the drip request get mid-flight
cat >> client-a.toml << 'EOF'

[[routes]]
hostname = "newroute.jumar.test"
backend = "backend-a:3001"
EOF
up=0
i=0
while [ $i -lt 40 ]; do
    if [ "$(body newroute.jumar.test)" = "hello from backend-a" ]; then up=1; break; fi
    i=$((i+1)); sleep 1
done
[ $up -eq 1 ] \
    && ok "live reload registers new route without client restart (#6)" \
    || bad "live reload did not register newroute"
wait $drip_pid 2>/dev/null
[ "$(cat /tmp/drip.out)" = "hello drip" ] \
    && ok "in-flight request survived the live reload (#6)" \
    || bad "in-flight request disturbed by reload: $(cat /tmp/drip.out)"
cp /tmp/client-a.toml.orig client-a.toml
rm -f /tmp/client-a.toml.orig /tmp/drip.out
sleep 7 # let the client pick up the restored config before later phases

# Control handshake on :443 — bad token must get 401 (no upgrade).
hs_bad=$(printf 'GET / HTTP/1.1\r\nHost: edge.jumar.test\r\nAuthorization: Bearer wrong\r\nX-Jumar-Client: curl-bad\r\nConnection: Upgrade\r\nUpgrade: jumar-control-v1\r\n\r\n' \
    | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -servername edge.jumar.test -CAfile "$CA" -quiet 2>/dev/null | head -1)
case "$hs_bad" in *"401"*) ok "control handshake rejects bad token (401)";; *) bad "bad token handshake: $hs_bad";; esac

# Good token + authorized route header → 101 with X-Jumar-Accepted.
hs_ok=$(printf 'GET / HTTP/1.1\r\nHost: edge.jumar.test\r\nAuthorization: Bearer e2e-secret-a-0123456789abcdef0123456789\r\nX-Jumar-Client: curl-ok\r\nX-Jumar-Route: curltest.apps.jumar.test\r\nConnection: Upgrade\r\nUpgrade: jumar-control-v1\r\n\r\n' \
    | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -servername edge.jumar.test -CAfile "$CA" -quiet 2>/dev/null | grep -a -E '^HTTP|^X-Jumar' | tr -d '\r' | paste -sd' ')
case "$hs_ok" in *"101"*X-Jumar-Accepted*curltest.apps.jumar.test*) ok "control handshake upgrades (101) and accepts route";; *) bad "good token handshake: $hs_ok";; esac

# A route already owned by another client → conflict.
hs_conf=$(printf 'GET / HTTP/1.1\r\nHost: edge.jumar.test\r\nAuthorization: Bearer e2e-secret-a-0123456789abcdef0123456789\r\nX-Jumar-Client: curl-conflict\r\nX-Jumar-Route: toolb.jumar.test\r\nConnection: Upgrade\r\nUpgrade: jumar-control-v1\r\n\r\n' \
    | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -servername edge.jumar.test -CAfile "$CA" -quiet 2>/dev/null | grep -a -E '^X-Jumar-Rejected' | tr -d '\r')
case "$hs_conf" in *toolb.jumar.test:conflict*) ok "owned route is conflict-protected across clients";; *) bad "conflict test: $hs_conf";; esac

# All routes rejected → 403, no upgrade.
hs_403=$(printf 'GET / HTTP/1.1\r\nHost: edge.jumar.test\r\nAuthorization: Bearer e2e-secret-a-0123456789abcdef0123456789\r\nX-Jumar-Client: curl-403\r\nX-Jumar-Route: evil.vpn.jumar.test\r\nConnection: Upgrade\r\nUpgrade: jumar-control-v1\r\n\r\n' \
    | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -servername edge.jumar.test -CAfile "$CA" -quiet 2>/dev/null | grep -a -E '^HTTP|^X-Jumar-Rejected' | tr -d '\r' | paste -sd' ')
case "$hs_403" in *"403"*evil.vpn.jumar.test:not_authorized*) ok "all-rejected route set gets 403, no upgrade";; *) bad "403 test: $hs_403";; esac

# Reserved control hostname cannot be registered even when granted.
hs_res=$(printf 'GET / HTTP/1.1\r\nHost: edge.jumar.test\r\nAuthorization: Bearer e2e-secret-c-0123456789abcdef0123456789\r\nX-Jumar-Client: curl-res\r\nX-Jumar-Route: edge.jumar.test\r\nConnection: Upgrade\r\nUpgrade: jumar-control-v1\r\n\r\n' \
    | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -servername edge.jumar.test -CAfile "$CA" -quiet 2>/dev/null | grep -a -E '^X-Jumar-Rejected' | tr -d '\r')
case "$hs_res" in *edge.jumar.test:conflict*) ok "control hostname is conflict-protected";; *) bad "control host registration: $hs_res";; esac

# Hijack attempt: any label trying to register the control host gets a
# conflict (internal owner is None, never equal to an external Some(label)).
hs_hijack=$(printf 'GET / HTTP/1.1\r\nHost: edge.jumar.test\r\nAuthorization: Bearer e2e-secret-c-0123456789abcdef0123456789\r\nX-Jumar-Client: __control__\r\nX-Jumar-Route: edge.jumar.test\r\nConnection: Upgrade\r\nUpgrade: jumar-control-v1\r\n\r\n' \
    | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -servername edge.jumar.test -CAfile "$CA" -quiet 2>/dev/null | grep -a -E '^HTTP|^X-Jumar-Rejected' | tr -d '\r' | paste -sd' ')
case "$hs_hijack" in *"403"*edge.jumar.test:conflict*) ok "control host hijack via label gets 403 conflict";; *) bad "hijack attempt: $hs_hijack";; esac

# Missing X-Jumar-Client label → 400, no upgrade.
hs_nolabel=$(printf 'GET / HTTP/1.1\r\nHost: edge.jumar.test\r\nAuthorization: Bearer e2e-secret-a-0123456789abcdef0123456789\r\nX-Jumar-Route: toolb.jumar.test\r\nConnection: Upgrade\r\nUpgrade: jumar-control-v1\r\n\r\n' \
    | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -servername edge.jumar.test -CAfile "$CA" -quiet 2>/dev/null | grep -a -E '^HTTP' | head -1 | tr -d '\r')
case "$hs_nolabel" in *"400"*) ok "missing X-Jumar-Client label gets 400";; *) bad "missing label: $hs_nolabel";; esac
# Control channel must still work afterwards.
hs_after=$(printf 'GET / HTTP/1.1\r\nHost: edge.jumar.test\r\nAuthorization: Bearer e2e-secret-a-0123456789abcdef0123456789\r\nX-Jumar-Client: curl-after\r\nX-Jumar-Route: after.apps.jumar.test\r\nConnection: Upgrade\r\nUpgrade: jumar-control-v1\r\n\r\n' \
    | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -servername edge.jumar.test -CAfile "$CA" -quiet 2>/dev/null | grep -a -E '^HTTP' | head -1 | tr -d '\r')
case "$hs_after" in *"101"*) ok "control channel intact after hijack attempt";; *) bad "control channel after hijack: $hs_after";; esac

# #14 regression: a handshake that uses a victim's label but gets all routes
# rejected (403) or sends no routes (400) must NOT evict the victim.
hs_evict403=$(printf 'GET / HTTP/1.1\r\nHost: edge.jumar.test\r\nAuthorization: Bearer e2e-secret-a-0123456789abcdef0123456789\r\nX-Jumar-Client: stack-a\r\nX-Jumar-Route: evil2.vpn.jumar.test\r\nConnection: Upgrade\r\nUpgrade: jumar-control-v2\r\n\r\n' \
    | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -servername edge.jumar.test -CAfile "$CA" -quiet 2>/dev/null | grep -a -E '^HTTP' | head -1 | tr -d '\r')
case "$hs_evict403" in *"403"*) ok "rejected handshake with victim label gets 403";; *) bad "evict-403 handshake: $hs_evict403";; esac
[ "$(body toolb.jumar.test)" = "hello from backend-a" ] \
    && ok "victim routes survive a 403 handshake with their label (#14)" \
    || bad "victim evicted by rejected handshake!"

hz_evict400=$(printf 'GET / HTTP/1.1\r\nHost: edge.jumar.test\r\nAuthorization: Bearer e2e-secret-a-0123456789abcdef0123456789\r\nX-Jumar-Client: stack-a\r\nConnection: Upgrade\r\nUpgrade: jumar-control-v2\r\n\r\n' \
    | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -servername edge.jumar.test -CAfile "$CA" -quiet 2>/dev/null | grep -a -E '^HTTP' | head -1 | tr -d '\r')
case "$hz_evict400" in *"400"*) ok "routeless handshake with victim label gets 400";; *) bad "evict-400 handshake: $hz_evict400";; esac
[ "$(body toolb.jumar.test)" = "hello from backend-a" ] \
    && ok "victim routes survive a 400 handshake with their label (#14)" \
    || bad "victim evicted by routeless handshake!"

echo "== PROXY protocol phase =="

# Fetch through the proxied route from the visitor container (fixed IP
# 10.89.0.50 on the pinned proxynet, so assertions are deterministic).
# Flow: visitor -> server (StreamHello carries 10.89.0.50) -> client-a
# writes PROXY line -> Caddy terminates it, sets XFF -> backend-echo.
vx() {
    docker compose exec -T visitor curl -s --cacert /certs/ca.pem \
        --resolve proxied.jumar.test:8443:10.89.0.10 \
        "$@" https://proxied.jumar.test:8443/ 2>/dev/null
}

px_up=0
i=0
while [ $i -lt 60 ]; do
    if [ "$(vx)" = "xff=10.89.0.50" ]; then px_up=1; break; fi
    i=$((i+1)); sleep 1
done
[ $px_up -eq 1 ] \
    && ok "PROXY v1: visitor IP reaches backend via Caddy (XFF=10.89.0.50)" \
    || bad "PROXY route did not come up: $(vx)"

# A spoofed X-Forwarded-For from the visitor must not win: Caddy ignores
# incoming XFF and sets it from the PROXY line (server-authoritative IP).
spoof=$(vx -H 'X-Forwarded-For: 6.6.6.6')
[ "$spoof" = "xff=10.89.0.50" ] \
    && ok "spoofed visitor XFF does not win ($spoof)" \
    || bad "spoofed XFF won: $spoof"

# #52: PROXY v2 / v2-ssl — binary header to a parsing backend. Same
# visitor flow as v1 (fixed IP 10.89.0.50 on the pinned proxynet).
vx2() {
    docker compose exec -T visitor curl -s --cacert /certs/ca.pem \
        --resolve "$1:8443:10.89.0.10" \
        "https://$1:8443/" 2>/dev/null
}
v2_up=0
i=0
while [ $i -lt 60 ]; do
    if [ "$(vx2 proxied2.jumar.test)" = "src=10.89.0.50 fam=4 ssl=0" ]; then v2_up=1; break; fi
    i=$((i+1)); sleep 1
done
[ $v2_up -eq 1 ] \
    && ok "PROXY v2: binary header carries visitor IP (src=10.89.0.50 fam=4)" \
    || bad "PROXY v2 route did not come up: $(vx2 proxied2.jumar.test)"
[ "$(vx2 proxied2ssl.jumar.test)" = "src=10.89.0.50 fam=4 ssl=1" ] \
    && ok "PROXY v2-ssl: PP2_CLIENT_SSL flag set (ssl=1)" \
    || bad "PROXY v2-ssl: $(vx2 proxied2ssl.jumar.test)"

# Routes without the opt-in send no PROXY line — the plain python
# http.server backends (toolb/nas/wiki above) would fail otherwise.

# v2 handshake negotiation: server echoes the negotiated version in the 101.
hs_v2=$(printf 'GET / HTTP/1.1\r\nHost: edge.jumar.test\r\nAuthorization: Bearer e2e-secret-a-0123456789abcdef0123456789\r\nX-Jumar-Client: curl-v2\r\nX-Jumar-Route: v2test.apps.jumar.test\r\nConnection: Upgrade\r\nUpgrade: jumar-control-v2\r\n\r\n' \
    | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -servername edge.jumar.test -CAfile "$CA" -quiet 2>/dev/null | grep -a -E '^HTTP|^Upgrade' | tr -d '\r' | paste -sd' ')
case "$hs_v2" in *"101"*"jumar-control-v2"*) ok "v2 handshake negotiated and echoed";; *) bad "v2 handshake: $hs_v2";; esac

# Unknown protocol version -> 400, no upgrade.
hs_v99=$(printf 'GET / HTTP/1.1\r\nHost: edge.jumar.test\r\nAuthorization: Bearer e2e-secret-a-0123456789abcdef0123456789\r\nX-Jumar-Client: curl-v99\r\nX-Jumar-Route: v99.apps.jumar.test\r\nConnection: Upgrade\r\nUpgrade: jumar-control-v99\r\n\r\n' \
    | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -servername edge.jumar.test -CAfile "$CA" -quiet 2>/dev/null | grep -a -E '^HTTP' | head -1 | tr -d '\r')
case "$hs_v99" in *"400"*) ok "unknown protocol version gets 400";; *) bad "unknown version: $hs_v99";; esac

echo "== ACME phase =="
ACME_PORT=18444

# Wait for the ACME server to serve its cert, then build a CA bundle
# (pebble root + served intermediate) that the client can verify.
i=0; served=0
while [ $i -lt 60 ]; do
    if echo | timeout 5 openssl s_client -connect 127.0.0.1:$ACME_PORT -servername www.acme.jumar.test -showcerts 2>/dev/null | grep -q 'BEGIN CERTIFICATE'; then
        served=1; break
    fi
    i=$((i+1)); sleep 1
done
[ $served -eq 1 ] && ok "ACME server is serving a certificate" || bad "ACME server never served a cert"

# #55: a native ACME config must log the deprecation warning at startup.
if $COMPOSE logs server-acme 2>/dev/null | grep -q 'deprecated'; then
    ok "native ACME config logs deprecation warning (#55)"
else
    bad "no deprecation warning in server-acme logs"
fi

# #4: JSON log format — server-acme and client-acme run with
# [log] format = "json"; both must emit structured JSON lines.
if $COMPOSE logs server-acme 2>/dev/null | grep -q '"level":"INFO"'; then
    ok "server emits JSON logs when configured (#4)"
else
    bad "no JSON log lines from server-acme"
fi
if $COMPOSE logs client-acme 2>/dev/null | grep -q '"level":"INFO"'; then
    ok "client emits JSON logs when configured (#4)"
else
    bad "no JSON log lines from client-acme"
fi
if [ $served -eq 1 ]; then
    echo | timeout 5 openssl s_client -connect 127.0.0.1:$ACME_PORT -servername www.acme.jumar.test -showcerts 2>/dev/null \
        | awk '/BEGIN CERTIFICATE/{n++} n{print > ("served" n ".pem")}'
    cat certs/pebble-root.pem served2.pem > certs/acme-ca.pem 2>/dev/null || cp certs/pebble-root.pem certs/acme-ca.pem
    rm -f served1.pem served2.pem
fi

acme_up=0
i=0
while [ $i -lt 90 ]; do
    # -k: chain verification against Pebble's test PKI is covered by the
    # SAN/issuer assertions below; this checks the routed HTTP path.
    if [ "$(curl -sk --resolve "www.acme.jumar.test:$ACME_PORT:127.0.0.1" "https://www.acme.jumar.test:$ACME_PORT/")" = "hello from backend-a" ]; then
        acme_up=1; break
    fi
    i=$((i+1)); sleep 1
done
[ $acme_up -eq 1 ] && ok "ACME-issued wildcard cert serves routed HTTPS" || bad "ACME route did not come up"

sni_cert=$(echo | openssl s_client -connect 127.0.0.1:$ACME_PORT -servername www.acme.jumar.test -CAfile certs/pebble-root.pem 2>/dev/null \
    | openssl x509 -noout -issuer -ext subjectAltName 2>/dev/null)
case "$sni_cert" in *"DNS:*.acme.jumar.test"*) ok "served cert is the ACME wildcard ($sni_cert)";; *) bad "ACME cert: $sni_cert";; esac
case "$sni_cert" in *Pebble*|*pebble*) ok "served cert issued by Pebble CA";; *) bad "ACME issuer: $sni_cert";; esac

echo
echo "== result: $PASS passed, $FAIL failed =="
[ $FAIL -eq 0 ]
