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

echo "== building and starting topology =="
docker compose up -d --build || { echo "compose up failed"; exit 1; }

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

# #83: routing is by SNI only, with strict refusal — an unknown hostname
# whose SNI matches a cert zone completes the handshake but has no route,
# so the edge closes the connection without any HTTP response (the branded
# 404 page was removed with Host-based routing, #83).
[ "$(status unknown.jumar.test)" = "000" ] \
    && ok "unknown hostname -> connection closed, no response (#83)" \
    || bad "unknown hostname status: $(status unknown.jumar.test)"

# #73/#83: an SNI name matching NO certificate zone is refused at the
# handshake — no default-certificate fallback anymore.
refused=$(echo | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -servername notcovered.invalid -CAfile "$CA" 2>&1)
case "$refused" in
    *"alert"*|*"handshake failure"*|*"no peer certificate"*)
        ok "SNI outside all cert zones refused at handshake (#73/#83)";;
    *)
        bad "uncovered SNI not refused: $refused";;
esac

# #83: routing follows SNI, not the Host header — SNI=toolb (backend-a)
# with Host=nas.vpn (backend-b) must reach backend-a.
sni_wins=$(printf 'GET / HTTP/1.0\r\nHost: nas.vpn.jumar.test\r\n\r\n' \
    | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -servername toolb.jumar.test -CAfile "$CA" -quiet 2>/dev/null)
case "$sni_wins" in
    *"hello from backend-a"*) ok "routing follows SNI, not the Host header (#83)";;
    *) bad "SNI/Host routing: $sni_wins";;
esac

# stack-a tried to register evil.vpn.jumar.test, which is outside its grant
if docker compose logs client-a 2>/dev/null | grep -q 'not_authorized'; then
    ok "unauthorized hostname rejected (not_authorized)"
else
    bad "no not_authorized rejection in client-a logs"
fi
[ "$(status evil.vpn.jumar.test)" = "000" ] \
    && ok "unauthorized hostname not routable" || bad "evil.vpn.jumar.test routable!"

# SNI certificate selection: the vpn zone must be served by the vpn cert
sni_cn=$(echo | openssl s_client -connect 127.0.0.1:$PORT -servername nas.vpn.jumar.test -CAfile "$CA" 2>/dev/null \
    | openssl x509 -noout -subject 2>/dev/null)
case "$sni_cn" in *"*.vpn.jumar.test"*) ok "SNI selects vpn wildcard cert ($sni_cn)";; *) bad "SNI cert: $sni_cn";; esac

sni_cn2=$(echo | openssl s_client -connect 127.0.0.1:$PORT -servername toolb.jumar.test -CAfile "$CA" 2>/dev/null \
    | openssl x509 -noout -subject 2>/dev/null)
case "$sni_cn2" in *"*.jumar.test"*) ok "SNI selects main wildcard cert ($sni_cn2)";; *) bad "SNI cert: $sni_cn2";; esac

# #89: no ALPN is advertised. A client offering http/1.1 must get NO
# selection (the old global advertisement selected http/1.1); a client
# offering only h2 must still complete the handshake — rustls 0.23 does
# not abort on ALPN mismatch, it completes with nothing negotiated.
alpn_http=$(echo | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -servername toolb.jumar.test -CAfile "$CA" -alpn http/1.1 2>&1)
case "$alpn_http" in
    *"No ALPN negotiated"*) ok "no ALPN advertised: http/1.1 offer gets no selection (#89)";;
    *) bad "ALPN still advertised: $(echo "$alpn_http" | grep -i 'ALPN' | head -2)";;
esac
alpn_h2=$(echo | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -servername toolb.jumar.test -CAfile "$CA" -alpn h2 2>&1)
case "$alpn_h2" in
    *"No ALPN negotiated"*) ok "ALPN h2-only client: handshake completes, nothing negotiated (#89)";;
    *) bad "ALPN h2-only client handshake failed: $(echo "$alpn_h2" | grep -i 'alert\|error' | head -2)";;
esac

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
[ "$(status newroute.jumar.test)" = "000" ] \
    && ok "newroute not registered before reload" \
    || bad "newroute unexpectedly routable before reload"

cp client-a.toml /tmp/client-a.toml.orig
curl -s --cacert "$CA" --resolve "drip.jumar.test:$PORT:127.0.0.1" \
    "https://drip.jumar.test:$PORT/" > /tmp/drip.out 2>/dev/null &
drip_pid=$!
sleep 2 # let the drip request get mid-flight
cat >> client-a.toml << 'EOF'

[[routes]]
edge = "newroute.jumar.test:8443"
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

# A route already owned by another client → conflict. #66: the key is
# (port, hostname), so the contender must name the exact held key.
hs_conf=$(printf 'GET / HTTP/1.1\r\nHost: edge.jumar.test\r\nAuthorization: Bearer e2e-secret-a-0123456789abcdef0123456789\r\nX-Jumar-Client: curl-conflict\r\nX-Jumar-Route: toolb.jumar.test:8443\r\nConnection: Upgrade\r\nUpgrade: jumar-control-v3\r\n\r\n' \
    | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -servername edge.jumar.test -CAfile "$CA" -quiet 2>/dev/null | grep -a -E '^X-Jumar-Rejected' | tr -d '\r')
case "$hs_conf" in *toolb.jumar.test:8443:conflict*) ok "owned route is conflict-protected across clients";; *) bad "conflict test: $hs_conf";; esac

# #58: ownership is (principal, label). Token B (a different principal)
# using stack-a's label is a DIFFERENT owner: registering a free granted
# host must not evict stack-a (label-only ownership would have).
hs_xfree=$(printf 'GET / HTTP/1.1\r\nHost: edge.jumar.test\r\nAuthorization: Bearer e2e-secret-b-0123456789abcdef0123456789\r\nX-Jumar-Client: stack-a\r\nX-Jumar-Route: other.vpn.jumar.test:8443\r\nConnection: Upgrade\r\nUpgrade: jumar-control-v3\r\n\r\n' \
    | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -servername edge.jumar.test -CAfile "$CA" -quiet 2>/dev/null | grep -a -E '^HTTP|^X-Jumar' | tr -d '\r' | paste -sd' ')
case "$hs_xfree" in *"101"*X-Jumar-Accepted*other.vpn.jumar.test*) ok "cross-principal same-label registration of a free host accepted (#58)";; *) bad "cross-principal free registration: $hs_xfree";; esac
[ "$(body toolb.jumar.test)" = "hello from backend-a" ] \
    && ok "victim routes survive cross-principal same-label registration (#58)" \
    || bad "victim evicted by cross-principal registration!"

# ... and registering the victim's own host (granted to B for this test)
# must conflict instead of evicting.
hs_xconf=$(printf 'GET / HTTP/1.1\r\nHost: edge.jumar.test\r\nAuthorization: Bearer e2e-secret-b-0123456789abcdef0123456789\r\nX-Jumar-Client: stack-a\r\nX-Jumar-Route: toolb.jumar.test:8443\r\nConnection: Upgrade\r\nUpgrade: jumar-control-v3\r\n\r\n' \
    | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -servername edge.jumar.test -CAfile "$CA" -quiet 2>/dev/null | grep -a -E '^HTTP|^X-Jumar-Rejected' | tr -d '\r' | paste -sd' ')
case "$hs_xconf" in *"403"*toolb.jumar.test:8443:conflict*) ok "cross-principal same-label registration of an owned host conflicts (#58)";; *) bad "cross-principal conflict: $hs_xconf";; esac
[ "$(body toolb.jumar.test)" = "hello from backend-a" ] \
    && ok "victim routes survive cross-principal conflict (#58)" \
    || bad "victim evicted by cross-principal conflict!"

# All routes rejected → 403, no upgrade.
hs_403=$(printf 'GET / HTTP/1.1\r\nHost: edge.jumar.test\r\nAuthorization: Bearer e2e-secret-a-0123456789abcdef0123456789\r\nX-Jumar-Client: curl-403\r\nX-Jumar-Route: evil.vpn.jumar.test\r\nConnection: Upgrade\r\nUpgrade: jumar-control-v1\r\n\r\n' \
    | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -servername edge.jumar.test -CAfile "$CA" -quiet 2>/dev/null | grep -a -E '^HTTP|^X-Jumar-Rejected' | tr -d '\r' | paste -sd' ')
case "$hs_403" in *"403"*evil.vpn.jumar.test:443:not_authorized*) ok "all-rejected route set gets 403, no upgrade";; *) bad "403 test: $hs_403";; esac

# Reserved control address cannot be registered even when granted. #66:
# the control route is the (port, hostname) key, so the attempt must name
# the exact control key.
hs_res=$(printf 'GET / HTTP/1.1\r\nHost: edge.jumar.test\r\nAuthorization: Bearer e2e-secret-c-0123456789abcdef0123456789\r\nX-Jumar-Client: curl-res\r\nX-Jumar-Route: edge.jumar.test:8443\r\nConnection: Upgrade\r\nUpgrade: jumar-control-v3\r\n\r\n' \
    | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -servername edge.jumar.test -CAfile "$CA" -quiet 2>/dev/null | grep -a -E '^X-Jumar-Rejected' | tr -d '\r')
case "$hs_res" in *edge.jumar.test:8443:conflict*) ok "control address is conflict-protected";; *) bad "control host registration: $hs_res";; esac

# Hijack attempt: any label trying to register the control key gets a
# conflict (internal owner is None, never equal to an external Some(label)).
hs_hijack=$(printf 'GET / HTTP/1.1\r\nHost: edge.jumar.test\r\nAuthorization: Bearer e2e-secret-c-0123456789abcdef0123456789\r\nX-Jumar-Client: __control__\r\nX-Jumar-Route: edge.jumar.test:8443\r\nConnection: Upgrade\r\nUpgrade: jumar-control-v3\r\n\r\n' \
    | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -servername edge.jumar.test -CAfile "$CA" -quiet 2>/dev/null | grep -a -E '^HTTP|^X-Jumar-Rejected' | tr -d '\r' | paste -sd' ')
case "$hs_hijack" in *"403"*edge.jumar.test:8443:conflict*) ok "control host hijack via label gets 403 conflict";; *) bad "hijack attempt: $hs_hijack";; esac

# Missing X-Jumar-Client label → 400, no upgrade.
hs_nolabel=$(printf 'GET / HTTP/1.1\r\nHost: edge.jumar.test\r\nAuthorization: Bearer e2e-secret-a-0123456789abcdef0123456789\r\nX-Jumar-Route: toolb.jumar.test\r\nConnection: Upgrade\r\nUpgrade: jumar-control-v1\r\n\r\n' \
    | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -servername edge.jumar.test -CAfile "$CA" -quiet 2>/dev/null | grep -a -E '^HTTP' | head -1 | tr -d '\r')
case "$hs_nolabel" in *"400"*) ok "missing X-Jumar-Client label gets 400";; *) bad "missing label: $hs_nolabel";; esac

# #70: labels are capped at 128 bytes — a longer one gets 400, not a
# 64 KiB allocation pinned in the routing table per route.
long_label=$(printf 'a%.0s' $(seq 1 129))
hs_longlabel=$(printf 'GET / HTTP/1.1\r\nHost: edge.jumar.test\r\nAuthorization: Bearer e2e-secret-a-0123456789abcdef0123456789\r\nX-Jumar-Client: %s\r\nX-Jumar-Route: toolb.jumar.test\r\nConnection: Upgrade\r\nUpgrade: jumar-control-v1\r\n\r\n' "$long_label" \
    | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -servername edge.jumar.test -CAfile "$CA" -quiet 2>/dev/null | grep -a -E '^HTTP' | head -1 | tr -d '\r')
case "$hs_longlabel" in *"400"*) ok "over-long client label (129 bytes) gets 400 (#70)";; *) bad "over-long label: $hs_longlabel";; esac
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

# #61/#66: v3 wire protocol — port-only route registration via raw
# handshakes. These use dedicated passthrough ports (2531-2533, granted to
# token A) so they cannot collide with the real client-a's routes
# (2525-2527). #66: port-only routes go out as `X-Jumar-Route: :port`.
TK_A=e2e-secret-a-0123456789abcdef0123456789

# v3 + port-only route -> 101, version echoed, route accepted as :port.
hs_v3tcp=$(printf 'GET / HTTP/1.1\r\nHost: edge.jumar.test\r\nAuthorization: Bearer %s\r\nX-Jumar-Client: curl-v3tcp\r\nX-Jumar-Route: :2531\r\nConnection: Upgrade\r\nUpgrade: jumar-control-v3\r\n\r\n' "$TK_A" \
    | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -servername edge.jumar.test -CAfile "$CA" -quiet 2>/dev/null | grep -a -E '^HTTP|^Upgrade|^X-Jumar' | tr -d '\r' | paste -sd' ')
case "$hs_v3tcp" in *"101"*"jumar-control-v3"*":2531"*) ok "v3 handshake registers port-only route :2531 (#61/#66)";; *) bad "v3 TCP handshake: $hs_v3tcp";; esac

# v3 + hostname route still works (v3 is a superset of v2); a bare
# hostname maps to port 443 (#66 default).
hs_v3host=$(printf 'GET / HTTP/1.1\r\nHost: edge.jumar.test\r\nAuthorization: Bearer %s\r\nX-Jumar-Client: curl-v3host\r\nX-Jumar-Route: v3test.apps.jumar.test\r\nConnection: Upgrade\r\nUpgrade: jumar-control-v3\r\n\r\n' "$TK_A" \
    | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -servername edge.jumar.test -CAfile "$CA" -quiet 2>/dev/null | grep -a -E '^HTTP|^X-Jumar-Accepted' | tr -d '\r' | paste -sd' ')
case "$hs_v3host" in *"101"*"v3test.apps.jumar.test:443"*) ok "v3 handshake registers hostname route, bare host defaults to :443 (#66)";; *) bad "v3 hostname handshake: $hs_v3host";; esac

# Port-only routes on pre-v3 connections -> 403 with a clear per-route
# reason (pre-v3 frames cannot represent them, #66).
hs_v2tcp=$(printf 'GET / HTTP/1.1\r\nHost: edge.jumar.test\r\nAuthorization: Bearer %s\r\nX-Jumar-Client: curl-v2tcp\r\nX-Jumar-Route: :2531\r\nConnection: Upgrade\r\nUpgrade: jumar-control-v2\r\n\r\n' "$TK_A" \
    | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -servername edge.jumar.test -CAfile "$CA" -quiet 2>/dev/null | grep -a -E '^HTTP|^X-Jumar-Rejected' | tr -d '\r' | paste -sd' ')
case "$hs_v2tcp" in *"403"*":2531:requires_v3"*) ok "port-only route on v2 connection rejected with clear reason (#66)";; *) bad "v2 TCP handshake: $hs_v2tcp";; esac

hs_v1tcp=$(printf 'GET / HTTP/1.1\r\nHost: edge.jumar.test\r\nAuthorization: Bearer %s\r\nX-Jumar-Client: curl-v1tcp\r\nX-Jumar-Route: :2531\r\nConnection: Upgrade\r\nUpgrade: jumar-control-v1\r\n\r\n' "$TK_A" \
    | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -servername edge.jumar.test -CAfile "$CA" -quiet 2>/dev/null | grep -a -E '^HTTP|^X-Jumar-Rejected' | tr -d '\r' | paste -sd' ')
case "$hs_v1tcp" in *"403"*":2531:requires_v3"*) ok "port-only route on v1 connection rejected with clear reason (#66)";; *) bad "v1 TCP handshake: $hs_v1tcp";; esac

# Malformed route header -> 403, raw request echoed in X-Jumar-Rejected.
hs_v3badport=$(printf 'GET / HTTP/1.1\r\nHost: edge.jumar.test\r\nAuthorization: Bearer %s\r\nX-Jumar-Client: curl-v3badport\r\nX-Jumar-Route: :abc\r\nConnection: Upgrade\r\nUpgrade: jumar-control-v3\r\n\r\n' "$TK_A" \
    | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -servername edge.jumar.test -CAfile "$CA" -quiet 2>/dev/null | grep -a -E '^HTTP|^X-Jumar-Rejected' | tr -d '\r' | paste -sd' ')
case "$hs_v3badport" in *"403"*":abc:invalid_route"*) ok "malformed route header rejected (#66)";; *) bad "v3 bad port: $hs_v3badport";; esac

# Port conflict across owners: the holder keeps its connection open in
# the background so the route stays registered during the contender
# handshake (same principal, different label -> different owner).
(printf 'GET / HTTP/1.1\r\nHost: edge.jumar.test\r\nAuthorization: Bearer %s\r\nX-Jumar-Client: tcp-hold\r\nX-Jumar-Route: :2532\r\nConnection: Upgrade\r\nUpgrade: jumar-control-v3\r\n\r\n' "$TK_A"; sleep 8) \
    | timeout 12 openssl s_client -connect 127.0.0.1:$PORT -servername edge.jumar.test -CAfile "$CA" -quiet >/dev/null 2>&1 &
holder=$!
sleep 1
hs_tcpconf=$(printf 'GET / HTTP/1.1\r\nHost: edge.jumar.test\r\nAuthorization: Bearer %s\r\nX-Jumar-Client: tcp-other\r\nX-Jumar-Route: :2532\r\nConnection: Upgrade\r\nUpgrade: jumar-control-v3\r\n\r\n' "$TK_A" \
    | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -servername edge.jumar.test -CAfile "$CA" -quiet 2>/dev/null | grep -a -E '^HTTP|^X-Jumar-Rejected' | tr -d '\r' | paste -sd' ')
case "$hs_tcpconf" in *"403"*":2532:conflict"*) ok "port-only route conflict across owners rejected (#61/#66)";; *) bad "TCP conflict: $hs_tcpconf";; esac
kill $holder 2>/dev/null; wait $holder 2>/dev/null || true

# Last-one-wins applies to port-only routes too: the same owner
# reconnecting replaces its registration (evicts the holder's connection).
(printf 'GET / HTTP/1.1\r\nHost: edge.jumar.test\r\nAuthorization: Bearer %s\r\nX-Jumar-Client: tcp-evict\r\nX-Jumar-Route: :2533\r\nConnection: Upgrade\r\nUpgrade: jumar-control-v3\r\n\r\n' "$TK_A"; sleep 8) \
    | timeout 12 openssl s_client -connect 127.0.0.1:$PORT -servername edge.jumar.test -CAfile "$CA" -quiet >/dev/null 2>&1 &
holder2=$!
sleep 1
hs_tcpevict=$(printf 'GET / HTTP/1.1\r\nHost: edge.jumar.test\r\nAuthorization: Bearer %s\r\nX-Jumar-Client: tcp-evict\r\nX-Jumar-Route: :2533\r\nConnection: Upgrade\r\nUpgrade: jumar-control-v3\r\n\r\n' "$TK_A" \
    | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -servername edge.jumar.test -CAfile "$CA" -quiet 2>/dev/null | grep -a -E '^HTTP|^X-Jumar-Accepted' | tr -d '\r' | paste -sd' ')
case "$hs_tcpevict" in *"101"*":2533"*) ok "same-owner port-only re-registration evicts, last wins (#61/#66)";; *) bad "TCP eviction: $hs_tcpevict";; esac
kill $holder2 2>/dev/null; wait $holder2 2>/dev/null || true

# #66: routes are keyed by (port, hostname) — the same hostname must be
# registered on each port explicitly; there is no cross-port transparency.
# client-a registers toolb on 8443, 8444 and 4465 (client-a.toml).
body2=$(curl -s --cacert "$CA" --resolve "toolb.jumar.test:18444:127.0.0.1" "https://toolb.jumar.test:18444/")
[ "$body2" = "hello from backend-a" ] \
    && ok "same hostname explicitly registered on a second TLS port routes there (#66)" \
    || bad "second TLS port: $body2"

# ... while a hostname registered only on :8443 does NOT answer on :8444.
wiki2=$(curl -s -o /dev/null -w '%{http_code}' --cacert "$CA" --resolve "wiki.apps.jumar.test:18444:127.0.0.1" "https://wiki.apps.jumar.test:18444/")
[ "$wiki2" = "000" ] \
    && ok "hostname registered only on :8443 does not route on :8444 (no transparency) (#66)" \
    || bad "cross-port transparency still present: $wiki2"

# #62/#66: sni-mode listener — TLS terminated at the edge, routed by SNI
# name under the (port, hostname) key. client-a registers toolb on the
# sni port explicitly (client-a.toml).
sni_body=$(printf 'GET / HTTP/1.0\r\nHost: toolb.jumar.test\r\n\r\n' \
    | timeout 5 openssl s_client -connect 127.0.0.1:14465 -servername toolb.jumar.test -CAfile "$CA" -quiet 2>/dev/null)
case "$sni_body" in *"hello from backend-a"*) ok "sni-mode port routes by SNI name (#62)";; *) bad "sni routing: $sni_body";; esac

# #62: sni-mode port with an unregistered (but cert-covered) name closes
# the connection without a response.
sni_unknown=$(printf 'GET / HTTP/1.0\r\n\r\n' \
    | timeout 5 openssl s_client -connect 127.0.0.1:14465 -servername unknown.jumar.test -CAfile "$CA" -quiet 2>/dev/null)
[ -z "$sni_unknown" ] \
    && ok "sni-mode port closes unregistered names (#62)" \
    || bad "sni unknown host: $sni_unknown"

# #83: the control channel is served only on its configured port — on any
# other port the SNI lookup for the control hostname simply misses.
sni_control=$(printf 'GET / HTTP/1.1\r\nHost: edge.jumar.test\r\nAuthorization: Bearer %s\r\nX-Jumar-Client: curl-snictrl\r\nX-Jumar-Route: x.apps.jumar.test\r\nConnection: Upgrade\r\nUpgrade: jumar-control-v2\r\n\r\n' "$TK_A" \
    | timeout 5 openssl s_client -connect 127.0.0.1:14465 -servername edge.jumar.test -CAfile "$CA" -quiet 2>/dev/null | grep -a -c '101' || true)
[ "$sni_control" = "0" ] \
    && ok "control channel not served on other ports (#83)" \
    || bad "sni control: $sni_control"

# #66/#83: port-only route on an sni-mode (host-routed) port -> 403 naming
# the configured mode (a port-only key could never match there).
hs_modemismatch=$(printf 'GET / HTTP/1.1\r\nHost: edge.jumar.test\r\nAuthorization: Bearer %s\r\nX-Jumar-Client: curl-mode\r\nX-Jumar-Route: :8443\r\nConnection: Upgrade\r\nUpgrade: jumar-control-v3\r\n\r\n' "$TK_A" \
    | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -servername edge.jumar.test -CAfile "$CA" -quiet 2>/dev/null | grep -a -E '^HTTP|^X-Jumar-Rejected' | tr -d '\r' | paste -sd' ')
case "$hs_modemismatch" in *"403"*":8443:mode_sni"*) ok "port-only route on sni-mode port rejected with mode (#66/#83)";; *) bad "mode mismatch: $hs_modemismatch";; esac

# #66: hostname route on a passthrough port -> 403 mode_passthrough (no
# hostname is ever extracted there, so the key could never match).
hs_hostonpassthrough=$(printf 'GET / HTTP/1.1\r\nHost: edge.jumar.test\r\nAuthorization: Bearer %s\r\nX-Jumar-Client: curl-hp\r\nX-Jumar-Route: x.apps.jumar.test:2531\r\nConnection: Upgrade\r\nUpgrade: jumar-control-v3\r\n\r\n' "$TK_A" \
    | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -servername edge.jumar.test -CAfile "$CA" -quiet 2>/dev/null | grep -a -E '^HTTP|^X-Jumar-Rejected' | tr -d '\r' | paste -sd' ')
case "$hs_hostonpassthrough" in *"403"*"x.apps.jumar.test:2531:mode_passthrough"*) ok "hostname route on passthrough port rejected with mode (#66)";; *) bad "host-on-passthrough: $hs_hostonpassthrough";; esac

# #66: port-only route on an sni-mode port -> 403 mode_sni.
hs_portonsni=$(printf 'GET / HTTP/1.1\r\nHost: edge.jumar.test\r\nAuthorization: Bearer %s\r\nX-Jumar-Client: curl-ps\r\nX-Jumar-Route: :4465\r\nConnection: Upgrade\r\nUpgrade: jumar-control-v3\r\n\r\n' "$TK_A" \
    | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -servername edge.jumar.test -CAfile "$CA" -quiet 2>/dev/null | grep -a -E '^HTTP|^X-Jumar-Rejected' | tr -d '\r' | paste -sd' ')
case "$hs_portonsni" in *"403"*":4465:mode_sni"*) ok "port-only route on sni-mode port rejected with mode (#66)";; *) bad "port-on-sni: $hs_portonsni";; esac

# #62/#66: route on an unconfigured port -> 403 no_listener.
hs_nolistener=$(printf 'GET / HTTP/1.1\r\nHost: edge.jumar.test\r\nAuthorization: Bearer %s\r\nX-Jumar-Client: curl-nolistener\r\nX-Jumar-Route: :9999\r\nConnection: Upgrade\r\nUpgrade: jumar-control-v3\r\n\r\n' "$TK_A" \
    | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -servername edge.jumar.test -CAfile "$CA" -quiet 2>/dev/null | grep -a -E '^HTTP|^X-Jumar-Rejected' | tr -d '\r' | paste -sd' ')
case "$hs_nolistener" in *"403"*":9999:no_listener"*) ok "route on unconfigured port rejected (#62/#66)";; *) bad "no listener: $hs_nolistener";; esac

# #62/#66: port-only route without a port grant -> 403 not_authorized
# (token C has no allowed_tcp_ports).
TK_C=e2e-secret-c-0123456789abcdef0123456789
hs_noauthz=$(printf 'GET / HTTP/1.1\r\nHost: edge.jumar.test\r\nAuthorization: Bearer %s\r\nX-Jumar-Client: curl-noauthz\r\nX-Jumar-Route: :2525\r\nConnection: Upgrade\r\nUpgrade: jumar-control-v3\r\n\r\n' "$TK_C" \
    | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -servername edge.jumar.test -CAfile "$CA" -quiet 2>/dev/null | grep -a -E '^HTTP|^X-Jumar-Rejected' | tr -d '\r' | paste -sd' ')
case "$hs_noauthz" in *"403"*":2525:not_authorized"*) ok "port-only route without port grant rejected (#62/#66)";; *) bad "no authz: $hs_noauthz";; esac

# #63: client v3 — passthrough data plane. client-a now offers
# jumar-control-v3 and registers its port-only routes (ports 2525-2527,
# published as 12525-12527).
tcp_up=0
i=0
while [ $i -lt 30 ]; do
    if printf 'ping-63\n' | python3 tcp_probe.py 12525 | grep -q 'ping-63'; then tcp_up=1; break; fi
    i=$((i+1)); sleep 1
done
[ $tcp_up -eq 1 ] \
    && ok "passthrough port roundtrips raw TCP to the backend (#63)" \
    || bad "passthrough roundtrip failed"

# #63: PROXY v1 over passthrough — the echo backend returns the prepended
# line, so the visitor sees it; the destination port is the frame's edge
# port (2526), not the control port.
proxy_line=$(printf 'ping\n' | python3 tcp_probe.py 12526 | head -1 | tr -d '\r')
case "$proxy_line" in "PROXY TCP4 "*" 2526") ok "PROXY v1 over passthrough carries visitor IP and edge port (#63)";; *) bad "PROXY v1 passthrough: $proxy_line";; esac

# #63: v2-ssl over passthrough must NOT set the SSL flag — TLS is
# end-to-end there, the backend terminates it itself (proxyv2.py reports
# ssl=0). The flag follows the frame's tls_terminated, not the config.
v2p=$(printf 'GET / HTTP/1.0\r\n\r\n' | python3 tcp_probe.py 12527 | grep -a 'src=' | tr -d '\r')
case "$v2p" in *"ssl=0"*) ok "v2-ssl over passthrough emits no SSL flag (TLS end-to-end) (#63)";; *) bad "v2-ssl passthrough: $v2p";; esac

# #63: sni listener + v2-ssl route -> the SSL flag IS set automatically
# from the frame's tls_terminated (the edge terminated the visitor's TLS).
vx2sni() {
    docker compose exec -T visitor curl -s --cacert /certs/ca.pem \
        --resolve "$1:4465:10.89.0.10" \
        "https://$1:4465/" 2>/dev/null
}
sni_ssl=$(vx2sni proxied2ssl.jumar.test | tr -d '\r')
case "$sni_ssl" in *"ssl=1"*) ok "sni listener sets the PROXY v2 SSL flag automatically (#63)";; *) bad "sni ssl flag: $sni_ssl";; esac

# #4: JSON log format — the main server runs with [log] format = "json"
# (server.toml); it must emit structured JSON lines.
if docker compose logs server 2>/dev/null | grep -q '"level":"INFO"'; then
    ok "server emits JSON logs when configured (#4)"
else
    bad "no JSON log lines from server"
fi

echo
echo "== result: $PASS passed, $FAIL failed =="
[ $FAIL -eq 0 ]
