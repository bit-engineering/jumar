#!/bin/sh
# Local e2e test: brings up the compose topology (server + two client
# stacks with backends), then asserts routing, wildcard authorization,
# SNI certificate selection, unknown-host handling, the v4 control
# channel (handshake layer, live snapshot push, probe-first arbitration)
# and the data plane (PROXY protocol, passthrough) via curl/openssl.
# Wire v4 (#91): registration moved from handshake headers into the
# protobuf control stream, so raw handshake probes assert the handshake
# layer only; registration semantics are unit-tested in
# crates/server/src/register/tests.rs and exercised end-to-end through
# the real clients.
set -u
cd "$(dirname "$0")"

# #237: isolated, self-cleaning runtime state. The mutable client config
# is a TEMP COPY (the tracked fixture is never modified), the compose
# project is named, and an EXIT trap tears everything down even when the
# script is interrupted.
WORK=$(mktemp -d /tmp/jumar-e2e.XXXXXX)
cp client-a.toml "$WORK/client-a.toml"
cp client-a.toml "$WORK/client-a.toml.orig"
export CLIENT_A_TOML="$WORK/client-a.toml"
COMPOSE="docker compose -p jumar-e2e-main"
drip_pid=""
cleanup() {
    [ -n "$drip_pid" ] && kill "$drip_pid" 2>/dev/null
    $COMPOSE down >/dev/null 2>&1
    rm -rf "$WORK"
}
trap cleanup EXIT

CA=certs/ca.pem
PORT=18443
PASS=0
FAIL=0

ok()   { PASS=$((PASS+1)); echo "PASS: $1"; }
bad()  { FAIL=$((FAIL+1)); echo "FAIL: $1"; }

# body <hostname> — fetch a URL through the edge, print body
body() {
    curl -s --max-time 5 --cacert "$CA" --resolve "$1:$PORT:127.0.0.1" "https://$1:$PORT/"
}
# status <hostname> — HTTP status code through the edge
status() {
    curl -s --max-time 5 -o /dev/null -w '%{http_code}' --cacert "$CA" --resolve "$1:$PORT:127.0.0.1" "https://$1:$PORT/"
}

sh gen-certs.sh

echo "== building and starting topology =="
$COMPOSE up -d --build || { echo "compose up failed"; exit 1; }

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

# stack-a tried to register evil.vpn.jumar.test, which is outside its
# grant — rejected in the SnapshotAck and logged by the client (#91)
if $COMPOSE logs client-a 2>/dev/null | grep -q 'not_authorized'; then
    ok "unauthorized hostname rejected (not_authorized)"
else
    bad "no not_authorized rejection in client-a logs"
fi
[ "$(status evil.vpn.jumar.test)" = "000" ] \
    && ok "unauthorized hostname not routable" || bad "evil.vpn.jumar.test routable!"

# SNI certificate selection: the vpn zone must be served by the vpn cert
sni_cn=$(echo | timeout 10 openssl s_client -connect 127.0.0.1:$PORT -servername nas.vpn.jumar.test -CAfile "$CA" 2>/dev/null \
    | openssl x509 -noout -subject 2>/dev/null)
case "$sni_cn" in *"*.vpn.jumar.test"*) ok "SNI selects vpn wildcard cert ($sni_cn)";; *) bad "SNI cert: $sni_cn";; esac

sni_cn2=$(echo | timeout 10 openssl s_client -connect 127.0.0.1:$PORT -servername toolb.jumar.test -CAfile "$CA" 2>/dev/null \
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
ser_before=$(echo | timeout 10 openssl s_client -connect 127.0.0.1:$PORT -servername toolb.jumar.test -CAfile "$CA" 2>/dev/null \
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
    ser_now=$(echo | timeout 10 openssl s_client -connect 127.0.0.1:$PORT -servername toolb.jumar.test -CAfile "$CA" 2>/dev/null \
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
sni_vpn=$(echo | timeout 10 openssl s_client -connect 127.0.0.1:$PORT -servername nas.vpn.jumar.test -CAfile "$CA" 2>/dev/null \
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
$COMPOSE restart client-a >/dev/null 2>&1
i=0; re=0
while [ $i -lt 30 ]; do
    if [ "$(body toolb.jumar.test)" = "hello from backend-a" ]; then re=1; break; fi
    i=$((i+1)); sleep 1
done
[ $re -eq 1 ] && ok "client reconnect re-registers routes" || bad "client reconnect"

# #6/#91: live config reload — rewriting the mounted client config
# (a temp copy, #237) pushes
# a RouteSnapshot on the LIVE control stream: no reconnect, no routing
# gap, and in-flight requests are undisturbed by construction (v4 has no
# eviction anymore). The drip backend answers one byte per second for
# ~11 s, so its request is mid-flight across the reload.
echo "== live config reload phase (#6/#91) =="
[ "$(status newroute.jumar.test)" = "000" ] \
    && ok "newroute not registered before reload" \
    || bad "newroute unexpectedly routable before reload"

conn_lines_before=$($COMPOSE logs server 2>/dev/null | grep -c 'control stream open')
# #237: --max-time bounds the drip request, so the wait below cannot hang.
curl -s --max-time 30 --cacert "$CA" --resolve "drip.jumar.test:$PORT:127.0.0.1" \
    "https://drip.jumar.test:$PORT/" > "$WORK/drip.out" 2>/dev/null &
drip_pid=$!
sleep 2 # let the drip request get mid-flight
cat >> "$CLIENT_A_TOML" << 'EOF'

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
    && ok "live reload registers new route without client restart (#6/#91)" \
    || bad "live reload did not register newroute"
conn_lines_after=$($COMPOSE logs server 2>/dev/null | grep -c 'control stream open')
[ "$conn_lines_after" = "$conn_lines_before" ] \
    && ok "live reload pushed a snapshot on the existing connection (no reconnect, #91)" \
    || bad "live reload reconnected ($conn_lines_before -> $conn_lines_after control streams)"
wait $drip_pid 2>/dev/null
[ "$(cat "$WORK/drip.out")" = "hello drip" ] \
    && ok "in-flight request survived the live reload (#6/#91)" \
    || bad "in-flight request disturbed by reload: $(cat "$WORK/drip.out")"

# WYSIWYG (#91 amendment §5): restoring the original config pushes a
# snapshot WITHOUT newroute — the route is removed, not kept as a hidden
# last-known-good.
cp "$WORK/client-a.toml.orig" "$CLIENT_A_TOML"
gone=0
i=0
while [ $i -lt 40 ]; do
    if [ "$(status newroute.jumar.test)" = "000" ]; then gone=1; break; fi
    i=$((i+1)); sleep 1
done
[ $gone -eq 1 ] \
    && ok "restored config removes the route again (WYSIWYG snapshots, #91)" \
    || bad "newroute still routable after config restore"
sleep 7 # let the client pick up the restored config before later phases

# Control handshake (v4, #91 amendment §2): the HTTP Upgrade carries only
# auth + version negotiation. Registration moved into the protobuf control
# stream, so raw probes assert the handshake layer only; registration
# semantics (grants, conflicts, modes, caps) are unit-tested in
# crates/server/src/register/tests.rs and exercised end-to-end through the
# real clients above.
TK_A=e2e-secret-a-0123456789abcdef0123456789

# Bad token must get 401 (no upgrade).
hs_bad=$(printf 'GET / HTTP/1.1\r\nHost: edge.jumar.test\r\nAuthorization: Bearer wrong\r\nConnection: Upgrade\r\nUpgrade: jumar-control-v4\r\n\r\n' \
    | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -servername edge.jumar.test -CAfile "$CA" -quiet 2>/dev/null | head -1)
case "$hs_bad" in *"401"*) ok "control handshake rejects bad token (401)";; *) bad "bad token handshake: $hs_bad";; esac

# Good token + v4 offer -> 101 echoing jumar-control-v4, and NO route
# results in the response anymore (#91 amendment §2).
hs_ok=$(printf 'GET / HTTP/1.1\r\nHost: edge.jumar.test\r\nAuthorization: Bearer %s\r\nConnection: Upgrade\r\nUpgrade: jumar-control-v4\r\n\r\n' "$TK_A" \
    | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -servername edge.jumar.test -CAfile "$CA" -quiet 2>/dev/null | grep -a -E '^HTTP|^Upgrade|^X-Jumar' | tr -d '\r' | paste -sd' ')
case "$hs_ok" in *"101"*"jumar-control-v4"*) ok "control handshake upgrades (101) and echoes jumar-control-v4";; *) bad "good token handshake: $hs_ok";; esac
case "$hs_ok" in *X-Jumar*) bad "handshake still carries X-Jumar route headers: $hs_ok";; *) ok "handshake carries no route-result headers anymore (#91)";; esac

# Flag day (#91 amendment §7): pre-v4 offers get a clear 400, not a
# cryptic handshake failure.
hs_v3=$(printf 'GET / HTTP/1.1\r\nHost: edge.jumar.test\r\nAuthorization: Bearer %s\r\nConnection: Upgrade\r\nUpgrade: jumar-control-v3\r\n\r\n' "$TK_A" \
    | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -servername edge.jumar.test -CAfile "$CA" -quiet 2>/dev/null | grep -a -E '^HTTP|^X-Jumar-Error' | tr -d '\r' | paste -sd' ')
case "$hs_v3" in *"400"*unsupported*) ok "pre-v4 offer (jumar-control-v3) gets a clear 400 (flag day)";; *) bad "v3 offer: $hs_v3";; esac
hs_v99=$(printf 'GET / HTTP/1.1\r\nHost: edge.jumar.test\r\nAuthorization: Bearer %s\r\nConnection: Upgrade\r\nUpgrade: jumar-control-v99\r\n\r\n' "$TK_A" \
    | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -servername edge.jumar.test -CAfile "$CA" -quiet 2>/dev/null | grep -a -E '^HTTP' | head -1 | tr -d '\r')
case "$hs_v99" in *"400"*) ok "unknown protocol version gets 400";; *) bad "unknown version: $hs_v99";; esac

# Probe-first arbitration (#91 §5): a second client with the SAME label
# (same owner key) must NOT take over — the live incumbent answers the
# probe and the contender is superseded. Run a second jumar-client inside
# the client-a container with stack-a's label and a takeover route.
$COMPOSE exec -T client-a sh -c 'cat > /tmp/evil.toml <<EOF
server_addr = "edge.jumar.test:8443"
client_id = "stack-a"
token = "e2e-secret-a-0123456789abcdef0123456789"
ca_cert = "/etc/jumar/certs/ca.pem"

[[routes]]
edge = "evil-takeover.jumar.test:8443"
backend = "backend-a:3001"
EOF' >/dev/null 2>&1
$COMPOSE exec -d client-a sh -c 'echo $$ > /tmp/evil.pid; exec timeout 30 jumar-client /tmp/evil.toml > /tmp/evil.log 2>&1' >/dev/null 2>&1
# Poll the contender log: connect, Hello, probe answered by the
# incumbent -> superseded (case-insensitive: the client logs
# "rejected (Superseded)").
evil_ok=0
i=0
while [ $i -lt 20 ]; do
    evil_log=$($COMPOSE exec -T client-a sh -c 'cat /tmp/evil.log' 2>/dev/null)
    case "$evil_log" in *superseded*|*Superseded*) evil_ok=1; break;; esac
    i=$((i+1)); sleep 1
done
[ $evil_ok -eq 1 ] \
    && ok "duplicate-label contender is superseded (probe-first arbitration, #91)" \
    || bad "arbitration contender log: $evil_log"
[ "$(body toolb.jumar.test)" = "hello from backend-a" ] \
    && ok "incumbent keeps serving through the takeover attempt (#91)" \
    || bad "incumbent disturbed by takeover attempt!"
[ "$(status evil-takeover.jumar.test)" = "000" ] \
    && ok "contender's route never registered (#91)" \
    || bad "takeover route routable!"
# pkill does not exist in the client image — kill via the PID file.
$COMPOSE exec -T client-a sh -c 'kill "$(cat /tmp/evil.pid 2>/dev/null)" 2>/dev/null; rm -f /tmp/evil.pid /tmp/evil.toml /tmp/evil.log' >/dev/null 2>&1

# ── Arbitration ACCEPT path (#102): a contender that wins arbitration
# (incumbent silent) must be REGISTERED — its snapshots applied and its
# routes serving. Regression test for the "snapshot before registration"
# drop: freeze the incumbent (TCP stays open, probes unanswered), let a
# same-label contender win, then assert its route serves.
echo "== arbitration accept phase (#102) =="
# Backstop sweep for leftover contender processes (primary mechanism is
# the PID file; pkill does not exist in the client image). Never touches
# the main client (jumar-client client-a.toml).
$COMPOSE exec -T client-a sh -c 'for d in /proc/[0-9]*; do
    [ -r "$d/cmdline" ] || continue
    c=$(tr "\0" " " < "$d/cmdline" 2>/dev/null)
    case "$c" in
        *jumar-client\ /tmp/*) kill "${d#/proc/}" 2>/dev/null ;;
    esac
done' >/dev/null 2>&1
$COMPOSE kill -s STOP client-a >/dev/null 2>&1
sleep 8 # server liveness starts detecting the frozen incumbent
$COMPOSE exec -T client-a sh -c 'cat > /tmp/accept.toml <<EOF
server_addr = "edge.jumar.test:8443"
client_id = "stack-a"
token = "e2e-secret-a-0123456789abcdef0123456789"
ca_cert = "/etc/jumar/certs/ca.pem"

[[routes]]
edge = "newroute.jumar.test:8443"
backend = "backend-a:3001"
EOF' >/dev/null 2>&1
$COMPOSE exec -d client-a sh -c 'echo $$ > /tmp/accept.pid; exec timeout 120 jumar-client /tmp/accept.toml > /tmp/accept.log 2>&1' >/dev/null 2>&1
accept_ok=0
i=0
while [ $i -lt 45 ]; do
    if [ "$(body newroute.jumar.test)" = "hello from backend-a" ]; then accept_ok=1; break; fi
    i=$((i+1)); sleep 1
done
[ $accept_ok -eq 1 ] \
    && ok "arbitration winner is registered and serves its routes (#102)" \
    || bad "arbitration winner never served: $($COMPOSE exec -T client-a sh -c 'tail -3 /tmp/accept.log' 2>/dev/null)"
snap_drop=$($COMPOSE logs server 2>/dev/null | grep -c "snapshot before registration")
[ "$snap_drop" -eq 0 ] \
    && ok "no snapshot dropped before registration (#102)" \
    || bad "snapshot-before-registration drop fired ($snap_drop times)"
# Cleanup: kill the contender, thaw the incumbent, wait for re-registration.
$COMPOSE exec -T client-a sh -c 'kill "$(cat /tmp/accept.pid 2>/dev/null)" 2>/dev/null; rm -f /tmp/accept.pid /tmp/accept.toml /tmp/accept.log' >/dev/null 2>&1
$COMPOSE kill -s CONT client-a >/dev/null 2>&1
rec_ok=0
i=0
while [ $i -lt 40 ]; do
    if [ "$(body toolb.jumar.test)" = "hello from backend-a" ]; then rec_ok=1; break; fi
    i=$((i+1)); sleep 1
done
[ $rec_ok -eq 1 ] \
    && ok "incumbent re-registers after the arbitration exercise (#102)" \
    || bad "incumbent did not recover: $(body toolb.jumar.test)"

# ── Arbitration ABORT path (#103): a contender that dies mid-arbitration
# must ABORT it — the incumbent keeps everything. Without the fix the
# death is never reported and the arbitration runs to its deadline.
echo "== arbitration abort phase (#103) =="
# #175/#163: the arbitrator's per-owner-key probe cooldown (one probe per
# liveness_timeout, 15 s default here) rejects duplicate Hellos inside the
# window with "probe cooldown — retry later". The #102 phase's winning
# Hello probed this owner key seconds ago, so the abort-phase contender
# must wait out the cooldown — otherwise its Hello is rejected, no
# arbitration ever starts, and there is nothing to abort. 20 s = 15 s
# cooldown + margin (the last probe predates the #102 recovery check).
sleep 20
aborted_before=$($COMPOSE logs server 2>/dev/null | grep -c "aborted — contender gone")
$COMPOSE kill -s STOP client-a >/dev/null 2>&1 # freeze so the probe goes unanswered
sleep 2
$COMPOSE exec -T client-a sh -c 'cat > /tmp/abort.toml <<EOF
server_addr = "edge.jumar.test:8443"
client_id = "stack-a"
token = "e2e-secret-a-0123456789abcdef0123456789"
ca_cert = "/etc/jumar/certs/ca.pem"

[[routes]]
edge = "newroute.jumar.test:8443"
backend = "backend-a:3001"
EOF' >/dev/null 2>&1
$COMPOSE exec -d client-a sh -c 'echo $$ > /tmp/abort.pid; exec timeout 60 jumar-client /tmp/abort.toml > /tmp/abort.log 2>&1' >/dev/null 2>&1
sleep 4 # arbitration is running (probe unanswered), contender still alive
$COMPOSE exec -T client-a sh -c 'kill "$(cat /tmp/abort.pid 2>/dev/null)" 2>/dev/null' >/dev/null 2>&1
abort_ok=0
i=0
while [ $i -lt 6 ]; do
    aborted_now=$($COMPOSE logs server 2>/dev/null | grep -c "aborted — contender gone")
    if [ "$aborted_now" -gt "$aborted_before" ]; then abort_ok=1; break; fi
    i=$((i+1)); sleep 1
done
[ $abort_ok -eq 1 ] \
    && ok "contender death mid-arbitration aborts it (#103)" \
    || bad "contender death did not abort the arbitration"
$COMPOSE kill -s CONT client-a >/dev/null 2>&1
$COMPOSE exec -T client-a sh -c 'rm -f /tmp/abort.pid /tmp/abort.toml /tmp/abort.log' >/dev/null 2>&1
keep_ok=0
i=0
while [ $i -lt 20 ]; do
    if [ "$(body toolb.jumar.test)" = "hello from backend-a" ]; then keep_ok=1; break; fi
    i=$((i+1)); sleep 1
done
[ $keep_ok -eq 1 ] \
    && ok "incumbent kept its routes through the aborted arbitration (#103)" \
    || bad "incumbent disturbed by the aborted arbitration"

# ── Control-plane resource bounds (#104/#106): a raw yamux probe drives
# adversarial snapshots and a non-reading flood against the real server.
echo "== control-plane resource bounds phase (#104/#106) =="
PROBE="python3 yamux_probe.py"
snap100=$($PROBE snapshot 127.0.0.1 $PORT edge.jumar.test "$TK_A" "$CA" 100 empty 2>&1)
case "$snap100" in
    ACK*OPEN*) ok "100-route snapshot: bounded ack, connection stays up (#104): $snap100" ;;
    *) bad "100-route snapshot: $snap100" ;;
esac
snap300=$($PROBE snapshot 127.0.0.1 $PORT edge.jumar.test "$TK_A" "$CA" 300 empty 2>&1)
case "$snap300" in
    CLOSED*) ok "300-route snapshot beyond the hard cap closes the connection (#104)" ;;
    *) bad "300-route snapshot not closed: $snap300" ;;
esac
echo "$($COMPOSE logs server 2>/dev/null)" | grep -q "hard route cap" \
    && ok "server logged the hard-cap protocol error (#104)" \
    || bad "hard-cap log line missing"
snapvalid=$($PROBE snapshot 127.0.0.1 $PORT edge.jumar.test "$TK_A" "$CA" 100 valid 2>&1)
case "$snapvalid" in
    ACK*OPEN*) ok "100 valid routes: soft cap rejects per-route, connection stays up (#104): $snapvalid" ;;
    *) bad "100 valid routes: $snapvalid" ;;
esac
flood=$($PROBE flood 127.0.0.1 $PORT edge.jumar.test "$TK_A" "$CA" 25 2>&1)
case "$flood" in
    CLOSED*) ok "write-stall guard closes a non-reading peer (#106): $flood" ;;
    *) bad "flood probe: $flood" ;;
esac
echo "$($COMPOSE logs server 2>/dev/null)" | grep -q "write stalled" \
    && ok "server logged the write stall (#106)" \
    || bad "write-stall log line missing"

echo "== PROXY protocol phase =="

# Fetch through the proxied route from the visitor container (fixed IP
# 10.89.0.50 on the pinned proxynet, so assertions are deterministic).
# Flow: visitor -> server (StreamOpenV4 carries 10.89.0.50) -> client-a
# writes PROXY line -> Caddy terminates it, sets XFF -> backend-echo.
vx() {
    $COMPOSE exec -T visitor curl -s --cacert /certs/ca.pem \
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
    $COMPOSE exec -T visitor curl -s --cacert /certs/ca.pem \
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
sni_control=$(printf 'GET / HTTP/1.1\r\nHost: edge.jumar.test\r\nAuthorization: Bearer %s\r\nConnection: Upgrade\r\nUpgrade: jumar-control-v4\r\n\r\n' "$TK_A" \
    | timeout 5 openssl s_client -connect 127.0.0.1:14465 -servername edge.jumar.test -CAfile "$CA" -quiet 2>/dev/null | grep -a -c '101' || true)
[ "$sni_control" = "0" ] \
    && ok "control channel not served on other ports (#83)" \
    || bad "sni control: $sni_control"

# Registration-validation rejections (mode mismatch, no_listener,
# not_authorized, conflicts, caps) moved into the protobuf control stream
# with v4 — they are unit-tested in crates/server/src/register/tests.rs
# and surface end-to-end in the client logs (see the not_authorized check
# above).

# #63: passthrough data plane (v4). client-a registers its port-only
# routes (ports 2525-2527, published as 12525-12527) via RouteSnapshot.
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
    $COMPOSE exec -T visitor curl -s --cacert /certs/ca.pem \
        --resolve "$1:4465:10.89.0.10" \
        "https://$1:4465/" 2>/dev/null
}
sni_ssl=$(vx2sni proxied2ssl.jumar.test | tr -d '\r')
case "$sni_ssl" in *"ssl=1"*) ok "sni listener sets the PROXY v2 SSL flag automatically (#63)";; *) bad "sni ssl flag: $sni_ssl";; esac

# #4: JSON log format — the main server runs with [log] format = "json"
# (server.toml); it must emit structured JSON lines.
if $COMPOSE logs server 2>/dev/null | grep -q '"level":"INFO"'; then
    ok "server emits JSON logs when configured (#4)"
else
    bad "no JSON log lines from server"
fi

echo
echo "== result: $PASS passed, $FAIL failed =="
[ $FAIL -eq 0 ]
