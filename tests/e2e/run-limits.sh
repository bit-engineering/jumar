#!/bin/sh
# Edge-limits e2e test (issues #13, #3, #5, #201): brings up two jumar
# servers with aggressive limits (docker-compose.limits.yml, self-contained)
# and asserts slowloris deadlines, per-IP connection limits, per-source
# and per-client stream limits, auth-failure throttling, and token-bucket
# rate limits.
# Run standalone: sh run-limits.sh  (do not run concurrently with run.sh)
set -u
cd "$(dirname "$0")"

CA=certs/ca.pem
PASS=0
FAIL=0

ok()   { PASS=$((PASS+1)); echo "PASS: $1"; }
bad()  { FAIL=$((FAIL+1)); echo "FAIL: $1"; }

# handshake <port> <servername> <token> [extra-headers]
# Prints the first HTTP status line of the control handshake response.
# v4 (#91): the handshake carries auth + version negotiation only — no
# client label or route headers anymore. A VALID handshake answers 101 and
# the server then holds the connection open waiting for a Hello on the
# control stream; `openssl -quiet` implies -ign_eof, so a piped probe would
# linger until the timeout — and the wait let the token bucket refill
# between probes, masking the rate limit in section F. The probe therefore
# closes the connection itself as soon as the status line arrived (poll +
# kill, bounded at 5s like the old timeout).
handshake() {
    req=$(mktemp /tmp/jumar-req.XXXXXX)
    out=$(mktemp /tmp/jumar-hs.XXXXXX)
    printf 'GET / HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\nConnection: Upgrade\r\nUpgrade: jumar-control-v4\r\n%b\r\n' \
        "$2" "$3" "${4:-}" > "$req"
    openssl s_client -connect "127.0.0.1:$1" -servername "$2" -CAfile "$CA" -quiet \
        < "$req" > "$out" 2>/dev/null &
    pid=$!
    i=0; line=
    while [ $i -lt 50 ]; do
        line=$(grep -a -E '^HTTP' "$out" 2>/dev/null | head -1 | tr -d '\r')
        [ -n "$line" ] && break
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.1
        i=$((i+1))
    done
    kill "$pid" 2>/dev/null
    wait "$pid" 2>/dev/null
    rm -f "$req" "$out"
    printf '%s\n' "$line"
}

sh gen-certs.sh
# #237: named project + EXIT trap — interruption must not leave containers
# or temp files behind.
COMPOSE="docker compose -p jumar-e2e-limits -f docker-compose.limits.yml"
cleanup() {
    $COMPOSE down >/dev/null 2>&1
    rm -f /tmp/jumar-lim-*.out /tmp/jumar-lim-*.code /tmp/jumar-req.* /tmp/jumar-hs.*
}
trap cleanup EXIT

echo "== building and starting limits topology =="
$COMPOSE down >/dev/null 2>&1
$COMPOSE up -d --build || { echo "compose up failed"; exit 1; }

echo "== waiting for client-limits and client-ipcap to register =="
up=0
i=0
while [ $i -lt 60 ]; do
    if $COMPOSE logs client-limits 2>/dev/null | grep -q 'registered: slow.apps.jumar.test' \
        && $COMPOSE logs client-ipcap 2>/dev/null | grep -q 'registered: slow.apps.jumar.test'; then
        up=1; break
    fi
    i=$((i+1)); sleep 1
done
[ $up -eq 1 ] && ok "limits topology up, both client routes registered" || { bad "clients did not register"; echo "== result: $PASS passed, $FAIL failed =="; exit 1; }

LIM=18445   # server-limits: connection/stream/deadline/auth-failure limits
RAT=18446   # server-ratelimit: token-bucket rate limits

echo "== assertions: server-limits =="

# A. Slowloris header deadline: #83 — data routes pipe raw from the first
# byte, so the only header-reading path left is the CONTROL handshake.
# Drip-feed a control handshake, pause past the 3s total handshake
# deadline (TLS + headers share ONE budget, #176 step 4), then complete
# it. The server must have closed the connection (no 401/400), not
# waited for the complete headers.
slow_resp=$( { printf 'GET / HTTP/1.1\r\nHost: edge-limits.jumar.test\r\n'; sleep 5; printf 'X-A: b\r\n\r\n'; sleep 1; } \
    | timeout 8 openssl s_client -connect 127.0.0.1:$LIM -servername edge-limits.jumar.test -CAfile "$CA" -quiet 2>/dev/null )
[ -z "$slow_resp" ] \
    && ok "slowloris drip cut at the total handshake deadline (control handshake)" \
    || bad "slowloris connection survived the deadline: $slow_resp"

# B. TLS handshake timeout: stall the handshake with a partial ClientHello;
# the server must close the connection after handshake_timeout_secs (3s).
tls_stall=$(python3 - << 'EOF'
import socket, time
s = socket.create_connection(("127.0.0.1", 18445), timeout=5)
s.send(b"\x16\x03\x01\x00\x2f")  # partial TLS record
time.sleep(4)                     # server deadline is 3s
s.settimeout(2)
try:
    closed = s.recv(1) == b""
except (ConnectionResetError, BrokenPipeError):
    closed = True
except socket.timeout:
    closed = False
print("closed" if closed else "open")
EOF
)
[ "$tls_stall" = "closed" ] \
    && ok "stalled TLS handshake closed at the handshake deadline" \
    || bad "stalled TLS handshake still open: $tls_stall"

# C. Per-IP concurrent connection limit (derived 2×V = 6, #176 step 4):
# hold 6 connections open at the TLS handshake (partial ClientHello —
# each holds its connection slot until the 3s handshake deadline; #83:
# data routes no longer read headers, so the hold happens at the
# handshake layer). A 7th handshake attempt must be dropped before TLS
# (no response line). The derived handshake cap (2×C = 8) is deliberately
# higher, so this isolates the CONNECTION cap.
python3 - << 'EOF' &
import socket, time
socks = []
for _ in range(6):
    s = socket.create_connection(("127.0.0.1", 18445), timeout=5)
    s.send(b"\x16\x03\x01\x00\x2f")  # partial TLS record
    socks.append(s)
time.sleep(6)  # server handshake deadline is 3s
for s in socks:
    s.close()
EOF
holder=$!
sleep 2
sixth=$(handshake $LIM edge-limits.jumar.test wrong-token)
wait $holder 2>/dev/null
case "$sixth" in
    "") ok "7th concurrent connection from one IP dropped (derived cap 2×V = 6)";;
    *) bad "7th concurrent connection got through: $sixth";;
esac

# D. Per-source stream budget (derived max(4, V/8) = 4 with V=3, #201/
# #176 step 4): five concurrent requests to the slow backend (5s each)
# from the one gateway source IP — four succeed, the fifth is refused
# by the PER-SOURCE cap (the derived pool 4×V = 12 has room, so the
# refusal proves the per-source cap). Under knob derivation the
# per-source cap always binds before the pool for a single source, so
# the pool cap itself cannot be isolated from one gateway IP.
rm -f /tmp/jumar-lim-*.out /tmp/jumar-lim-*.code
for i in 1 2 3 4 5; do
    curl -s --max-time 15 --cacert "$CA" --resolve "slow.apps.jumar.test:$LIM:127.0.0.1" \
        -o "/tmp/jumar-lim-$i.out" -w '%{http_code}' "https://slow.apps.jumar.test:$LIM/" \
        > "/tmp/jumar-lim-$i.code" 2>/dev/null &
done
wait
ok_count=$(grep -l 'slow ok' /tmp/jumar-lim-*.out 2>/dev/null | wc -l)
code_503=$(grep -l 503 /tmp/jumar-lim-*.code 2>/dev/null | wc -l)
[ "$ok_count" -eq 4 ] && [ "$code_503" -eq 1 ] \
    && ok "per-source stream budget: 4 of 5 concurrent served, 1 got 503 (derived cap max(4, V/8) = 4)" \
    || bad "per-source stream budget: ok=$ok_count 503=$code_503 (codes: $(cat /tmp/jumar-lim-*.code 2>/dev/null | tr '\n' ' '))"
rm -f /tmp/jumar-lim-*.out /tmp/jumar-lim-*.code

# E. Auth-failure throttling (FIXED constants 5 failures / 60 s, #252):
# five bad tokens get 401, the sixth is throttled to 429; a valid token
# is still processed normally (101). The wrong-token handshake in the
# connection-cap section above is dropped at accept BEFORE auth, so it
# does not count toward the threshold.
i=1
while [ $i -le 5 ]; do
    e=$(handshake $LIM edge-limits.jumar.test wrong-token)
    case "$e" in *401*) ok "bad token $i -> 401";; *) bad "bad token $i: $e";; esac
    i=$((i+1))
done
e6=$(handshake $LIM edge-limits.jumar.test wrong-token)
case "$e6" in *429*) ok "bad token 6 over threshold -> 429";; *) bad "bad token 6: $e6";; esac
e7=$(handshake $LIM edge-limits.jumar.test e2e-secret-a-0123456789abcdef0123456789)
case "$e7" in *101*) ok "valid token unaffected by failure throttle (101)";; *) bad "valid token after failures: $e7";; esac

echo "== assertions: server-ratelimit =="

# F. Control handshake rate limit (6/min, burst 5): 8 rapid valid-token
# handshakes -> some 101 (allowed), some 429 (throttled). (v4: a handshake
# without routes is a valid 101 — registration happens on the control
# stream, #91.)
f101=0; f429=0; fother=0
i=0
while [ $i -lt 8 ]; do
    code=$(handshake $RAT edge-ratelimit.jumar.test e2e-secret-a-0123456789abcdef0123456789)
    case "$code" in
        *101*) f101=$((f101+1));;
        *429*) f429=$((f429+1));;
        *) fother=$((fother+1));;
    esac
    i=$((i+1))
done
[ "$f429" -ge 1 ] && [ "$f101" -ge 1 ] && [ "$fother" -eq 0 ] \
    && ok "control handshake rate limit: $f101 allowed (101), $f429 throttled (429)" \
    || bad "control rate limit: 101=$f101 429=$f429 other=$fother"

# G. Connection rate limit (2/s, burst 20): 60 rapid sequential requests.
# #83: unknown hosts no longer get a 404 body (SNI routing, strict refusal)
# — count drops via the server's log lines instead of response bodies.
# #183: drops are aggregate summaries flushed every 10 s, not per-connection
# lines. Sum every window and poll until the next flush arrives.
rate_drops() {
    $COMPOSE logs server-ratelimit 2>/dev/null | awk '
        /reason=connection_rate_limit[ ]/ {
            for (i = 1; i <= NF; i++) {
                if ($i ~ /^count=/) {
                    sub(/^count=/, "", $i)
                    sum += $i
                }
            }
        }
        END { print sum + 0 }
    '
}
gdrop_before=$(rate_drops)
i=0
while [ $i -lt 60 ]; do
    curl -s --max-time 4 --cacert "$CA" --resolve "nope.jumar.test:$RAT:127.0.0.1" "https://nope.jumar.test:$RAT/" >/dev/null 2>&1
    i=$((i+1))
done
gdrop_after=$(rate_drops)
i=0
while [ $i -lt 15 ] && [ $((gdrop_after - gdrop_before)) -lt 1 ]; do
    sleep 1
    gdrop_after=$(rate_drops)
    i=$((i+1))
done
gdrop=$((gdrop_after - gdrop_before))
gserved=$((60 - gdrop))
[ "$gdrop" -ge 1 ] && [ "$gserved" -ge 1 ] \
    && ok "connection rate limit: $gserved served, $gdrop dropped at accept (aggregate log)" \
    || bad "connection rate limit: served=$gserved dropped=$gdrop"

# H. v4 invariant (#91): a bare upgrade WITHOUT a Hello on the control
# stream registers nothing — no eviction, no arbitration. An in-flight
# request on the live client connection must finish undisturbed and the
# route must keep working afterwards. (Soft-drain was deleted with v4:
# there is no handshake-time registration to evict anymore.)
rm -f /tmp/jumar-drain.out
curl -s --max-time 20 --cacert "$CA" --resolve "slow.apps.jumar.test:$LIM:127.0.0.1" \
    -o /tmp/jumar-drain.out "https://slow.apps.jumar.test:$LIM/" &
drain_pid=$!
sleep 2 # let the request open its stream on the live connection
h1=$(handshake $LIM edge-limits.jumar.test e2e-secret-a-0123456789abcdef0123456789)
case "$h1" in *101*) ok "bare upgrade without Hello accepted at handshake layer (101)";; *) bad "bare upgrade: $h1";; esac
wait $drain_pid
[ "$(cat /tmp/jumar-drain.out 2>/dev/null)" = "slow ok" ] \
    && ok "in-flight request undisturbed by a Hello-less upgrade (#91)" \
    || bad "in-flight request disturbed: '$(cat /tmp/jumar-drain.out 2>/dev/null)'"
sleep 4 # past the server's control-stream deadline for the bare upgrade
[ "$(curl -s --max-time 10 --cacert "$CA" --resolve "slow.apps.jumar.test:$LIM:127.0.0.1" "https://slow.apps.jumar.test:$LIM/")" = "slow ok" ] \
    && ok "route still served after the Hello-less upgrade (#91)" \
    || bad "route broken after Hello-less upgrade"
rm -f /tmp/jumar-drain.out

# I. Per-source stream budget (#201, round-5 M1; derived max(4, V/8) = 8
# with V=64, #176 step 4): nine concurrent requests from the one gateway
# source IP to client-ipcap's route on server-ratelimit — the per-source
# cap is 8 while the client pool is 256, so the ninth is refused by the
# PER-SOURCE cap: one source cannot fill the pool and starve the
# client's other routes. The derived handshake cap (2×C = 16) stays
# above the 9 concurrent connections, so it is the stream cap — not the
# handshake cap — that refuses the ninth. (Runs last: it consumes
# connection-rate burst on server-ratelimit, which sections F/G measure.)
rm -f /tmp/jumar-lim-*.out /tmp/jumar-lim-*.code
for i in 1 2 3 4 5 6 7 8 9; do
    curl -s --max-time 15 --cacert "$CA" --resolve "slow.apps.jumar.test:$RAT:127.0.0.1" \
        -o "/tmp/jumar-lim-$i.out" -w '%{http_code}' "https://slow.apps.jumar.test:$RAT/" \
        > "/tmp/jumar-lim-$i.code" 2>/dev/null &
done
wait
ok_count=$(grep -l 'slow ok' /tmp/jumar-lim-*.out 2>/dev/null | wc -l)
code_503=$(grep -l 503 /tmp/jumar-lim-*.code 2>/dev/null | wc -l)
[ "$ok_count" -eq 8 ] && [ "$code_503" -eq 1 ] \
    && ok "per-source stream budget: 8 of 9 concurrent from one source served, 1 got 503 (#201, derived cap 8)" \
    || bad "per-source stream budget: ok=$ok_count 503=$code_503 (codes: $(cat /tmp/jumar-lim-*.code 2>/dev/null | tr '\n' ' '))"
rm -f /tmp/jumar-lim-*.out /tmp/jumar-lim-*.code

echo
echo "== result: $PASS passed, $FAIL failed =="
[ $FAIL -eq 0 ]
