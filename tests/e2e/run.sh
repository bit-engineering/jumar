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

# Reconnect: restarting a client must re-register its routes.
docker compose restart client-a >/dev/null 2>&1
i=0; re=0
while [ $i -lt 30 ]; do
    if [ "$(body toolb.jumar.test)" = "hello from backend-a" ]; then re=1; break; fi
    i=$((i+1)); sleep 1
done
[ $re -eq 1 ] && ok "client reconnect re-registers routes" || bad "client reconnect"

echo "== ACME phase =="
ACME_PORT=18444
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
