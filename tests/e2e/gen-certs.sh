#!/bin/sh
# Generate a throwaway test CA and two self-signed wildcard certificates
# for local e2e tests. NOT for production use.
#
# Regenerates everything when the CA is missing or expires within
# MIN_VALID_SECS: the certs are short-lived (-days 2), and a stale CA
# fails every TLS assertion in run.sh / run-limits.sh with a confusing
# certificate error instead of a clear test failure.
set -eu
mkdir -p "$(dirname "$0")/certs"
cd "$(dirname "$0")/certs"

# Keep certs that stay valid for at least another day; regenerate otherwise.
MIN_VALID_SECS=86400

if [ -f ca.pem ] && openssl x509 -in ca.pem -noout -checkend "$MIN_VALID_SECS" >/dev/null 2>&1; then
    echo "certs still valid for more than 24h, keeping them"
    exit 0
fi

if [ -f ca.pem ]; then
    echo "certs expired or expiring within 24h — regenerating"
    # The certs directory holds only generated throwaway files (gitignored).
    rm -f ./*
fi

openssl req -x509 -newkey rsa:2048 -keyout ca.key -out ca.pem -days 2 -nodes \
    -subj "/CN=jumar e2e test CA" 2>/dev/null

openssl req -newkey rsa:2048 -keyout wildcard.key -out wildcard.csr -nodes \
    -subj "/CN=*.jumar.test" 2>/dev/null
printf "subjectAltName=DNS:*.jumar.test,DNS:*.apps.jumar.test\n" > san.ext
openssl x509 -req -in wildcard.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
    -out wildcard.pem -days 2 -extfile san.ext 2>/dev/null

openssl req -newkey rsa:2048 -keyout vpn.key -out vpn.csr -nodes \
    -subj "/CN=*.vpn.jumar.test" 2>/dev/null
printf "subjectAltName=DNS:*.vpn.jumar.test\n" > vpn.ext
openssl x509 -req -in vpn.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
    -out vpn.pem -days 2 -extfile vpn.ext 2>/dev/null

echo "generated: ca.pem, wildcard.pem/key (*.jumar.test), vpn.pem/key (*.vpn.jumar.test)"
