#!/bin/sh
# Generate a throwaway test CA and two self-signed wildcard certificates
# for local e2e tests. NOT for production use.
set -eu
mkdir -p "$(dirname "$0")/certs"
cd "$(dirname "$0")/certs"

if [ -f ca.pem ]; then
    echo "certs already exist, remove tests/e2e/certs to regenerate"
    exit 0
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
