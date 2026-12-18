#!/bin/sh
# e2e DNS-01 hook: publishes the TXT record via pebble-challtestsrv's HTTP API.
set -eu
exec curl -s -X POST "http://challtestsrv:8055/set-txt" \
    -H 'Content-Type: application/json' \
    -d "{\"host\":\"$JUMAR_ACME_FQDN\",\"value\":\"$JUMAR_ACME_VALUE\"}"
