#!/bin/sh
# jumar ACME DNS-01 hook for Cloudflare.
#
# Hook contract (crates/server/src/acme.rs):
#   - jumar executes this file DIRECTLY (no shell, no arguments) — it needs
#     a shebang and the executable bit (chmod +x).
#   - Environment provided by jumar:
#       JUMAR_ACME_FQDN    e.g. "_acme-challenge.example.com"
#       JUMAR_ACME_VALUE   the TXT value to publish
#     The hook also inherits the server process environment.
#   - Exit 0 means "record is published"; jumar then tells the CA to
#     validate. Any non-zero exit aborts the issuance; the message on
#     stderr is logged. Timeout: 60 seconds.
#   - PUBLISH-ONLY: jumar never asks the hook to remove a record. There is
#     no cleanup call after validation. This script therefore UPSERTS:
#     an existing TXT record at the FQDN is replaced, so each renewal
#     overwrites the previous value instead of accumulating records.
#
# Requirements inside the server container:
#   - curl and jq — included in the published image since #53; if you build
#     a custom minimal image, add them yourself
#     (apt-get install -y --no-install-recommends curl jq)
#   - this script mounted e.g. to /etc/jumar/dns-hook.sh (chmod +x)
#   - a root-only credentials file (chmod 600, mounted read-only) so the
#     token stays out of `docker inspect`:
#       /etc/jumar/cloudflare.env:
#         CF_API_TOKEN=<token with Zone.DNS:Edit permission on the zone>
#         CF_ZONE_ID=<zone id, from the Cloudflare dashboard>
#
# server.toml:
#   [[certificates]]
#   zone = "*.example.com"
#   [certificates.acme]
#   directory_url = "https://acme-v02.api.letsencrypt.org/directory"
#   email = "admin@example.com"
#   dns_command = "/etc/jumar/dns-hook.sh"
#   cache_dir = "/etc/jumar/acme-cache"
set -eu

. /etc/jumar/cloudflare.env

: "${JUMAR_ACME_FQDN:?jumar did not set JUMAR_ACME_FQDN}"
: "${JUMAR_ACME_VALUE:?jumar did not set JUMAR_ACME_VALUE}"
: "${CF_API_TOKEN:?missing in /etc/jumar/cloudflare.env}"
: "${CF_ZONE_ID:?missing in /etc/jumar/cloudflare.env}"

API="https://api.cloudflare.com/client/v4/zones/$CF_ZONE_ID/dns_records"
AUTH="Authorization: Bearer $CF_API_TOKEN"

# Id of the existing TXT record at this FQDN, if any.
id=$(curl -sS -H "$AUTH" "$API?type=TXT&name=$JUMAR_ACME_FQDN" \
    | jq -r '.result[0].id // empty')

payload=$(jq -n --arg name "$JUMAR_ACME_FQDN" --arg content "$JUMAR_ACME_VALUE" \
    '{type: "TXT", name: $name, content: $content, ttl: 120}')

if [ -n "$id" ]; then
    resp=$(curl -sS -X PUT -H "$AUTH" -H 'Content-Type: application/json' \
        --data "$payload" "$API/$id")
else
    resp=$(curl -sS -X POST -H "$AUTH" -H 'Content-Type: application/json' \
        --data "$payload" "$API")
fi

if ! echo "$resp" | jq -e '.success' >/dev/null; then
    echo "cloudflare api error: $(echo "$resp" | jq -r '[.errors[]?.message] | join("; ")')" >&2
    exit 1
fi
