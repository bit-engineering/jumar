# Install

> **Audience:** operators installing jumar (server and client). Full variants — the README landing page keeps only the minimal quickstart.

**Full install — hardening still applies: see [HARDENING.md](HARDENING.md) before production use.**

## Server, bare metal (Ubuntu/Debian)

**One wildcard certificate at the edge; any ACME client that writes PEM files works.**

```bash
# install the binary (use aarch64-unknown-linux-gnu on ARM)
curl -LO https://github.com/bit-engineering/jumar/releases/latest/download/jumar-server-x86_64-unknown-linux-gnu
curl -LO https://github.com/bit-engineering/jumar/releases/latest/download/jumar-server-x86_64-unknown-linux-gnu.sha256
sha256sum -c jumar-server-x86_64-unknown-linux-gnu.sha256
sudo install -m 0755 jumar-server-x86_64-unknown-linux-gnu /usr/local/bin/jumar-server
```

Certificate via certbot (DNS-01 wildcard; Cloudflare shown — other providers need the matching `python3-certbot-dns-*` plugin; Ubuntu: enable the universe repo first if apt cannot find the packages). jumar's model needs a WILDCARD cert, and Let's Encrypt cannot issue wildcards via HTTP-01 — DNS-01 is provider-specific, which is why the landing-page quickstart uses a self-signed demo CA instead:

```bash
sudo apt update && sudo apt install -y certbot python3-certbot-dns-cloudflare
sudo tee /root/certbot-cf.ini > /dev/null << 'EOF'
dns_cloudflare_api_token = YOUR_CF_TOKEN
EOF
sudo chmod 600 /root/certbot-cf.ini
sudo certbot certonly --dns-cloudflare \
  --dns-cloudflare-credentials /root/certbot-cf.ini \
  --cert-name edge -d '*.example.com' \
  --email me@example.com --agree-tos --no-eff-email
```

Other ACME clients work identically — acme.sh (150+ DNS providers), lego (single static binary), or anything that writes PEM files: point `cert_file`/`key_file` at its output. Renewal runs via the ACME client's own timer/cron; jumar picks up renewed PEMs automatically (~60 s poll, up to ~2 min for two-step replacement) — no restart.

Config, service, firewall:

```bash
sudo mkdir -p /etc/jumar
sudo tee /etc/jumar/server.toml > /dev/null << 'EOF'
control = "edge.example.com:443"

[[listeners]]
port = 443
mode = "sni"

[[certificates]]
zone = "*.example.com"
cert_file = "/etc/letsencrypt/live/edge/fullchain.pem"
key_file = "/etc/letsencrypt/live/edge/privkey.pem"

[[auth]]
# generate a real one: openssl rand -hex 32
token = "change-me-please-use-a-long-random-token"
# or keep the plaintext out of the server config (#211) — print the hash with:
#   printf '%s' 'change-me-please-use-a-long-random-token' | openssl dgst -sha256
# token_sha256 = "<the 64 hex chars printed above>"
allowed_hostnames = ["*.example.com"]
EOF
sudo chmod 600 /etc/jumar/server.toml

sudo curl -Lo /etc/systemd/system/jumar-server.service \
  https://raw.githubusercontent.com/bit-engineering/jumar/main/examples/jumar-server.service
sudo systemctl daemon-reload
sudo systemctl enable --now jumar-server
sudo ufw allow 443/tcp
```

The config points straight at certbot's certificate (no copying; jumar follows renewal symlinks). The unit sets `LimitNOFILE=65535` — size the fd budget for peak concurrent connections + streams (#87). Hardening details: [HARDENING.md](HARDENING.md).

## Server in Docker (Linux only)

**Host networking, not published ports** — per-IP limits and PROXY need real source IPs (details: [HARDENING.md](HARDENING.md), "Docker / compose"):

```bash
docker run -d --name jumar-server --restart unless-stopped --network host \
  -v /etc/jumar/server.toml:/etc/jumar/server.toml:ro \
  -v /etc/letsencrypt:/etc/letsencrypt:ro \
  ghcr.io/bit-engineering/jumar/jumar-server:latest /etc/jumar/server.toml
```

(`--network host` does not exist on Docker Desktop.) Mounted config/cert files must be readable by the image's uid 65534 — see [HARDENING.md](HARDENING.md).

## Client

**One stack per client; the client dials out, so no inbound ports anywhere.**

- Docker: download [examples/compose.yml](../examples/compose.yml), set `server_addr` and `token` (plus `ca_cert` + a mount for a private CA), then `docker compose up -d`.
- Bare metal: install the `jumar-client` binary like the server above and run it with the config path as first argument; `--self-update` works the same.

## Migrating from native ACME (0.2.x)

Remove the `[certificates.acme]` table and point `cert_file`/`key_file` at your external ACME client's PEM output (e.g. certbot's `/etc/letsencrypt/live/<name>/`). The `dns_command` hook contract is gone — use your ACME client's own DNS provider integration (#56).

## No domain for a quick test

Map the names in `/etc/hosts`, use any self-signed PEM pair (the README quickstart's demo-CA oneliner), and pass `--cacert` to curl.

## Updating bare metal

`sudo jumar-server --self-update && sudo systemctl restart jumar-server` (client likewise). An update crossing a breaking line (e.g. 0.3.x → 0.4.0) is refused with a pointer to the release notes unless you add `--force` (#57). Checksum-verification caveats: [HARDENING.md](HARDENING.md), "Operational".
