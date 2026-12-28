# jumar

Release: [![CI](https://github.com/bit-engineering/jumar/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/bit-engineering/jumar/actions/workflows/ci.yml?query=branch%3Amain) · Development: [![CI](https://github.com/bit-engineering/jumar/actions/workflows/ci.yml/badge.svg?branch=dev)](https://github.com/bit-engineering/jumar/actions/workflows/ci.yml?query=branch%3Adev) · [![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

> **Audience:** operators installing and running jumar (server and client). Developers: see [docs/README.md](docs/README.md).

> **Branch policy:** day-to-day development happens on the [`dev`](https://github.com/bit-engineering/jumar/tree/dev) branch — `main` moves only at tagged releases (feature or bug-fix, #219) and always shows the latest released state.

jumar is a self-hosted reverse tunnel that exposes any web service, running anywhere, via your own trusted edge server — without broadcasting its existence.

**State: early development (0.4.x).** Tunnel, TLS termination, routing and hardening are implemented and covered by an end-to-end test suite — expect breaking changes before 1.0. HTTP(S) and inbound raw TCP on dedicated configured ports (primary use case: web services / self-hosted stacks behind NAT; raw TCP mainly for mail servers).

## Features

- **Clients behind NAT dial out** — no inbound ports or port forwarding on the client side; a stack can be restored anywhere and re-attaches itself.
- **One wildcard certificate at the edge** — terminated there, selected by SNI; clients trust the public CA roots plus an optional private CA (`ca_cert`, optionally `ca_cert_only` to trust only that CA, #212); STARTTLS certificates live at the backend, and no per-service Certificate Transparency entries.
- **Hostnames registered at runtime** — adding a service means starting its stack; no server config or DNS changes (one wildcard DNS record covers every single-level subdomain; deeper names need their own records and grants).
- **Raw TCP on dedicated ports** — passthrough listeners (TLS end-to-end) or SNI-routed implicit-TLS listeners, with per-port (`allowed_tcp_ports`) or per-hostname grants and PROXY protocol for real visitor IPs (the main raw-TCP use case: mail servers).
- **Per-client authorization** — each client authenticates with a bearer token that grants specific hostnames; duplicate connections are resolved by probe-first arbitration, not last-one-wins (#91).
- **Real visitor IPs at the backend** — optional PROXY protocol header (v1, v2, v2-ssl) per route.
- **Live config reload** — route changes are pushed as snapshots on the live control connection (wire v4, #91): no reconnect, no routing gap, in-flight requests undisturbed.
- **Hardened edge** — per-IP connection and rate limits (hierarchical /64→/56→/48), auth-failure throttling, one total handshake deadline, optional idle timeout; concurrency caps derive from three base knobs (`expected_clients`, `expected_visitors_per_client`, `expected_routes_per_client`, #176).
- **Any ACME client for certificates** (acme.sh, lego, certbot, …) — renewed PEM files are picked up automatically, no restart.
- **Structured logs** (human or JSON) and self-updating bare-metal binaries.

## Use cases

![Public server use case](docs/diagrams/public.svg)

A public edge server terminates TLS for any number of client stacks.

![VPN server use case](docs/diagrams/vpn.svg)

A second instance bound to a VPN IP exposes services to VPN users only.

## Quickstart (Ubuntu/Debian)

Two sides: the **server** on a public machine, and a **client stack** anywhere with outbound internet. Replace `example.com` with your domain and the token with a long random string — everywhere it appears. Point `edge.example.com` and `*.example.com` at the server's public IP (one wildcard DNS record covers all client hostnames); certbot also needs API access to your DNS provider for the certificate challenge.

### 1. Server on bare metal

```bash
# install the binary (use aarch64-unknown-linux-gnu on ARM)
curl -LO https://github.com/bit-engineering/jumar/releases/latest/download/jumar-server-x86_64-unknown-linux-gnu
curl -LO https://github.com/bit-engineering/jumar/releases/latest/download/jumar-server-x86_64-unknown-linux-gnu.sha256
sha256sum -c jumar-server-x86_64-unknown-linux-gnu.sha256
sudo install -m 0755 jumar-server-x86_64-unknown-linux-gnu /usr/local/bin/jumar-server

# certificate via certbot (DNS-01 wildcard; Cloudflare shown — for other
# providers install the matching python3-certbot-dns-* plugin, or use one
# of the alternatives below). Ubuntu: enable the universe repo first if apt
# cannot find the packages. Renewal runs automatically via certbot.timer;
# jumar picks up renewed certs within a minute, no restart.
sudo apt update && sudo apt install -y certbot python3-certbot-dns-cloudflare
sudo tee /root/certbot-cf.ini > /dev/null << 'EOF'
dns_cloudflare_api_token = YOUR_CF_TOKEN
EOF
sudo chmod 600 /root/certbot-cf.ini
sudo certbot certonly --dns-cloudflare \
  --dns-cloudflare-credentials /root/certbot-cf.ini \
  --cert-name edge -d '*.example.com' \
  --email me@example.com --agree-tos --no-eff-email

# server config — points straight at certbot's certificate (no copying;
# jumar follows certbot's renewal symlinks automatically)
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
sudo chmod 600 /etc/jumar/server.toml   # contains the token (or its hash, #211)

# run as a service (unit from the repo) and open the firewall
sudo curl -Lo /etc/systemd/system/jumar-server.service \
  https://raw.githubusercontent.com/bit-engineering/jumar/main/examples/jumar-server.service
sudo systemctl daemon-reload
sudo systemctl enable --now jumar-server
sudo ufw allow 443/tcp
```

The unit sets `LimitNOFILE=65535` — size the fd budget for your peak
concurrent connections + streams (the systemd default of 1024 is reached
quickly under load; without headroom new connections are refused until
fds free up, #87).

### 2. Client stack + demo web server (any machine with outbound internet)

```bash
curl -LO https://raw.githubusercontent.com/bit-engineering/jumar/main/examples/compose.yml
# edit server_addr and token to match your server, then:
docker compose up -d
```

### 3. Try it

```bash
curl https://app.example.com/    # "Welcome to nginx" from the demo web server
```

## Good to know

- **Other ACME clients work identically** — acme.sh (150+ DNS providers), lego (single static binary), or anything that writes PEM files: point `cert_file`/`key_file` at its output and renewals are picked up automatically within a minute.
- **Migrating from native ACME (0.2.x):** remove the `[certificates.acme]` table and point `cert_file`/`key_file` at your external ACME client's PEM output (e.g. certbot's `/etc/letsencrypt/live/<name>/`) — renewals are picked up automatically within a minute. The `dns_command` hook contract is gone; use your ACME client's own DNS provider integration (#56).
- **No domain for a quick test?** Any self-signed PEM pair works locally — map the names in `/etc/hosts`, expect certificate warnings, or pass `--cacert` to curl.
- **Server in Docker instead of systemd** (Linux only — `--network host`
  does not exist on Docker Desktop):

  ```bash
  docker run -d --name jumar-server --restart unless-stopped --network host \
    -v /etc/jumar/server.toml:/etc/jumar/server.toml:ro \
    -v /etc/letsencrypt:/etc/letsencrypt:ro \
    ghcr.io/bit-engineering/jumar/jumar-server:latest /etc/jumar/server.toml
  ```

  The image runs as the numeric non-root user 65534:65534 (#198); the
  server binary carries the file capability `cap_net_bind_service=+ep`,
  so binding :443 works out of the box (no `--cap-add` needed — that
  alone would not work for a non-root user). Operators can remove the
  capability with `--cap-drop NET_BIND_SERVICE`; low ports then need
  `--sysctl net.ipv4.ip_unprivileged_port_start=0`. Hardened containers
  note (#210): the file capability requires the default bounding set and
  no `no-new-privileges` — with `security_opt: no-new-privileges:true`
  the kernel does not grant file capabilities (binding :443 fails), and
  with `cap_drop: [ALL]` the binary does not even start. Hardened
  deployments should instead use `sysctls:
  net.ipv4.ip_unprivileged_port_start=0` (compose) / `--sysctl
  net.ipv4.ip_unprivileged_port_start=0` (docker run), which needs no
  capability at all. Mounted config and
  certificate files must be readable by that uid — root-owned 0600 files
  are not (world-readable copies or `chown 65534:65534`; note that a
  default `/etc/letsencrypt` is root-only, so emit world-readable PEM
  copies from your ACME hook).
  Use `--network host`, not `-p 443:443`: with port-publishing every
  visitor appears as the docker gateway IP, so the per-IP limits collapse
  into one shared budget and PROXY lines name the gateway (see
  [THREAT-MODEL.md](docs/THREAT-MODEL.md)).

- **Updating a bare-metal server:** `sudo jumar-server --self-update && sudo systemctl restart jumar-server`. An update that crosses a breaking line (e.g. 0.3.x → 0.4.0) is refused with a pointer to the release notes unless you add `--force` (#57).

## Documentation

- [Architecture](docs/ARCHITECTURE.md) — components, deployment contexts, design principles, logging
- [Registration Protocol](docs/PROTOCOL.md) — client authentication, route keys, conflict and reconnect rules
- [Hosting a mail server](docs/MAIL-SERVER.md) — listener/client configs, outbound relay (OpenSMTPD), SPF/DKIM/DMARC hints
- [Threat model](docs/THREAT-MODEL.md) — protections and accepted limitations
- [Roadmap](docs/ROADMAP.md) — what's next and explicit non-goals
- [Dependency policy](docs/DEPENDENCIES.md) — newest-stable dependencies, Dependabot, cargo audit in CI
- [Security policy](SECURITY.md) — vulnerability reporting, supported versions
- Examples: [compose.yml](examples/compose.yml) (client + web server), [jumar-server.service](examples/jumar-server.service) (systemd unit)

Developing jumar itself: `cargo build && cargo test`, then `sh tests/e2e/run.sh` and `sh tests/e2e/run-limits.sh` for the full Docker end-to-end suites.

### Issue tracker conventions

- **`audit`** — filed by a security review/audit round (the pre-release hardening rounds). Each issue documents one finding: evidence, attack scenario, and — where a design decision was needed — the decision posted as a comment. The [CHANGELOG](CHANGELOG.md) aggregates each round's outcome per release.
- **`decision`** — a design decision was made on the issue and is documented in its comments.
- **Priority / Effort fields** — urgency and estimated work (High/Medium/Low). For audit findings, Priority mirrors the finding's severity; Effort is set at filing when the fix approach is clear, otherwise after the decision.
- Severity itself is documented as a structured `Severity: X` line in the issue body. Ordinary features and bugs keep their usual labels (`enhancement`, `bug`, `documentation`, `security` for non-audit security work).

## License

[MIT](LICENSE) © BIT Engineering GmbH
