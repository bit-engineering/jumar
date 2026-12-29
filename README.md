# jumar

Release: [![CI](https://github.com/bit-engineering/jumar/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/bit-engineering/jumar/actions/workflows/ci.yml?query=branch%3Amain) · Development: [![CI](https://github.com/bit-engineering/jumar/actions/workflows/ci.yml/badge.svg?branch=dev)](https://github.com/bit-engineering/jumar/actions/workflows/ci.yml?query=branch%3Adev) · [![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

> **Audience:** operators installing and running jumar (server and client). Developers: see [docs/README.md](docs/README.md).

> **Branch policy:** day-to-day development happens on the [`dev`](https://github.com/bit-engineering/jumar/tree/dev) branch — `main` moves only at tagged releases and always shows the latest released state.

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

## Quickstart

**QUICKSTART ONLY — for production hardening see [docs/HARDENING.md](docs/HARDENING.md); full install variants (real certificates, Docker server, migration, updates): [docs/INSTALL.md](docs/INSTALL.md).**

One path: bare-metal server + docker client. Replace `example.com` with your domain and the token with a long random string everywhere; point `edge.example.com` and `*.example.com` at the server's public IP (or map them in `/etc/hosts` for a local test).

**1. Server** — install the binary from the releases page (verify the `.sha256`), then create a demo CA + wildcard cert and the config:

```bash
# QUICKSTART ONLY — for production hardening see docs/HARDENING.md
# demo CA + wildcard cert (self-signed; production: real wildcard via DNS-01,
# acme.sh/certbot — requesting & renewal out of scope here → docs/INSTALL.md)
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=demo-ca" -keyout demo-ca.key -out demo-ca.pem
openssl req -newkey rsa:2048 -nodes -subj "/CN=*.example.com" -keyout edge.key -out edge.csr
openssl x509 -req -in edge.csr -CA demo-ca.pem -CAkey demo-ca.key -CAcreateserial -days 3650 \
  -extfile <(printf "subjectAltName=DNS:*.example.com,DNS:example.com") -out edge.pem
sudo mkdir -p /etc/jumar/certs && sudo cp edge.pem demo-ca.pem /etc/jumar/certs/ \
  && sudo install -m 600 edge.key /etc/jumar/certs/edge.key
```

```toml
# QUICKSTART ONLY — for production hardening see docs/HARDENING.md
# /etc/jumar/server.toml
control = "edge.example.com:443"

[[listeners]]
port = 443
mode = "sni"

[[certificates]]
zone = "*.example.com"
cert_file = "/etc/jumar/certs/edge.pem"
key_file = "/etc/jumar/certs/edge.key"

[[auth]]
token = "change-me-please-use-a-long-random-token"   # generate: openssl rand -hex 32
allowed_hostnames = ["*.example.com"]
```

Then `sudo chmod 600 /etc/jumar/server.toml`, install the unit from [examples/jumar-server.service](examples/jumar-server.service) (`systemctl enable --now jumar-server`), and open the firewall (`ufw allow 443/tcp`).

**2. Client stack** (docker, any machine with outbound internet): download [examples/compose.yml](examples/compose.yml), set `server_addr` and `token`, and — because this quickstart server uses the demo CA — add `ca_cert = "/etc/jumar/ca.pem"` to the inlined client config plus a mount of `demo-ca.pem` to `/etc/jumar/ca.pem`. Then `docker compose up -d`. Renewed certs are picked up automatically (PEM watcher); renewal scheduling is your ACME client's cron concern, not jumar's.

**3. Try it:** `curl --cacert demo-ca.pem https://app.example.com/` — "Welcome to nginx" from the demo web server.

## Documentation

- [Install variants](docs/INSTALL.md) — real certificates (certbot/acme.sh/lego), Docker server, migration, updates
- [Hardening](docs/HARDENING.md) — production deployment layers (firewall, systemd, Docker, config, operational)
- [Architecture](docs/ARCHITECTURE.md) — components, deployment contexts, design principles
- [Protocol](docs/PROTOCOL.md) — client authentication, route keys, conflict and reconnect rules
- [Threat model](docs/THREAT-MODEL.md) — protections and accepted limitations
- [Limits](docs/LIMITS.md) — knob catalog
- [Hosting a mail server](docs/MAIL-SERVER.md) — raw-TCP example (outbound relay, SPF/DKIM/DMARC hints)
- [Roadmap](docs/ROADMAP.md) · [Dependency policy](docs/DEPENDENCIES.md) · [Security policy](SECURITY.md)
- Examples: [compose.yml](examples/compose.yml) (client + web server), [jumar-server.service](examples/jumar-server.service) (systemd unit)

## License

[MIT](LICENSE) © BIT Engineering GmbH
