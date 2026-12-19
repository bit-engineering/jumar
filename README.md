# jumar

[![CI](https://github.com/bit-engineering/jumar/actions/workflows/ci.yml/badge.svg)](https://github.com/bit-engineering/jumar/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Lightweight self-hosted reverse tunnel with automatic wildcard TLS — clients dial out and register their hostnames at runtime.

**Status: working MVP.** The tunnel, multi-client routing, per-client authorization, multi-certificate TLS termination, and ACME DNS-01 issuance with renewal are implemented and covered by a local Docker e2e suite (`tests/e2e/run.sh`, including a Pebble-based ACME phase). See the [Roadmap](docs/ROADMAP.md) for what's next.

## Why

jumar connects services running behind NAT (e.g. Docker stacks) to the internet through a single public edge server:

- **One wildcard certificate, one place.** The server obtains and terminates a wildcard certificate (`*.example.com`) via ACME DNS-01. No certificate distribution to clients, and no per-service entries in Certificate Transparency logs.
- **Zero server-side config changes — and zero DNS changes.** Clients dial out and declare which hostnames they serve; the wildcard DNS record already covers every subdomain. Adding a service means just starting its Docker stack (all config lives in the stack: server address, token, routes) — the new subdomain is immediately reachable. Same in the VPN scenario: start the stack, and the service's `*.vpn.example.com` name resolves for VPN users. Removing or moving a stack needs no changes anywhere else.
- **Runs anywhere.** A client only needs outbound internet connectivity. A stack can be restored anywhere and re-attaches itself.

## Scope

jumar is only for **HTTP(S) traffic** today (HTTP/1.1; no HTTP/2). Inbound raw TCP for mail is planned for 0.3 (#51); any other non-HTTP protocol remains out of scope by design — see [Architecture](docs/ARCHITECTURE.md).

## How it works

```
Internet :443
   │
jumar server (wildcard TLS, ACME DNS-01)
   │  control channel: jumar.example.com (HTTP Upgrade + Bearer token)
   │  routes per Host header to the client that registered it
   │
jumar clients (one per Docker stack, outbound TLS connection to :443)
   │
local services
```

### Use case: public edge server

![Public server use case](docs/diagrams/public.svg)

### Use case: server inside a VPN (high-security services)

A second jumar instance bound to a VPN IP with its own wildcard zone
(`*.vpn.example.com`) exposes services — e.g. Vaultwarden — over HTTPS to
VPN users only; the DNS record points at a private IP that is unreachable
from the public internet.

![VPN server use case](docs/diagrams/vpn.svg)

Multiple independent clients register their hostnames with the same server. The server keeps an in-memory routing table (hostname → client). Detailed design: [Architecture](docs/ARCHITECTURE.md), [Registration Protocol](docs/PROTOCOL.md).

## Installation

**Docker images** (multi-arch amd64/arm64, published on tags and `main`):

```bash
# edge server — publish port 443, mount your config (runs as root to bind :443)
docker run -d --name jumar-server --restart unless-stopped \
  -p 443:443 -v "$PWD/server.toml:/etc/jumar/server.toml:ro" \
  ghcr.io/bit-engineering/jumar/jumar-server:latest /etc/jumar/server.toml

# client — one per docker stack, next to its backends
docker run -d --name jumar-client --restart unless-stopped \
  --network <stack-network> \
  -v "$PWD/client.toml:/etc/jumar/client.toml:ro" \
  ghcr.io/bit-engineering/jumar/jumar-client:latest /etc/jumar/client.toml
```

Compose instead of `docker run`? See [examples/compose.yml](examples/compose.yml) — minimal all-in-one setup with the client config inlined (no mounted file).

Images update by pulling a newer tag. Tags: `vX.Y.Z` and `latest` on
releases, `main` for edge builds.

**Binaries** (Linux x86_64/aarch64, glibc 2.39+ i.e. Ubuntu 24.04+/Debian 13+):
download `jumar-server-<target>` / `jumar-client-<target>` from the
[releases page](https://github.com/bit-engineering/jumar/releases), `chmod +x`,
run with a config path. Verify downloads against the adjacent `.sha256` files.

```bash
jumar-server --version       # print the running version
jumar-server --self-update   # download+verify+install the latest release
                             # (never downgrades; restart to activate)
```

`--self-update` is for bare-metal installs; Docker images update by
pulling a newer tag.

Running the server as a systemd service on a host install? See
[examples/jumar-server.service](examples/jumar-server.service) — install
steps, destination path, and automatic pickup of renewed certificates.

## Quickstart

```bash
git clone https://github.com/bit-engineering/jumar.git
cd jumar
cargo build
cargo test            # unit tests (hostname matching, protocol frames)
sh tests/e2e/run.sh   # full e2e: docker-compose topology + curl assertions
```

The server and client take a TOML config path as their first argument (`jumar-server server.toml`, `jumar-client client.toml`); see `tests/e2e/` for working examples.

## Documentation

- [Architecture](docs/ARCHITECTURE.md) — components, deployment contexts, design principles
- [Registration Protocol](docs/PROTOCOL.md) — client authentication, hostname registration, conflict rules
- [Threat model](docs/THREAT-MODEL.md) — protections and accepted limitations
- [Roadmap](docs/ROADMAP.md) — MVP slices and explicit non-goals
- [Dependency policy](docs/DEPENDENCIES.md) — newest-stable dependencies, Dependabot, cargo audit in CI
- [Security policy](SECURITY.md) — vulnerability reporting, supported versions

## License

[MIT](LICENSE) © BIT Engineering GmbH
