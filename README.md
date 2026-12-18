# jumar

Lightweight self-hosted reverse tunnel with automatic wildcard TLS — clients dial out and register their hostnames at runtime.

**Status: early planning.** The repository currently contains the project design and a Rust workspace skeleton. No working tunnel yet — see the [Roadmap](docs/ROADMAP.md).

## Why

jumar connects services running behind NAT (e.g. Docker stacks) to the internet through a single public edge server:

- **One wildcard certificate, one place.** The server obtains and terminates a wildcard certificate (`*.example.com`) via ACME DNS-01. No certificate distribution to clients, and no per-service entries in Certificate Transparency logs.
- **Zero server-side config changes.** Clients dial out and declare which hostnames they serve. Adding or removing a service — or moving an entire stack to different hardware — requires no changes on the server.
- **Runs anywhere.** A client only needs outbound internet connectivity. A stack can be restored anywhere and re-attaches itself.

## Scope

jumar is only for **HTTP(S) traffic**. Mail, raw TCP, and any other non-HTTP protocol are out of scope by design — see [Architecture](docs/ARCHITECTURE.md).

## How it works

```
Internet :443
   │
jumar server (wildcard TLS, ACME DNS-01)
   │  routes per Host header to the client that registered it
   │
jumar clients (one per Docker stack, outbound connection)
   │
local services
```

Multiple independent clients register their hostnames with the same server. The server keeps an in-memory routing table (hostname → client). Detailed design: [Architecture](docs/ARCHITECTURE.md), [Registration Protocol](docs/PROTOCOL.md).

## Quickstart

Not functional yet. Building the workspace skeleton:

```bash
git clone https://github.com/bit-engineering/jumar.git
cd jumar
cargo build
```

`jumar-server` and `jumar-client` currently parse and print their configuration, and exit.

## Documentation

- [Architecture](docs/ARCHITECTURE.md) — components, deployment contexts, design principles
- [Registration Protocol](docs/PROTOCOL.md) — client authentication, hostname registration, conflict rules
- [Roadmap](docs/ROADMAP.md) — MVP slices and explicit non-goals

## License

[MIT](LICENSE) © BIT Emgineering GmbH
