# Roadmap

Guiding principles: KISS and YAGNI. Each slice must be independently useful before the next one starts.

## MVP slices

1. **Throughput** — done: TLS termination with a manually provisioned wildcard certificate, one client, one hostname, HTTP end to end.
2. **Multi-client** — done: routing table, multiple clients, registration protocol, reconnect with backoff, per-client authorization (`allowed_hostnames` with single-level wildcards), and multiple wildcard certificates selected by SNI.
3. **ACME** — done in 0.2, **removed in 0.3** (#56): the certificate lifecycle is delegated to external ACME clients (acme.sh, lego, certbot) writing PEM files, which jumar picks up automatically via file watch (#55).

Open work (hardening: rate limiting, auth-failure handling, structured logging; inbound raw TCP on dedicated configured ports, decided for 0.3, #51) is tracked as GitHub issues (#51 et al.), not here — the docs describe the current state only.

## Explicitly cut (unless operation demands otherwise)

- QUIC transport
- Per-service certificates (would re-expose hostnames via Certificate Transparency)
- Server-side UI or API for managing routes (clients own their routes)
- Persistence, clustering, multi-server federation
- Outbound (client-initiated) TCP tunneling — open-proxy and spam-relay risk; inbound raw TCP on dedicated ports only (decided for 0.3, #51)

## Ground rules

- New use cases may only produce new configuration, never new code paths
- No plugin interfaces, no abstraction layers ahead of need
- One instance, one host, tokio single runtime model
