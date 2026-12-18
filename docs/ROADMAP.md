# Roadmap

Guiding principles: KISS and YAGNI. Each slice must be independently useful before the next one starts.

## MVP slices

1. **Throughput** — done: TLS termination with a manually provisioned wildcard certificate, one client, one hostname, HTTP end to end.
2. **Multi-client** — done: routing table, multiple clients, registration protocol, reconnect with backoff, per-client authorization (`allowed_hostnames` with single-level wildcards), and multiple wildcard certificates selected by SNI.
3. **ACME** — done: automatic wildcard certificates via DNS-01 (provider-agnostic hook command), disk cache, account reuse, renewal scheduling with live cert swap.

Open work (hardening: rate limiting, auth-failure handling, structured logging) is tracked as GitHub issues, not here — the docs describe the current state only.

## Explicitly cut (unless operation demands otherwise)

- QUIC transport
- TCP passthrough on additional ports — the only motivation was mail (25/465/587/993), which is out of scope since jumar is HTTP(S)-only; HTTPS is served on :443
- Per-service certificates (would re-expose hostnames via Certificate Transparency)
- Server-side UI or API for managing routes (clients own their routes)
- Persistence, clustering, multi-server federation

## Ground rules

- New use cases may only produce new configuration, never new code paths
- No plugin interfaces, no abstraction layers ahead of need
- One instance, one host, tokio single runtime model
