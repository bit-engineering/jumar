# Roadmap

Guiding principles: KISS and YAGNI. Each slice must be independently useful before the next one starts.

## MVP slices

1. **Throughput** (2-3 weeks hard cap): server terminates TLS with a manually provisioned wildcard certificate, one client connects, registers one hostname, one HTTP request flows end to end.
2. **Multi-client:** routing table, multiple simultaneous clients, registration protocol, reconnect handling (client restart re-registers, server restart re-establishes all).
3. **ACME:** automatic wildcard certificate via DNS-01, renewal scheduling.
4. **TCP passthrough:** additional ports for HTTP(S) (e.g. 8443), plain TCP forwarding with TLS left to the backend.
5. **Hardening:** rate limiting, auth failure handling, structured logging.

## Explicitly cut (unless operation demands otherwise)

- QUIC transport
- Per-service certificates (would re-expose hostnames via Certificate Transparency)
- Server-side UI or API for managing routes (clients own their routes)
- Persistence, clustering, multi-server federation

## Ground rules

- New use cases may only produce new configuration, never new code paths
- No plugin interfaces, no abstraction layers ahead of need
- One instance, one host, tokio single runtime model
