# Registration Protocol

Status: design draft, not implemented.

## Transport

- TCP, one control connection per client
- Messages: length-prefixed JSON (u32 big-endian length prefix, then UTF-8 JSON)
- Chosen for simplicity and debuggability over compactness (KISS)

## Handshake

```
client → server : { "type": "hello", "client_id": "...", "token": "..." }
server → client : { "type": "hello_ack" }
                 — or, on failure: { "type": "error", "reason": "auth_failed" } then close
client → server : { "type": "register", "hostnames": ["toolb.example.com"] }
server → client : { "type": "registered", "accepted": ["toolb.example.com"], "rejected": [] }
```

Each stream the server opens for an incoming request starts with one
length-prefixed hostname frame, then carries raw HTTP/1.1 bytes in both
directions.

The two messages are deliberately separate:

- **`hello` authenticates.** On an unauthenticated connection it is the only valid message; anything else is rejected and the connection is closed. A bad token fails here, before any route state is touched — the natural place for auth-failure handling and rate limiting.
- **`register` declares hostnames.** It is a standalone message so a client can re-register on a live connection (service added or removed) without re-sending its token.

The local backend address is never sent to the server. The server's routing table is hostname → client only; the hostname → local backend mapping lives in the client's own configuration.

## Tunneling

After registration, the same connection multiplexes request streams. Each stream open carries the route hostname; the client looks the hostname up in its own config and speaks plain HTTP to the corresponding local backend.

## Conflict and authorization rules

- A hostname may only be registered by the client that currently owns it (ownership bound to the authenticated client identity); a different client gets `reason: "conflict"`
- A hostname outside the client's `allowed_hostnames` grants gets `reason: "not_authorized"`
- Malformed hostnames get `reason: "invalid_hostname"`
- A client re-registering a hostname it owns replaces its routing entry atomically
- Reconnect: a client's new connection replaces its previous connection and routes (last connection wins per client)
- Server restart: routing table is empty; clients reconnect with backoff and re-register

## Authentication

- Static pre-shared token per client (config file in the stack), compared in constant time
- Each client credential carries `allowed_hostnames`: exact hosts (`toolb.example.com`) or single-level wildcards (`*.example.com`, which does not cover the apex or deeper subdomains)
- No mTLS, no rotation, no PKI in the MVP

## Versioning

Messages carry no explicit version field in the MVP; the protocol is versioned by the server's minor version until it stabilizes. A `protocol_version` field is added before any public release.
