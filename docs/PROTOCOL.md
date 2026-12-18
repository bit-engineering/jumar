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
client → server : { "type": "register", "routes": [ { "hostname": "toolb.example.com", "backend": "127.0.0.1:3000" } ] }
server → client : { "type": "registered", "accepted": [...], "rejected": [...] }
```

## Tunneling

After registration, the same connection multiplexes request streams. Each stream open carries the route hostname; the client then speaks plain HTTP to its local backend.

## Conflict rules

- A hostname may only be registered by the client that currently owns it (ownership bound to the authenticated client identity)
- A client re-registering a hostname it owns replaces its routing entry atomically
- Reconnect: a client's new connection replaces its previous connection and routes (last connection wins per client)
- Server restart: routing table is empty; clients reconnect with backoff and re-register

## Authentication

- Static pre-shared token per client (config file in the stack)
- The token defines which hostnames the client may register
- No mTLS, no rotation, no PKI in the MVP

## Versioning

Messages carry no explicit version field in the MVP; the protocol is versioned by the server's minor version until it stabilizes. A `protocol_version` field is added before any public release.
