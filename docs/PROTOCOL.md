# Registration & tunneling protocol

Status: implemented; e2e-covered in `tests/e2e/run.sh`.

## Transport

- Everything runs on the server's **HTTPS port (:443)** — there is no separate
  control port. TLS is terminated by the server (one or more wildcard
  certificates, selected by SNI).
- HTTP/1.1 only (ALPN `http/1.1`).

## Control channel (client → server)

The reserved `control_hostname` (e.g. `jumar.example.com`, covered by a
wildcard certificate) is pre-seeded in the server's routing table with
owner `None` (internal). External clients always own routes under
`Some(label)`, so the control route can never match an external owner —
registering it always yields `conflict`.
A request to it performs the control handshake:

```
client →  GET / HTTP/1.1
          Host: jumar.example.com
          Authorization: Bearer <token>
          X-Jumar-Client: <client-chosen ownership label>
          X-Jumar-Route: toolb.example.com        (repeatable)
          Connection: Upgrade
          Upgrade: jumar-control-v1

server →  401 Unauthorized + WWW-Authenticate: Bearer   (bad/unknown token;
                                                       connection never upgrades)
   or     400 Bad Request                                 (missing/invalid X-Jumar-Client,
                                                       or no X-Jumar-Route headers)
   or     403 Forbidden + X-Jumar-Rejected              (all routes rejected —
                                                       no upgrade into a dead tunnel)
   or     101 Switching Protocols
          Upgrade: jumar-control-v1
          X-Jumar-Accepted: toolb.example.com
          X-Jumar-Rejected: evil.example.com:not_authorized
```

After the `101`, the TLS connection becomes the **data plane**: a yamux
multiplexed connection. The server opens one stream per incoming request;
clients never open streams.

## Authentication & authorization

- Server config holds **auth rules only** — no per-client entries, so new
  stacks join with just a token (zero server reconfiguration):
  `[[auth]] token = "..." allowed_hostnames = ["*.example.com", ...]`
- Auth = the Bearer token, compared in constant time against all rules.
  A token may appear in multiple rules only with identical grants.
- `allowed_hostnames` grants are exact hosts or single-level wildcards
  (`*.example.com` covers `toolb.example.com` but neither the apex nor
  deeper subdomains).
- Route registration checks, in order: `invalid_hostname`, `not_authorized`,
  `conflict` (owned by a different client label).

## Tunneling

Each stream the server opens for an incoming request starts with one
length-prefixed frame (u32 big-endian length + UTF-8 JSON string) carrying
the route hostname, followed by the raw HTTP/1.1 request bytes; the client
pipes the stream to the matching local backend and the response flows back
on the same stream. The local backend address never leaves the client.

## Conflict & reconnect rules

- Ownership is bound to the client-chosen `X-Jumar-Client` label (any non-empty
  value; the header is required): a new connection with the same label
  replaces that label's routes (last wins per owner); a different label
  registering an owned host gets `conflict`.
- Server restart: routing table is empty except the control entry; clients
  reconnect with backoff and re-register.
- Graceful re-registration (soft-drain of the old connection) is tracked
  as a GitHub issue.
