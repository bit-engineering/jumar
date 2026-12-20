# Registration & tunneling protocol

Status: implemented; e2e-covered in `tests/e2e/run.sh`.

## Transport

- The edge listens on the ports declared in the server config's
  **`[[listeners]]` table** (#62) — one entry per port, each with a fixed
  mode: `https` (TLS + Host-header routing), `sni` (TLS + SNI routing),
  `passthrough` (raw TCP, port-based routing). There is no separate control
  port: the control channel lives on https-mode listeners via
  `control_hostname`. TLS is terminated by the server on https/sni
  listeners (one or more wildcard certificates, selected by SNI);
  passthrough listeners pipe raw TCP end-to-end.
- HTTP/1.1 only on https-mode listeners (ALPN `http/1.1`).

## Control channel (client → server)

The reserved `control_hostname` (e.g. `jumar.example.com`, covered by a
wildcard certificate) is pre-seeded in the server's routing table with
owner `None` (internal). External clients always own routes under
`Some(owner)` — the (principal, label) pair, see below — so the control
route can never match an external owner —
registering it always yields `conflict`.
A request to it performs the control handshake:

```
client →  GET / HTTP/1.1
          Host: jumar.example.com
          Authorization: Bearer <token>
          X-Jumar-Client: <client-chosen ownership label>
          X-Jumar-Route: toolb.example.com        (repeatable)
          X-Jumar-TCP-Route: 2525                 (repeatable, v3 only, #61)
          Connection: Upgrade
          Upgrade: jumar-control-v3

server →  401 Unauthorized + WWW-Authenticate: Bearer   (bad/unknown token;
                                                       connection never upgrades;
                                                       repeated bad tokens per
                                                       source IP change to 429
                                                       after a threshold)
   or     400 Bad Request                                 (missing/invalid X-Jumar-Client,
                                                       no route headers, TCP routes on a
                                                       pre-v3 connection, or
                                                       unsupported Upgrade version)
   or     403 Forbidden + X-Jumar-Rejected              (all routes rejected —
                                                       no upgrade into a dead tunnel)
   or     429 Too Many Requests + Retry-After            (handshake rate limit or
                                                       auth-failure threshold
                                                       exceeded for this source IP)
   or     101 Switching Protocols
          Upgrade: jumar-control-v3                      (echoes the negotiated version)
          X-Jumar-Accepted: toolb.example.com
          X-Jumar-Rejected: evil.example.com:not_authorized
```

**Protocol versions.** The `Upgrade` header negotiates the stream-frame
format so servers and clients can be upgraded independently:

- `jumar-control-v3` (0.3.0, #61/#63): stream-open frames are `StreamOpenV3`
  objects carrying edge-side facts — edge port, hostname (host-routed
  listeners only), visitor address, TLS-terminated flag (see *Tunneling*).
  Adds raw-TCP route registration via `X-Jumar-TCP-Route`. Current servers
  and clients negotiate v3; a client refuses a server that does not echo
  `jumar-control-v3` in the `101` (upgrade the server first).
- `jumar-control-v2`: stream-open frames are `StreamHello`
  objects carrying the visitor address (see *Tunneling*).
- `jumar-control-v1` (0.1.x): legacy hostname-only frames. The server
  still accepts v1 handshakes and serves v1 frames, so 0.1.x clients keep
  working against a new server. A v2 client refuses a server that does not
  echo `jumar-control-v2` in the `101` (upgrade the server first).
- Any other `Upgrade` value gets `400`, no upgrade.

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
  `conflict` (owned by a different owner — different principal or label).
- Raw-TCP routes (#61/#62): `X-Jumar-TCP-Route: <port>`, v3 connections only
  (pre-v3 → `400` + `X-Jumar-Error`). Checks, in order: `invalid_port`,
  `no_listener` (port not in `[[listeners]]`), `mode_<mode>` (listener mode
  is not `passthrough` — client-visible: the configured mode),
  `not_authorized` (port not in the auth rule's `allowed_tcp_ports`),
  `conflict`. Accepted entries are reported as `tcp:<port>` and live in the
  same routing table under those synthetic keys (hostnames can never contain
  ':', so no collision) — ownership, eviction and cleanup semantics are
  identical to hostname routes. Registration is a strict allowlist: only
  configured passthrough listener ports granted to the principal. Clients
  declare TCP routes from their `[[tcp_routes]]` config (edge port → local
  backend); the backend mapping never leaves the client.

## Tunneling

Each stream the server opens for an incoming request starts with one
length-prefixed frame (u32 big-endian length + JSON), followed by the raw
HTTP/1.1 request bytes; the client pipes the stream to the matching local
backend and the response flows back on the same stream. The local backend
address never leaves the client.

- **v3 frame** — a `StreamOpenV3` object carrying only **edge-side facts**
  (#61); backend addresses never leave the client — the client maps the
  route identity to its configured backend locally:
  `{"port": 443, "hostname": "toolb.example.com", "peer": "203.0.113.7:51234", "tls_terminated": true}`
  - `port` — the edge port the visitor connected to. Doubles as the route
    identifier for port-based routes and as the PROXY destination port.
  - `hostname` — present when the listener routes by host (Host header or
    SNI); absent for pure port forwarding (passthrough). Client rule:
    hostname present → hostname-route lookup, absent → port-route lookup.
  - `peer` — the visitor's address as observed by the server
    (server-authoritative, the visitor cannot spoof it).
  - `tls_terminated` — whether the edge terminated the visitor's TLS.
    Decides whether the payload is plaintext and whether the client may
    inject a PROXY line / set the PROXY v2 SSL flag.
  The fields are independent, so listener modes compose orthogonally:
  https (port + Host header + tls_terminated), sni (port + SNI +
  tls_terminated), passthrough (port only), http (future: port + Host
  header, no TLS). sni-mode listeners reuse hostname routes and work with
  any client version (v1/v2 frames carry the hostname); passthrough
  listeners require v3 clients.
- **v2 frame** — a `StreamHello` object:
  `{"hostname": "toolb.example.com", "peer": "203.0.113.7:51234"}`.
  `peer` is the visitor's address as observed by the server (the TLS peer
  of the incoming connection) — server-authoritative, the visitor cannot
  spoof it.
- **v1 frame** — a plain JSON string with just the hostname (0.1.x
  clients).

If the client connection has reached its concurrent stream limit
(`limits.max_streams_per_client`), the server answers `503 Service
Unavailable` + `Retry-After` instead of opening a stream.

### Visitor metadata (PROXY protocol, client-side opt-in)

Backends often need the visitor's real IP (logs, fail2ban, rate limiting).
Since the server pipes raw bytes and must stay simple, the visitor
address is delivered in the v2 `StreamHello` frame and the **client**
optionally prepends a PROXY protocol header to the backend connection
(#52). Per route, `proxy_protocol` selects the mode:

| Mode | Header | Notes |
|---|---|---|
| `off` (default) | none | backends that don't expect a PROXY line would reject it |
| `v1` | `PROXY TCP4 203.0.113.7 192.0.2.10 51234 443\r\n` | text line; legacy `proxy_protocol = true` means v1 |
| `v2` | binary header (signature, family, src/dst addr+ports) | compact, binary-safe |
| `v2-ssl` | v2 + PP2_CLIENT_SSL TLV | marks "visitor→edge was TLS, edge→backend is plaintext" — accurate for all current HTTPS routes |

(source = visitor from the frame, destination = the edge address as
connected by the client; on address-family mismatch the destination is a
same-family placeholder). This is **opt-in per route** in the client
config because the header breaks HTTP servers that do not expect it. Put
a reverse proxy that speaks PROXY protocol in front of the backend
(Caddy `listener_wrappers` `proxy_protocol`, nginx `proxy_protocol` on
`listen`, HAProxy `accept-proxy`) and it translates the header into
`X-Forwarded-For` & co. The proxy must only trust PROXY headers from the
jumar client (its docker network), and it must overwrite — not append
to — any `X-Forwarded-For` the visitor sent (Caddy ignores incoming XFF
by default; verified by an e2e spoof test).

## Terms

- **token** — the credential in the `Authorization` header (rotatable).
- **principal** — the stable identity a token authenticates (#58): the
  `[[auth]]` rule it matches, identified by its explicit `id` or, by
  default, its position in the array. Principals survive token rotation.
- **client_id / label** — the client-chosen `X-Jumar-Client` name; a
  route group *within* a principal.
- **connection** — one ephemeral control channel.

## Conflict & reconnect rules

- Ownership is the **(principal, label) pair** (#58): a new connection
  with the same owner replaces that owner's connection and **all** of
  its routes — **last one wins, by design**. This is what allows
  reconnects and route changes with zero server reconfiguration.
  A **different principal** using the same label is a different owner:
  its registrations get `conflict` on the victim's hosts instead of
  evicting them — cross-principal takeover is impossible by
  construction. Within one principal, tokens shared across stacks can
  still take over each other's labels (accepted; see
  [THREAT-MODEL.md](THREAT-MODEL.md)). A handshake that accepts no
  route never evicts (#14).
- Server restart: routing table is empty except the control entry; clients
  reconnect with backoff and re-register.
- Graceful re-registration: the server soft-drains the evicted connection
  (in-flight streams finish, 60s grace backstop, #6). Clients watch their
  config file and re-dial on change (live reload, #6): the new connection
  registers the new route set while the old one keeps serving in-flight
  streams until the drain retires it. An invalid edit is logged and the
  previous config keeps running.

## Versioning & compatibility

**Pre-1.0 versions are `0.a.b`: `a` is the breaking line, `b` is the
release counter within that line.** Breaking changes increment `a` and
reset `b` to 0; everything else increments `b`. From 1.0.0 on, standard
semver applies (`a.b.c`: breaking / feature / bugfix). Example: v0.2.0
opened breaking line 2 (protocol v2), v0.2.1 was a feature release
within it.

What counts as breaking: wire-protocol changes (control-channel headers,
stream frames, routing semantics) and removals of documented behavior.
Everything else — features, bug fixes, additive optional configuration
knobs (backward compatible, defaults unchanged), internal changes — is
not breaking and increments `b`; the release notes state whether a
release is a feature or a bugfix release. Visitor-facing edge behavior
(the edge's responses to arbitrary HTTP clients) is not part of the
wire protocol.

Compatibility is enforced mechanically, not just by policy: the control
handshake negotiates the protocol version via the `Upgrade` header
(`jumar-control-v1`, `jumar-control-v2`, ...), so a newer server keeps
serving older clients and rolling upgrades work across version bounds.
New frame semantics must be introduced as a negotiated version, never as
a silent change to an existing one.

`--self-update` enforces the line boundary on bare-metal installs: it
refuses to cross a breaking line unless `--force` is given (#57).

Open work is tracked in GitHub milestones (`0.3.0`, `0.3.1`, ...).
