# Registration & tunneling protocol

> **Audience:** developers implementing the wire protocol and operators debugging it.

Status: implemented (wire **v4**, since 0.4.0); e2e-covered in
`tests/e2e/run.sh`. Wire v4 replaced v1–v3 in 0.4.0 (flag day, see §9) —
pre-v4 wire code is removed; a v4 server answers pre-v4 `Upgrade` offers
with a clear 400.

Section numbers (§1–§9) are stable citation targets: code comments and
other docs cite this document by section, not by issue.

## §1 Transport

- The edge listens on the ports declared in the server config's
  **`[[listeners]]` table** — one entry per port, each with a fixed
  mode: `sni` (TLS terminated at the edge, routing by the TLS SNI name
  only) or `passthrough` (raw TCP, port-based routing). By default the
  control channel shares its configured sni-mode listener via the
  `control` address, dispatched by SNI; a dedicated
  `admission = "control_only"` listener is supported.
  TLS is terminated by the server on sni listeners (one or more wildcard
  certificates, selected by SNI — unmatched SNI names are refused at the
  handshake); passthrough listeners pipe raw TCP end-to-end.
- Since the edge never parses visitor HTTP on data routes: sni-mode
  routing uses the SNI name exclusively, so there is no Host-header
  confusion and no header-parsing attack surface. HTTP appears in the control
  handshake itself (an HTTP/1.1 Upgrade request) and in edge error
  responses (502/503) written to sni visitor paths.

## §2 Route keys

Every route — host-routed or port-only — is keyed by the pair
**(edge port, optional hostname)** in the server's routing table and in
the client's route list. Lookup is **exact**: no fallback, no any-port
wildcard, no cross-port transparency. The same hostname on two ports is
two independent routes and may map to two different backends.

The key's text form (config `edge` values) uses one shared grammar,
parsed once in `common`:

| Form | Meaning |
|---|---|
| `host` | host route, port 443 (default-port form) |
| `host:port` | host route on an explicit port |
| `:port` | port-only route (leading colon mandatory, so bare numeric strings stay hostnames) |

The canonical form always carries the port (`host:port` / `:port`).
Malformed values (`host:`, `:`, `:abc`, port 0) are rejected with a clear
error. On the wire, a route key is an `Identity` protobuf message
(`listen_match` = hostname, empty for port-only; `listen_port`).

## §3 Control channel (wire v4)

The reserved `control` address (e.g. `jumar.example.com:443` — hostname
mandatory, port default 443, same grammar as above) is pre-seeded in the
server's routing table under its **(port, hostname)** key with owner
`None` (internal), on its configured sni-mode listener; a connection
whose SNI name matches it is dispatched to the control handshake.
External clients always own routes under `Some(owner)` — the
(principal, label) pair, see below — so the control route can never
match an external owner: an authorized registration of that exact key
yields `conflict` (unauthorized principals get `not_authorized` first). Per-port semantics: the control hostname is reserved
only on its exact **(port, hostname)** key.

### §3.1 Handshake (option A1)

The HTTP/1.1 Upgrade carries **only transport auth and version negotiation**:

```
client →  GET / HTTP/1.1
          Host: jumar.example.com
          Authorization: Bearer <token>
          Connection: Upgrade
          Upgrade: jumar-control-v4

server →  401 Unauthorized + WWW-Authenticate: Bearer   (bad/unknown token;
                                                       connection never upgrades;
                                                       repeated bad tokens per
                                                       source IP change to 429
                                                       after a threshold)
   or     400 Bad Request + X-Jumar-Error              (unsupported Upgrade
                                                       version — pre-v4 offers
                                                       included, flag day; the
                                                       response is FIXED and does
                                                       not echo the offered value.)
   or     429 Too Many Requests + Retry-After            (handshake rate limit or
                                                       auth-failure threshold
                                                       exceeded for this source IP)
   or     101 Switching Protocols
          Upgrade: jumar-control-v4                      (echoes the negotiated version)
```

All pre-upgrade hardening is unchanged: per-IP handshake rate limit,
auth-failure throttling (401 → 429), header-read deadline (slowloris),
and the global control-connection cap all apply before the 101.
There are **no** `X-Jumar-Client` / `X-Jumar-Route` /
`X-Jumar-Accepted` / `X-Jumar-Rejected` headers anymore — identity and
routes moved into the control stream.

### §3.2 Control stream

After the 101, the TLS connection becomes a yamux
multiplexed connection. The **client opens exactly one stream — the
control stream**; the server relaxes the old
"clients never open streams" invariant to exactly that: a second
client-opened stream is a protocol error and closes the connection.
The server opens one stream per incoming visitor connection. A client
that never opens its control stream is closed after the header
deadline. All control messages are **protobuf** (`prost`, hand-written
structs in `crates/common/src/control/proto.rs`; the `.proto` reference
is `crates/common/proto/jumar.control.v4.proto`) — JSON left the wire
entirely with v4.

### §3.3 Framing (10-byte fixed header)

```
+--------------+------+---------+---------+-------------+
| wire_version | type |   seq   | length  |   payload   |
|    u8 = 4    |  u8  | u32 LE  | u32 LE  | (length B)  |
+--------------+------+---------+---------+-------------+
```

- `wire_version`: checked before parsing; mismatch → protocol-error
  close. Framing changes require a version bump.
- `type`: unknown → skip `length` bytes, continue; counted in a
  rate-limited warn log.
- `seq`: per-sender, per-connection, monotonic from 1. The receiver
  enforces strict +1 per frame (known or unknown type): a gap, a
  replay, or a wrap without prior notice → protocol-error close. Ack
  correlation + log correlation ("applied snapshot seq 42").
- `length`: always present so unknown types can be skipped. Max payload
  **1 MiB** (protocol constant); oversize → protocol-error close.

### §3.4 Inbound frame rate limit

Each side enforces ONE token bucket over **all** incoming control-channel frames, flat cost 1 per
frame (no per-type weighting): burst **64** frames, sustained refill
**10 frames/s**. An empty bucket → protocol-error close. Legitimate
traffic stays far below the bucket (one Pong per ping interval,
occasional Result frames, rare RouteSnapshots on connect/reload); the
limit exists so a flooding peer can neither starve the receiver's
liveness/deadline ticks and stream-open processing nor drive
unthrottled snapshot validate/apply work and logging. The limit
is enforced in each side's control-stream reader, before the frame
reaches the state machine.

### §3.5 Message types

| ID | Message | Direction | Receiver behavior |
|---|---|---|---|
| 0x01 | `Hello` | C → S | negotiate, identify owner |
| 0x02 | `HelloAck` | S → C | registration status: proceed or wait |
| 0x10 | `Ping` | both | reply `Pong`, same nonce |
| 0x11 | `Pong` | both | match outstanding ping; never reply |
| 0x20 | `RouteSnapshot` | C → S | replace desired route state |
| 0x21 | `SnapshotAck` | S → C | accepted/rejected |
| 0x7F | `Result` | both | exception reply for a seq |

ID gaps are deliberate, for future insertions. Server events
(`Revocation`, `RotationNotice`) are out of v4 → future `SERVER_EVENTS`
capability (#98, with #59). ALPN is its own feature (#99, deferred):
`Route.alpn` field 2, Tier 1 additive (see §4.6).

### §3.6 Messages

See the `.proto` reference for the authoritative field
numbers; field numbers are never reused:

```protobuf
message Hello { uint64 capabilities = 1; string client_id = 2; }
message HelloAck { uint64 capabilities = 1; uint32 wait_hint_secs = 2; }
message Liveness { uint64 nonce = 1; }  // payload of Ping and Pong
message Route { Identity identity = 1; }  // future payload (alpn = 2) attaches HERE
message Identity { string listen_match = 1; uint32 listen_port = 2; }
message RouteSnapshot { repeated Route routes = 1; }
message Rejected { Route identity = 1; ErrorCode code = 2; string detail = 3; }
message SnapshotAck { repeated Route accepted = 1; repeated Rejected rejected = 2; }
message Result { uint32 in_reply_to = 1; ErrorCode code = 2; string detail = 3; }
enum ErrorCode {
  OK = 0; GRANT_MISSING = 1; IDENTITY_UNSUPPORTED = 2; OWNER_CONFLICT = 3;
  SUPERSEDED = 4; SEQ_EXHAUSTED = 5;
  LABEL_INVALID = 6; OWNER_CAP_EXCEEDED = 7; ROUTE_LIMIT = 8;
  PORT_NOT_ROUTABLE = 9;
}
```

`Rejected.detail` / `Result.detail` carry the precise reason
(`not_authorized`, `no_listener`, `mode_passthrough`, `conflict`,
`too_many_routes`, `port_not_routable`, …) — the granularity the v3
header strings had.

### §3.7 SnapshotAck correlation

`SnapshotAck` carries no
`in_reply_to` — the client correlates acks to snapshots **FIFO over the
ordered control stream** (exactly one ack per snapshot, in send order — stale updates from
purged connections are dropped inert as the connection is torn down).
The client keeps at most **one snapshot outstanding**: a desired-state
change while one awaits its ack is parked and sent when the ack
arrives (every snapshot is full state, so nothing is lost) — a server
that never acks cannot grow client state without bound.
`Result.in_reply_to`, by contrast, is validated against the outstanding
request where one exists (e.g. a Hello rejection must answer the Hello's
seq; the unsolicited `SEQ_EXHAUSTED` farewell uses `in_reply_to = 0`).
Client-side ack CONTENT validation is defensive rather than strict:
unparseable accepted routes are dropped, invalid rejected routes
default to port 0 / code Ok, and an established-state `Superseded`
closes without correlation.

## §4 Semantics

### §4.1 Registration & owner key

- **Owner key** = `(principal, client_id)`: principal from the token's
  auth rule (server-side), `client_id` from `Hello`. Identical to the
  `(principal, label)` ownership model.
- **Normal registration**: `Hello` → `HelloAck{wait:0}` →
  `RouteSnapshot` → `SnapshotAck`. The owner key is claimed at
  Hello-accept; label validation (128 bytes) and the live-owner cap
 are checked there, post-upgrade, answered with `Result`
  (`LABEL_INVALID` / `OWNER_CAP_EXCEEDED`) correlated to the Hello's
  seq, then the connection closes.
- **Capabilities**: `Hello.capabilities` ∩ server capabilities is
  echoed in `HelloAck`. No bits are defined yet (`SERVER_EVENTS` is
  #98).
- **HelloAck deadline (client side)**: the client bounds its HelloAck
  wait by its liveness timeout measured from the Hello's confirmed
  transmission (write completion) — a server
  that answers pings but never sends HelloAck cannot park the client
  connected-but-unregistered (liveness only fires on UNANSWERED
  pings). Expiry closes with a distinct reason, and a connection that
  never reached `HelloAck{wait:0}` counts as never-registered for
  backoff purposes (the stability timer starts at registration).

### §4.2 Desired-state snapshots (WYSIWYG)

The client
pushes its full desired route set; after each `RouteSnapshot` the
owner's server-side set is **exactly the accepted routes**. Rejected
routes are dropped even if previously live (a transient rejection
puts the route down until the next push); an all-rejected snapshot
leaves the owner serving **nothing**. Both sides log rejections
loudly. There is no client-side rollback (KISS): the client treats
its config as the truth and re-pushes on the next config change or
reconnect. This deliberately supersedes handshake-era "an empty
handshake never evicts" — v4 has no handshake-time registration; the
snapshot is an explicit desired-state push on an authenticated
connection. Snapshots are idempotent.

### §4.3 Arbitration (duplicate owner key, serialized per key)

A second
`Hello` for a key with a live connection gets a `HelloAck{wait_hint_secs}`
(or an immediate `OWNER_CONFLICT` rejection during the per-key probe
cooldown) and holds its snapshot (deferred = unregistered). The server **probes the incumbent** with a `Ping`
(ping doubles as the probe — there is no dedicated probe message
type), deadline = `liveness_timeout`:

- incumbent answers in time → incumbent keeps everything; contender
  gets `Result{SUPERSEDED}` (correlated to its Hello's seq) and
  closes. A live legitimate client survives takeover attempts —
  strictly better than v3's same-key eviction, where a stolen token
  reconnecting instantly hijacked the routes. Takeovers are logged
  loudly on both sides.
- incumbent silent past the deadline (or demonstrably closed) →
  incumbent purged (routes + registration), contender gets the final
  `HelloAck{wait:0}` and snapshots. The routing gap between purge and
  re-registration is accepted (the purged connection's routes were
  non-functional anyway).
- a third connection during arbitration **or the winner's pending claim**
  is rejected (`OWNER_CONFLICT`); a contender that dies mid-arbitration
  aborts it (incumbent keeps everything), and a winner that dies before
  claiming releases the owner-key reservation.

The probe's response window starts when its Ping write **completes**, not
when the Hello or probe event is queued. If the probe has not
started writing within one `liveness_timeout`, the deferred contender is
resolved as `SUPERSEDED` and the incumbent keeps the owner key. This
queue bound is enforced both by timer ticks and by the actual write-start
event, so a stalled driver cannot bypass it. A stalled write is bounded
by the write/close path; after a successful write, the fresh response
deadline determines the outcome. Only the earliest valid post-transmission
Pong arrival is retained, so duplicate Pongs cannot overwrite timely
proof with a later timestamp. Probe Pong matching is separate from
ordinary ping liveness: only the arbitrator can expire a probe, never
the machine's generic `PeerDead` check, so stale adapter event orderings
cannot purge an incumbent.
Aborting an arbitration retracts the probe's arbitration **and liveness**
effect, both before and after send feedback. An already-sequenced Ping
may still be written (avoiding a sequence gap), but late send feedback
can neither revive the aborted arbitration nor arm a liveness deadline.

### §4.4 Liveness

One knob per side — server `limits.liveness_timeout_secs`,
client `liveness_timeout_secs` (both default 15 s; the value is NOT
negotiated — the operator aligns the two).
Ping interval = timeout/3, both directions; no `Pong` within the
timeout → peer dead → the server purges, the client reconnects.
The timeout is measured from the ping's confirmed transmission
(write completion), not from when the send was decided — a stalled
write must not eat the liveness budget, and a Pong that arrives
within the timeout of the actual transmission always counts.
A Pong that arrived BEFORE the ping's transmission never counts:
ping nonces are sequential and hence guessable, so a pre-transmission
Pong is a guessed-nonce spray, not an answer. The same postdating
rule (arrival >= confirmed transmission) applies to arbitration
probe Pongs.
Arbitration deadline = the same timeout, measured from successful probe
transmission. `wait_hint_secs` = **4× the timeout**: queue (1×) +
bounded write (1×) + response (1×) + scheduling margin (1×). The client
caps its wait at `min(hint, absolute_cap, 4× local_timeout)` — an
effective 60 s by default, scaling automatically with non-default
timeouts and live timing reloads — and reconnects on expiry. The local
cap still leaves the 1× margin after the server's latest resolution;
the server and client liveness values themselves must be aligned. **Worst-case visitor outage on a silently-dead
path (blackhole) is ≈ 4× the timeout** (client detection at ~1× plus
queue/write/response arbitration at up to 3×); a clean TCP death purges
instantly.

### §4.5 Errors, seq exhaustion, stale updates

- **Errors**: `Result` is the exception channel — every message has
  exactly one normal reply, *or* a `Result` with non-OK code, never
  both. `Pong`, `Result`, `HelloAck` and `SnapshotAck` are never answered. `Result.in_reply_to`
  correlates to the answered message's seq (0 = unsolicited, used by
  the SEQ_EXHAUSTED farewell).
- **Seq exhaustion**: when the next seq would exceed `2^32 − 8`, the
  sender sends `Result{SEQ_EXHAUSTED}` (with that next seq) and closes
  gracefully; the receiver logs and closes (the client's redial loop
  reconnects). Wrap without prior
  notice → protocol-error close (caught by the strict +1 check).
- **Stale updates**: applies are guarded by a globally unique
  connection id plus a per-owner-key generation counter — a
  purged connection's late messages are inert.

### §4.6 Identity rule & evolution policy

- **Identity rule**: everything inside `Identity` is route
  identity; equality is semantic over known fields. Unknown *content*
  inside `Identity` (detected on the raw bytes via decode → re-encode →
  length-compare, since prost discards unknown fields) → reject that
  route with `IDENTITY_UNSUPPORTED`. Unknown fields elsewhere
  (including the `Route` wrapper, where future payload like `alpn`
  attaches) are ignored — Tier 1 additive growth needs no bump and no
  capability. Caveat: protobuf *groups* (wire types 3/4) are rejected by
  the raw wire walker — anywhere in snapshot wire (outer or nested
  inside a `Route`/`Rejected`) that is a protocol-error close, checked
  on the raw bytes BEFORE any prost decode. The same pre-decode nested
  cap rejects duplicate `Identity` occurrences inside a `Route` (and
  duplicate wrapper `Route` occurrences inside a `Rejected`) as
  protocol-error close — raw-wire abuse, like the outer route cap —
  so an adversarial message cannot force O(n) prost merge work or
  collection before rejection. Per-route `IDENTITY_UNSUPPORTED`
  rejections remain for semantic content problems: unknown content
  inside the single `Identity`, invalid port, missing identity.
- **Evolution policy**: Tier 1 additive (new optional fields,
  new message types — skipped via `length`); Tier 2 new semantics
  (gated by the negotiated `capabilities` intersection); Tier 3
  breaking (changed meaning of known fields, framing changes →
  wire-version bump).

## §5 Authentication & authorization

- Server config holds **auth rules only** — no per-client entries, so new
  stacks join with just a token (zero server reconfiguration):
  `[[auth]] token = "..." (or `token_sha256 = "<64 hex>"`)
  allowed_hostnames = ["*.example.com", ...]`
- Auth = the Bearer token in the HTTP Upgrade handshake. The server
  SHA-256-hashes the candidate and looks the digest up in the principal
  table (ordinary HashMap equality, not a constant-time comparison —
; safety rests on preimage resistance and randomized bucket
  placement). Each token appears in exactly ONE `[[auth]]` rule.
- `allowed_hostnames` grants are exact hosts or single-level wildcards
  (`*.example.com` covers `toolb.example.com` but neither the apex nor
  deeper subdomains). They apply to host routes on any host-routed port.
- Route validation happens **per RouteSnapshot** (was: per handshake),
  in order: `invalid_hostname`, `not_authorized` (hostname
  outside `allowed_hostnames`, or port-only route's port outside
  `allowed_tcp_ports`) — **grants are checked before any listener-table
  lookup**, so an unauthorized probe gets the same `not_authorized`
  regardless of whether the port exists, its mode, or its admission
  policy (listener configuration is only disclosed for granted routes,
) — then `no_listener` (port not in `[[listeners]]`),
  `mode_<mode>` (fail fast on keys that could never match: a hostname
  route on a passthrough port, a port-only route on a host-routed port),
  `port_not_routable` (the port's admission is `control_only` — such
  routes can never serve visitors), `conflict` (key owned by a
  different owner — different principal or label), `too_many_routes`
  (beyond the derived `4×R` snapshot cap). Identity-level problems
  (unknown content, invalid port, missing identity) are rejected with
  `IDENTITY_UNSUPPORTED` before policy checks. Rejections are per-route
  in the `SnapshotAck`; the accepted subset applies. Additionally, a
  raw snapshot beyond 4× the soft cap (minimum 256 routes, counted on
  the raw bytes before decoding) is abuse — the connection is
  protocol-error-closed instead of per-route rejection — and so are
  the pre-decode nested raw caps (duplicate `Identity` occurrences,
  groups anywhere in the snapshot wire; see §4.6).
- Port-only routes are a strict allowlist: only configured passthrough
  listener ports granted to the principal via `allowed_tcp_ports`.
  Clients declare all routes — host and port-only — from one unified
  `[[routes]]` list (`edge` + `backend`); the backend mapping never
  leaves the client.
- Authenticated growth bounds: client labels capped
  at 128 bytes (checked at Hello → `LABEL_INVALID`); routes per snapshot
  capped (derived `4×R` → `ROUTE_LIMIT`); live owners per principal
  capped (derived `8×C` → `OWNER_CAP_EXCEEDED` at Hello); live control
  connections globally capped (derived `8×C` → 429 at the handshake).
  All concurrency caps derive from the base knobs `expected_clients`
  (C), `expected_visitors_per_client` (V), `expected_routes_per_client`
  (R) — see LIMITS.md for the derivation table.

## §6 Tunneling

Each stream the server opens for an incoming connection starts with one
**`StreamOpenV4` protobuf frame** — `u32 LE length + payload` (minimal
data framing: one frame per stream, unambiguous by
position, version fixed per control connection; payload capped at 4 KiB
on the client read — far below the general 1 MiB `MAX_FRAME_PAYLOAD`,
since even a maximal 253-octet hostname fits comfortably (checked before
allocation; the hostname is additionally validated against the 253-octet
DNS limit) — followed by the raw
visitor bytes (unexamined by the edge); the client pipes the stream to
the matching local backend and the response flows back on the same
stream. The local backend address never leaves the client.

`StreamOpenV4` carries only **edge-side facts**:

| field | meaning |
|---|---|
| `port` | the edge port the visitor connected to; part of the route key and the PROXY destination port |
| `hostname` | the SNI name the visitor used (sni-mode listeners); absent for port-only routes |
| `peer` | the visitor's address as observed by the server (server-authoritative, the visitor cannot spoof it) |
| `tls_terminated` | whether the edge terminated the visitor's TLS; informational — it sets the PROXY v2 SSL TLV (PP2_CLIENT_SSL) in `v2-ssl` mode only, and is NOT a gate for v1/v2 PROXY injection |

Client rule: the frame's (port, hostname) pair is looked up
**exactly** in the client's route list — the same key model as the
server's table.

If the client connection has reached its concurrent stream limit, the
server answers `503 Service Unavailable` + `Retry-After` instead of
opening a stream — on **sni** listeners, where visitors speak HTTP. On
**passthrough** listeners the connection is simply closed: passthrough
never interprets the visitor's protocol, so HTTP bytes must never be
written into a raw-TCP stream (reverting). The limit is
enforced on both sides: the server's derived stream pool (`4×V`)
caps streams it opens, and the client's derived inbound cap (`4×V` from
its own `expected_visitors_per_client`, default 64 → 256)
caps streams it accepts — the effective end-to-end limit
is **min** of the two. When the client-side cap is hit the client drops
the excess stream silently (log-counter limited); the server cannot
answer 503 for a stream it already opened. Since the server
additionally enforces a per-source stream budget within each client
connection (derived `max(4, V/8)`; keyed like the other per-IP limits —
canonical IP, IPv6 hierarchically by /64 → /56 → /48):
one source holds at most that many of the pool's slots, so a few
addresses holding idle (passthrough) streams can no longer starve all
of a client's routes (round-5 M1). The client
additionally rate-limits inbound stream opens (derived `8×V` per second,
default 512/s, burst = the derived inbound cap) —
protection against a compromised server churning tasks, backend dials
and logs; the default is sized so honest visitor churn (the server's
per-source connection rate is 20/s) cannot starve legitimate visitors.

### §6.1 Visitor metadata (PROXY protocol, client-side opt-in)

Backends often need the visitor's real IP (logs, fail2ban, rate
limiting). Since the server pipes raw bytes and must stay simple, the
visitor address is delivered in the stream-open frame (`peer` field)
and the **client** optionally prepends a PROXY protocol header to the
backend connection. Per route, `proxy_protocol` selects the mode:

| Mode | Header | Notes |
|---|---|---|
| `off` (default) | none | backends that don't expect a PROXY line would reject it |
| `v1` | `PROXY TCP4 203.0.113.7 192.0.2.10 51234 443\r\n` | text line; legacy `proxy_protocol = true` means v1 |
| `v2` | binary header (signature, family, src/dst addr+ports) | compact, binary-safe |
| `v2-ssl` | v2 + PP2_CLIENT_SSL TLV | marks "visitor→edge was TLS, edge→backend is plaintext" — accurate for all current sni-mode routes |

(source = visitor from the frame, destination = the edge address as
connected by the client; on address-family mismatch the destination is
a same-family placeholder). This is **opt-in per route** in the client
config because the header breaks HTTP servers that do not expect it.
Put a reverse proxy that speaks PROXY protocol in front of the backend
(Caddy `listener_wrappers` `proxy_protocol`, nginx `proxy_protocol` on
`listen`, HAProxy `accept-proxy`) and it translates the header into
`X-Forwarded-For` & co. The proxy must only trust PROXY headers from
the jumar client (its docker network), and it must overwrite — not
append to — any `X-Forwarded-For` the visitor sent.

## §7 Terms

- **token** — the credential in the `Authorization` header (rotatable).
- **principal** — the stable identity a token authenticates: the
  `[[auth]]` rule it matches, identified by its explicit `id` or, by
  default, its position in the array. Principals survive token rotation.
- **client_id / label** — the client-chosen name sent in `Hello`; a
  route group *within* a principal. Capped at 128 bytes.
- **connection** — one ephemeral control channel (TCP + TLS + HTTP
  Upgrade + yamux + control stream).
- **generation** — per-owner-key counter, incremented at each
  Hello-accept; with the globally unique connection id it makes stale
  updates from purged connections inert (see §4.5).

## §8 Conflict & reconnect rules (v4)

- **Ownership** is the **(principal, client_id)** pair. A
  **different principal** using the same label is a different owner:
  its routes get `conflict` on the victim's keys (after the grant
  check — unauthorized principals get `not_authorized` first) —
  cross-principal takeover is impossible by construction.
- **Duplicate owner key → probe-first arbitration** (see §4.3):
  the live incumbent wins; a stolen token reconnecting can no longer
  instantly hijack the routes (v3's last-one-wins is gone). Within one
  principal, tokens shared across stacks can still *attempt* takeovers
  of each other's labels — they now lose while the legitimate client is
  alive (accepted; use distinct labels or distinct rules).
- **Legitimate reconnects tear down first**: on an
  identity change (token, label, server, CA) the client closes the old
  connection before dialing — a clean TCP close purges instantly, so
  no arbitration wait. Routes-only changes never reconnect: they push a
  `RouteSnapshot` on the live stream. Changing the label *within* the
  same connection is a follow-up feature (#101).
- **Server restart**: routing table is empty except the control entry;
  clients reconnect with backoff and re-register (Hello + first
  snapshot).
- **Liveness**: silently-dead paths (NAT timeout, blackhole) are
  detected by ping/pong within `liveness_timeout`; worst-case visitor
  outage ≈ 4× the timeout including delayed-probe arbitration (see
  §4.4).

## §9 Versioning & compatibility

**Pre-1.0 versions are `0.a.b`: `a` is the breaking line, `b` is the
release counter within that line.** Breaking changes increment `a` and
reset `b` to 0; everything else increments `b`. From 1.0.0 on, standard
semver applies (`a.b.c`: breaking / feature / bugfix).

What counts as breaking: wire-protocol changes (control-channel
handshake, framing, messages, routing semantics) and removals of
documented behavior. Everything else — features, bug fixes, additive
optional configuration knobs (backward compatible, defaults unchanged),
internal changes — is not breaking and increments `b`.

**v4 is a flag-day break**: the server negotiates
only `jumar-control-v4` via the `Upgrade` header and answers any other
offer with a clear 400; the client refuses a server that does not echo
`jumar-control-v4` in the 101 ("upgrade the server first"). Pre-v4 wire
code (v1/v2/v3 handshakes, JSON stream frames) is removed. The
deprecation path is the release line itself: 0.3.x stays available, and
`--self-update` refuses crossing the breaking line unless `--force` is
given.

Open work is tracked in GitHub issues.
