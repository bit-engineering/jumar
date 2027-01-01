# Threat model

> **Audience:** operators accepting residuals and developers preserving invariants.

What jumar protects, against whom, and which limitations are accepted design
decisions (not to be re-reported as findings). Every protection names its
mechanism so the release-step doc review (RELEASE.md) can check claims against
the code. Knob numbers: [LIMITS.md](LIMITS.md), hardening:
[HARDENING.md](HARDENING.md).

**Read "Accepted decisions" first** — it is the overview. The protections
below are the reference part and deliberately repeat no residuals.

## Assets

- **Bearer tokens** — server config holds `token` (plaintext) or `token_sha256`
  (hash only); a token grants route registration.
- **The routing table** — (port, optional hostname) → destination, incl. the
  internal control route.
- **Visitor traffic** — piped raw between visitors and client backends.
- **Certificate private keys** on the server (PEM, file-watcher reload).

## Actors

- **Visitors** (anonymous) — reach the configured listener ports (commonly 443)
  and dedicated raw-TCP ports.
- **Token holders** — operate client stacks; a token authenticates a principal
  (its `[[auth]]` rule); one principal may serve several stacks (labels).
- **Network attackers** — TLS protects payload confidentiality (not metadata)
  on the server↔client leg and on sni visitor legs; passthrough pipes raw TCP.

## Accepted decisions

Every accepted limitation lives here — nowhere else in this document. One
entry each, grouped by kind. If a protection below seems to contradict an
entry, the entry wins.

### Accepted residuals (risk remains, consciously accepted)

- **Shared addresses** — per-source limits cannot distinguish users behind one
  IP, NAT, or shared prefix; a valid token holder resets only their finest
  counter (coarse /56-/48 levels survive on IPv6).
- **Distributed slowloris** — can still fill the global handshake backstop; a
  dedicated control port does not isolate it. Mitigate with a firewall
  source-IP restriction (HARDENING.md).
- **Stolen token** — still authenticates; arbitration makes silent takeover
  harder, not impossible. Revocation/rotation is open work (#60/#98).
- **CA misissuance / DNS hijack** — publicly trusted certificates are still
  trusted (no key pinning; renewal would break pins). Mitigate with CT
  monitoring (HARDENING.md).
- **Compromised server** — can forge PROXY peer/tls_terminated toward
  PROXY-trusting backends.
- **Route enumeration** — within a covered zone, probing distinguishes "has a
  route" from "no route" by connection behavior; impact is small.
- **IP rotation** — per-IP trackers evict above ~10k entries, escaping the
  auth throttle; irrelevant with random ≥32-byte tokens (`openssl rand -hex
  32`), relevant for weak hand-picked ones.
- **Timing side channels** — response timing may leak coarse information; not
  systematically analyzed.
- **Log content** — peers can send secret-looking strings; treat logs as
  peer-provided data.
- **Memory bound** — the authenticated-memory bound relies on churn/rate
  assumptions (fixed caps exist; `last_probe` is TTL-pruned).
- **Resolver build stall (accepted residual)** — the client's single-flight
  resolver build reads system configuration through a blocking task; if that
  read never completes (a stalled local filesystem holding /etc/resolv.conf
  or the hosts file — a local-actor precondition, not remote-attacker
  driven), every hostname dial stays pinned to the incomplete build until
  process restart, surviving configuration repair. Each dial still fails
  honestly at its own deadline (no hang), literal-IP dials are unaffected,
  and restart recovers. Accepted: honest failure plus restart recovery is
  deemed sufficient for a local filesystem precondition. The stall covers
  the CONTROL dial too: with `server_addr` as a hostname the client cannot
  reconnect at all until restart, not just backend dials.
- **Blocking file-read accumulation on a stalled filesystem (accepted
  residual)** — `fsutil` reads run inside one READ_TIMEOUT (10 s), which
  bounds the await but cannot cancel an underlying blocking syscall; on a
  permanently stalled filesystem (dead NFS — a local-actor precondition,
  not remote-attacker driven) each timed-out read leaves its blocking
  operation outstanding. The client config watcher polls every 5 s flat
  and every dial re-reads a configured CA, both without single-flight, so
  blocked work accumulates without a fixed bound until filesystem recovery
  or process restart. Each read still fails honestly at its own deadline.
  Accepted: same local-filesystem precondition as the resolver build stall
  above; honest failure plus restart recovery is deemed sufficient.
- **Yamux receive buffering** — per control connection each peer buffers at
  most its aggregate receive window: client (2×4×V + 1) × 256 KiB ≈ 128 MiB,
  server (2×4×V + 1) × 256 KiB ≈ 128 MiB at the default V=64 (data in both
  directions plus control frames), sized from the derived app caps instead of
  the 1 GiB yamux default and bounded by an operational ceiling. Both sides
  size the transport stream cap as app cap + one app cap of headroom + 1
  control stream.
- **Yamux stream-cap termination under backpressure** — upstream yamux
  0.14.1 reclaims dropped stream handles only while no write frame is
  pending, so under write backpressure its stream count lags the
  application's slots, and an outbound open at the count cap tears down the
  WHOLE connection (headroom alone does not hold). Mitigations on the server:
  the edge drops the yamux handle before releasing the app slot, the driver
  polls inbound before outbound, and the outbound opener's guard never opens
  at the estimated transport cap, reserving one slot for the client-opened
  control stream that yamux also counts — it briefly pauses visitor data writes so
  reclamation can catch up and rejects the whole queued batch gracefully
  (stream-limit rejection) when the estimate stays at the cap. Pauses also
  fire periodically WITHOUT lag: the estimate counts lifetime opens between
  pause cycles, so a busy connection sees a ~100 ms visitor-data pause every
  ~(8×V − live) opens by design (a throughput tax, never a termination). Accepted residual: the
  guard's estimate confirms drops at pause expiry on the assumption that the
  pause let reclamation run; under sustained backpressure (not only a fully
  stalled peer) that assumption can fail, and the estimate can run below the
  real count; a fully stalled peer is additionally bounded by the write stall
  timeout. Workaround removal condition: a yamux RELEASE containing the
  upstream fixes — non-fatal cap handling on both the outbound and the
  inbound path and drop reclamation not gated on the pending write frame
  (tracked in libp2p/rust-yamux#242; PR #223 closed unmerged, PR #235 merged
  but unreleased as of this writing).
- **Yamux stream-cap termination on the client (accepted residual)** — the
  same upstream lag applies to the client's INBOUND path, which has no open
  guard: finished request tasks free their app slots immediately while yamux
  still counts those streams until their queued data frames drain (drop
  commands wait behind the pending write frame and round-robin behind each
  stream's queue). Under a saturated client→server uplink (visitor
  downloads) the lag can exceed the one-app-cap headroom, and an inbound SYN
  past the cap terminates the client's WHOLE control connection — all routes
  drop, then reconnect and arbitration follow. The reset-aware dial abort
  covers only streams still dialling, not finished ones; even legitimate
  peak load can trigger this (reachability math not measured). Accepted:
  same upstream removal condition as the server residual above
  (libp2p/rust-yamux#242).

### Scope limits (what jumar is not)

- **SNI-only routing** in `sni` mode — a client without SNI gets no route;
  `passthrough` routes by port instead. Non-HTTPS protocols need passthrough
  or PROXY.
- **Passthrough is raw TCP** — no HTTP semantics, no per-hostname routing;
  the backend sees the edge IP unless PROXY is enabled.
- **No clustering / persistence** — single server process, in-memory state; a
  restart drops all routes until clients re-snapshot.
- **Control hostname on other ports** — reachable only with explicit grants +
  an explicit route + `sni` mode + not `control_only`; the internal route
  itself cannot be claimed (see Protections).

### Operational responsibilities (yours, not jumar's)

- **Docker port publishing** — published ports bypass jumar's per-source
  limits entirely (the source becomes the Docker NAT gateway). Bind to
  `127.0.0.1` or use host networking where possible (HARDENING.md).
- **Config permissions** — warnings are warn-only; the server logs but does
  not refuse a world-readable config. Verify yourself (HARDENING.md).
- **Host header** — backends must validate `Host` themselves; the visitor
  controls it and backends never see SNI. Case: shared reverse proxy with a
  public + VPN-only vhost on one listener.
- **Passthrough TLS** — visitor-leg encryption on passthrough routes is the
  application's job; jumar pipes raw TCP.

## Protections (threat → mitigation)

Reference part: what stops what, with the mechanism named. Accepted residuals
are NOT repeated here — see "Accepted decisions" above.

### Authentication & tokens

- **Token theft via config/log leak** → plaintext never logged (parse errors
  sanitized, Debug redacts, validation errors never echo); the server may
  store only the hash (`token_sha256`) → SHA-256-keyed HashMap lookup
  (ordinary equality). Client configs still hold the plaintext (Bearer
  credential).
- **Brute-force / scanner probing** → auth-failure throttling 401→429 +
  minimum-length plaintext tokens (LIMITS.md).
- **Credential confusion** → exactly one of `token`/`token_sha256` per rule;
  duplicates rejected on the lookup key; whitespace-padded tokens rejected.

### Admission & flood protection

- **Slowloris / handshake floods** → ONE total pre-auth deadline
  (`handshake_timeout_secs`; rejection writes carry a deliberate ≤1 s
  delivery floor while their admission slots are held) + hierarchical
  per-IP handshake cap
  (/64→/56→/48) + global backstop across all listeners.
- **Visitor floods blocking client reconnects** → the data permit is acquired
  only at visitor dispatch (post-SNI on sni; immediately on passthrough),
  never by control → shared ports are fine; `control_only` is optional
  operational separation, not a needed mitigation.
- **Connection/stream exhaustion** → per-IP connection cap, global visitor
  cap, per-client stream cap + per-source budget within each client,
  connection/control rate buckets (LIMITS.md).
- **Authenticated memory growth** → label length cap, owner stored once via
  Arc, snapshot soft cap + pre-decode raw hard cap, control-connection caps
  (which indirectly bound live owners — registration is infallible by
  design), fixed caps (pending open requests, outstanding
  probes).

### Route authorization & ownership

- **Unauthorized registration** → grants checked **before** listener
  disclosure: `not_authorized` for uncovered hostnames/ports; `conflict` only
  after the grant check, on an already-owned route key.
- **Control-route takeover** → the internal route has owner `None` under its
  exact (port, hostname) key; an external registration of that key is
  rejected as conflict — takeover/cleanup by an external owner is impossible.
- **Cross-principal takeover** → owner = (principal, client_id); a different
  principal is always a different owner.

### Arbitration & takeover

- **Stolen-token reconnect hijack** → probe-first arbitration: the incumbent
  is probed and a timely Pong supersedes the contender; cooldown per owner
  key; claim window for third Hellos. Supersession is logged on the server
  and contender sides.
- **Malformed control input** → framing/sequence/state/outer-wire failures
  close the connection; unknown message types are skipped; nested route
  malformations become per-route rejections. The client validates
  SnapshotAcks defensively.

### Data plane & visitor IPs

- **Malicious peer buffering** → the yamux stream cap and aggregate receive
  window are sized from the derived app caps (`data_plane_stream_budget`):
  app cap + headroom + 1 control stream, window scaled to match and bounded
  by an operational ceiling; the remaining bound is an accepted residual (see
  Accepted decisions).
- **Visitor IP spoofing** → the peer is observed from the accepted socket,
  never frame-supplied (`StreamOpenV4.peer`); carried to the stack only when
  PROXY protocol is enabled per route (v1 line / v2 binary header; default
  Off).
- **Host-header confusion** → the edge never parses visitor HTTP on data
  routes (backend responsibility, see Accepted decisions).

### Certificates & TLS

- **MITM on the control leg** → TLS everywhere; webpki roots + optional
  `ca_cert`; `ca_cert_only` restricts trust to that CA.
- **Visitor-leg eavesdropping** → TLS in `sni` mode (passthrough: see Accepted
  decisions).
- **Bad leaf certificates** → key match verified before swap; SAN and expiry
  checks at load and reload; expired refused at **reload**, warned at
  **startup**; structural errors retry (startup: 30 attempts ~26 min then
  exit; reload: every 60 s indefinitely, old cert kept).

### Logging

- **Log flooding / injection** → edge rejections aggregated (10 s windows,
  exact counts, ≤256 sources/reason, capped hex details); peer-supplied
  fields escaped and length-capped; per-connection budgets for Result
  details; snapshot rejection logs capped at 512 B.
