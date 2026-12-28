# Threat model

> **Audience:** operators accepting residuals and developers preserving invariants.

Short overview of what jumar protects, against whom, and which limitations
are accepted design decisions (so they are not re-reported as findings).

## Assets

- **Bearer tokens** in the server config — grant route registration.
- **The routing table** — which client serves which (port, hostname) key (#66).
- **Visitor traffic** — piped raw between visitors and client backends.
- **Certificate private keys** on the server (PEM files, reloaded by the file watcher #55).

## Actors

- **Visitors** (anonymous internet clients) — reach the edge on :443 and, from 0.3, on dedicated raw-TCP ports (#51; scope in ARCHITECTURE.md).
- **Token holders** — operate client stacks; a token is a credential for
  a principal (its `[[auth]]` rule, #58); one principal may serve
  several stacks.
- **Network attackers** — passive observation of the server↔client leg
  is prevented by TLS; the visitor↔edge leg is protected only in sni
  mode or when the application itself uses end-to-end TLS (passthrough
  listeners pipe raw TCP — see "TLS everywhere" below, #145);
  active probing is met by the edge limits (with one caveat: see
  "Docker port-publishing" under Accepted limitations).

## Protections

- TLS on the server↔client leg everywhere (clients verify the server
  against webpki roots plus an optional private CA; `ca_cert_only`
  restricts trust to that CA alone, #212). On the
  visitor↔edge leg, TLS only in sni mode (the edge terminates wildcard
  certs) or when the application itself does end-to-end TLS —
  passthrough listeners pipe raw TCP with no edge termination (#145).
  Accepted residual: with a PUBLIC CA, a misissued or DNS-hijacked cert
  for the server name is still trusted (no key pinning — renewal would
  break pins, #212 decision); mitigate with Certificate Transparency
  monitoring (future docs/HARDENING.md, #223).
- Tokens are never logged from CONFIG handling: parse errors are
  sanitized to message + line number without the source line, so a
  typo on a `token = "..."` line cannot echo the token (#75).
  Peer-controlled log fields (Result details, error headers, echoed
  route keys, client labels) are sanitized before logging — control
  characters escaped, length-capped, rate-limited per connection
  (#115) — but a peer can still choose to send secret-looking strings;
  treat logs as potentially containing peer-provided data.
  Comparison is a SHA-256-keyed HashMap
  lookup (#71): the candidate token is hashed and the digest looked up
  with ordinary string equality — NOT a constant-time comparison.
  Safety rests on SHA-256 preimage resistance plus the map's
  randomized bucket placement; a timing side channel would reveal at
  most digest-prefix length, not the token.
- **High-volume edge rejections are aggregated, not logged per connection
  (#183).** Fixed-reason windows flush every 10 s with the exact drop count,
  a best-effort top source IP/IPv6 /64, and an optional sanitized, capped,
  hex-encoded last detail (such as requested SNI). Each reason tracks at most
  256 source networks plus one retired top candidate with batched oldest-first
  eviction. Eviction sets `top_source_approx=true` rather than presenting a
  misleading exact value under unlimited source rotation. Memory and log
  cardinality stay bounded, and hex details cannot inject extra log fields.
  Post-auth control diagnostics retain their separate per-connection budgets.
- The control route is owned internally (`None`) under its (port,
  hostname) key (#66) and can never be claimed, conflict-matched or
  cleaned up by an external label.
- Visitor addresses in the `StreamOpenV4` frame are observed by the
  server — visitors cannot spoof them; the PROXY line carries them to
  the stack, where the reverse proxy must overwrite (not append) any
  visitor-supplied `X-Forwarded-For`. This holds against visitors and
  network attackers on an HONEST server: a compromised server can
  forge `peer`/`tls_terminated` toward backends that trust PROXY
  headers (source-IP log forging, allowlist/rate-limit bypass,
  fail2ban evasion, false PP2_CLIENT_SSL) — backends must treat PROXY
  metadata as trustworthy only insofar as the server is (#136).
- The v4 control stream (#91) inherits the connection's authentication
  (Bearer token at the HTTP Upgrade); strict message validation
  (framing, seq, state machine, size caps) is the only new attack
  surface, and malformed input is a protocol-error close. Client-side
  ack processing is deliberately DEFENSIVE rather than strict (#144):
  unparseable accepted routes in a SnapshotAck are dropped, invalid
  rejected routes default to port 0 / code Ok, and an established-state
  Superseded closes without in_reply_to correlation. Duplicate
  owner keys go through probe-first arbitration: a stolen token
  reconnecting can no longer instantly hijack a live client's routes —
  the incumbent answers the probe and the contender is superseded,
  loudly logged on both sides.
- Edge limits: handshake deadline (slowloris — ONE total budget for
  TLS + headers, `limits.handshake_timeout_secs`, #176 step 4), per-IP
  connection and rate limits (IPv6 sources keyed HIERARCHICALLY by
  /64 → /56 → /48 network since #176 step 2 — a source needs budget at
  every level, so one allocation can no longer multiply its budget by
  the number of /64s it controls; addresses canonicalized first so IPv4
  visitors on dual-stack listeners keep separate buckets), a global
  semaphore capping concurrently live VISITOR connections
  (derived `16×C×V` — beyond it visitor dispatch is refused; acquired
  at dispatch post-SNI, NOT at accept, #125/#176 step 3/4), per-client
  stream limit (derived `4×V`) plus a per-source stream budget within
  each client (#201: one address holds at most derived `max(4, V/8)`
  of the shared pool — a few addresses holding idle passthrough
  streams can no longer starve all of a client's routes), auth-failure
  throttling (401 → 429; a successful auth resets the counter so
  legitimate clients behind the same IP are never locked out).
  Accepted residual (#90, decision A): a holder of any valid token can
  periodically reset their own IP's counter and thereby mask brute-force
  attempts against other tokens — accepted because tokens are ≥256-bit
  (guessing is infeasible) and the throttle's real job is deterring
  scanners, which hold no valid token to reset with.
- Edge permit lifecycle (#147/#149/#169, #176 step 3/4): every accepted
  connection holds the per-IP conn guard plus HANDSHAKE-phase guards —
  a per-IP cap (derived `2×C`, hierarchically aggregated per /56 and
  /48 with multipliers [1, 4, 16]) plus a global backstop (derived
  `256×C` = 128× the per-IP cap) — until dispatch.
  Before TLS/SNI nothing distinguishes visitors from clients, so the
  data permit is never spent at accept. Visitor dispatch (post-SNI)
  swaps the handshake guards for the data permit, secured first;
  control dispatch keeps the handshake guards until the post-auth swap
  secures the real control permit (#169). Consequences: control
  connections NEVER touch the data cap, so a visitor flood holding
  every data slot cannot block client reconnects on a shared port
  (#130, fixed in #176 step 3); unauthenticated peers hold only their
  own IP's slots (conn guard plus handshake guards), never authenticated
  control slots; and one
  source's flood cannot block clients connecting from other IPs.
  `control_only` (dedicated control port) additionally refuses visitor
  dispatch outright. Accepted residual: a flood can still fill the
  global handshake backstop with slowloris-style handshakes — filling
  it takes 128 distinct /64s, 32 /56s or 8 /48s at the derived defaults
  (the hierarchical multipliers were re-tuned to [1, 4, 16] in #176
  step 4 so the coarse caps stay meaningful next to the derived base
  values), and existing tunnels are never affected; firewall-restrict
  the control port to client IPs where possible for full protection.
  (The former #197 residual — per-/64 keying letting one /56 fill the
  backstop alone — is closed structurally by the hierarchical limiter,
  #176 step 2.)
- Authenticated memory growth is bounded (#70, #176 step 4): client
  labels are capped at 128 bytes (checked at `Hello`); each
  connection's owner is stored ONCE and shared by its route entries
  via `Arc` (no per-route string copies); routes per snapshot are
  capped (derived `4×R` — excess rejected as `too_many_routes`; a raw
  snapshot beyond 4× the soft cap, minimum 256 routes, is
  protocol-error-closed before decoding, #104/#164); live
  owners per principal are capped (derived `8×C` — beyond it a Hello
  gets `OWNER_CAP_EXCEEDED`); live control connections per principal
  are capped separately (derived `2×C` — beyond it a handshake gets
  429; the aggregate log reason is `principal_control_connection_limit`); and a
  global semaphore caps live control connections (derived `8×C` —
  beyond it a handshake gets 429). All concurrency caps are DERIVED
  from three base knobs (`expected_clients` C,
  `expected_visitors_per_client` V, `expected_routes_per_client` R,
  defaults 32/64/16); only protocol-semantic times, abuse rates and
  the auth throttle remain explicit knobs.
- PEM certificate reloads verify the key matches the certificate before
  swapping; a failed reload keeps the previous certificate serving (#55).
  Since #199 the leaf is also checked at load and reload: SANs not
  covering the configured zone and expiry within 14 days are warned
  about. Expired / not-yet-valid leaves are REFUSED at reload (the
  previous pair keeps serving); at startup they are served with a loud
  warning instead (#203, decision A) — one expired zone must not take
  down all zones plus the control port at the next restart (clients
  reject that zone until it is renewed). Structural errors (unreadable
  file, key mismatch, unparseable PEM) retry with backoff (30 attempts,
  ~26 min) before the process exits — certificate files may simply not be
  mounted yet at boot.

## Accepted limitations (design decisions)

- **Routing is per connection, not per request, and by SNI only (#83).**
  The TLS SNI name of a connection selects the backend; the edge never
  parses visitor HTTP on data routes, so there is no Host-header
  confusion (#67) and no header-parsing attack surface on data routes.
  Consequence: request-level rate limiting is impossible at the edge —
  it is the stack's reverse proxy job. A covered SNI name without a
  route is closed after the handshake; an SNI name matching no
  certificate zone is refused at the handshake (#73/#83) — no
  default-certificate fallback, no response page.
- **Backends must validate the Host header themselves (#83 follow-up).**
  The visitor controls the Host header the backend sees through the raw
  pipe, and backends never see the SNI name — they cannot cross-check
  the two. Concrete case: one reverse proxy behind jumar serving both a
  public vhost and a VPN-only vhost (e.g. Vaultwarden) on the same
  listener. A visitor connects with the public vhost's SNI (the edge
  routes there), then sends `Host: <vpn-only vhost>` — the backend
  proxy routes by Host and serves the VPN-only vhost to a public
  visitor. Mitigations are backend-side: validate Host per connection,
  or use passthrough mode so the backend terminates TLS and sees the
  SNI itself. A future PROXY v2 authority TLV (PP2_TYPE_AUTHORITY)
  could carry the SNI name to the backend (#91).
- **Route ownership is (principal, client_id), probe-first within that
  pair (#58/#91).** A token authenticates a *principal* (the `[[auth]]`
  rule it matches); the `Hello` `client_id` is a label *within* that
  principal. A different principal using the same label is a different
  owner and gets `conflict` — cross-principal takeover is impossible by
  construction. Within one principal, a duplicate connection triggers
  arbitration, not eviction: the live incumbent answers the probe and
  the contender is superseded, so tokens shared across stacks can no
  longer silently take over each other's labels while the legitimate
  client is alive (accepted residual: a dead incumbent's labels can be
  claimed after the liveness timeout; use distinct labels or distinct
  rules). Route sets are WYSIWYG desired-state snapshots (#91
  amendment §5): rejected routes are dropped, an all-rejected snapshot
  leaves the owner serving nothing — this deliberately supersedes #14's
  handshake-era "an empty handshake never evicts".
- **Silently-dead paths cost up to ≈ 4× `liveness_timeout_secs` of
  visitor outage (#91/#181).** A blackholed connection is detected by the
  client at ~timeout; the reconnect's arbitration can then spend up to
  one timeout queued, one in the bounded probe write, and one awaiting
  the post-transmission response before the new registration applies.
  Clean TCP deaths purge instantly. Operators can lower the knob; the
  default (15 s) bounds the normal reconnect path at ~60 s — probe-cooldown
  rejections and probe-delivery timeouts can extend a degraded path beyond
  that. The client wait cap
  scales to 4× its local timeout (including live reloads), leaving a
  one-timeout margin after the server's latest resolution.
- **Changing the client label requires a reconnect** (#101 open): the
  label is fixed per connection (it is part of the owner key claimed at
  Hello), so a label change tears the old connection down first and
  redials. Re-keying within the same connection is a planned follow-up.
- **Per-IP tracker maps are bounded at 10k entries** — a deliberate
  bounded-memory tradeoff; with hierarchical /64 → /56 → /48 keying
  (#20, #176 step 2) reaching it needs 10k distinct tracked networks,
  not 10k addresses (coarser levels are shared across many /64s and
  grow far slower). On overflow the OLDEST
  entries are evicted in batches (#74) — never a wholesale
  clear, which would reset every client's rate bucket and auth-failure
  counter at once. Eviction recency differs per map (#146): rate-limit
  buckets evict by last activity, auth-failure windows by window start
  (an active entry with an old window start can be evicted and get a
  fresh counter — bounded by the 10k-entry pressure precondition).
  This bound applies to the
  rate-limit and auth-failure maps; the concurrent-connection map
  (ConnLimiter) is bounded differently — its entries live only while
  connections are open, so it is bounded by open connections, not by
  history (#80).
- **Docker port-publishing collapses per-IP limits to one bucket**
  (#80) — when the edge runs in Docker with published ports (the
  default `ports:` mapping), every visitor appears as the docker
  gateway IP: all visitors share one connection/rate budget, one
  visitor's auth failures can trip the 429 for everyone, and the
  PROXY line names the gateway as the visitor. Run the edge with
  `network_mode: host` (or otherwise preserve source IPs) where
  per-IP limits matter.
- **Idle timeout on piped connections defaults to 300 s**
  (`stream_idle_timeout_secs`, #22/#72) — a connection silent in both
  directions for 5 minutes is torn down, so the cheap "connect and go
  silent" variant of the stream-permit DoS (#72) is bounded. Residual
  risk: a determined attacker can still hold permits by sending a byte
  every few minutes — that variant is bounded by the per-IP limits and
  visible in logs/traffic. Operators serving genuinely long-idle
  protocols (WebSocket apps without pings, idle SSH, paused downloads)
  should raise the knob or set it to 0 explicitly. **Note (#155):** the
  client enforces its own independent `stream_idle_timeout_secs`
  (default 300 s, #128) — the two knobs are not negotiated, so a full
  opt-out requires setting both to 0.
- **The control hostname is reserved only on its exact (port, hostname)
  key** (#66/#80) — on other ports it behaves like any other hostname: a
  principal whose grants cover it may register it there, but that
  requires the client to configure the route explicitly (the same trust
  decision as any other hostname or port).
- **Tokens may be plaintext in the TOML** — a rule may instead configure
  `token_sha256` (the SHA-256 hex, #211), and the server then never holds
  the plaintext; client configs always hold it (the client needs the
  secret for the Bearer credential). Config file permissions remain the
  operator's responsibility. Minimum length 32 bytes (UTF-8) is enforced
  at config validation (#31/#124).
- **No clustering, persistence or UI** — server restart means clients
  reconnect and re-register (Hello + first snapshot).
