# Changelog

All notable changes to jumar are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/); versions follow
Semantic Versioning.

## [0.5.0] — unreleased

Refactoring release (#176): the edge admission and limit machinery is
re-cut for simplicity and structural DoS resistance — one centralized
admission module with explicit phase budgets, one hierarchical
/64→/56→/48 IP limiter for every per-IP limit, the data permit acquired
only at visitor dispatch (post-SNI), and knob derivation.

### Upgrade notes (action required — configuration break)

- **Knob derivation (#176 step 4).** The ~20 concurrency caps are now
  DERIVED from three base knobs; the old knobs are gone and unknown
  keys are rejected at startup:
  - Server `[limits]`: new `expected_clients` (C, default 32),
    `expected_visitors_per_client` (V, default 64),
    `expected_routes_per_client` (R, default 16). Removed:
    `max_connections_per_ip` (now 2×V), `max_streams_per_client`
    (4×V), `max_streams_per_ip_per_client` (min(pool−1, max(4, V/8)), #228),
    `max_routes_per_snapshot` (4×R), `max_owners_per_principal` (8×C;
    the derived cap itself was later removed as unreachable, #252),
    `max_control_connections` (8×C),
    `max_control_connections_per_principal` (2×C),
    `max_data_connections` (16×C×V), `max_control_handshakes` (256×C).
  - Server `[[listeners]]`: `max_handshakes_per_ip` removed — the
    pre-dispatch per-IP handshake cap is now derived globally (2×C).
  - Client: `max_inbound_streams` and `max_inbound_streams_per_sec`
    removed — new `expected_visitors_per_client` (V, default 64)
    derives them (4×V streams, 8×V per second; the rate limit can no
    longer be disabled with 0).
  - **Migration:** delete the old keys and set the three base knobs to
    your expected capacity. Rule of thumb: C = number of client
    connections (your docker stacks), V = concurrent visitors per
    client, R = routes per client. The derived defaults (C=32, V=64,
    R=16) sit far above typical self-hosting use; raise C for many
    stacks, V for busy sites. Same-IP boot bursts are covered by
    design (handshakes/ip = 2×C).
- **Merged handshake deadline (#176 step 4).** `header_timeout_secs`
  and `tls_handshake_timeout_secs` are replaced by ONE
  `handshake_timeout_secs` (default 10 s) covering TLS + upgrade
  headers as a single total budget (a slowloris drip can no longer get
  2× the time by splitting across phases). It also bounds the
  post-upgrade Hello wait.
- **Data permit moved post-SNI (#176 step 3).** Visitor connections
  acquire the global data cap only at dispatch, after SNI identified
  the route; control connections never touch it. A visitor flood
  holding every data slot can no longer block client reconnects — on a
  shared port just as on a dedicated `control_only` one (#130).
- **Hierarchical per-IP limits (#176 step 2).** All per-IP limits key
  IPv6 sources at /64 → /56 → /48 and require budget at every level
  (multipliers [1, 4, 16]), so one allocation can no longer multiply
  its budget by its number of /64s (closes the #197 residual).
  Sources sharing a prefix share that level's budget.

- **Auth-failure throttle is a fixed constant (#252).**
  `auth_fail_threshold` / `auth_fail_window_secs` are removed from
  `[limits]`; the 401→429 throttle is fixed at 5 bad-token failures per
  60 s per source IP. Unknown keys are rejected at startup — delete the
  old keys from your config.

- **Client DNS resolution changed (#332, #361).** Hostnames are
  resolved through hickory-resolver instead of getaddrinfo: it reads
  `/etc/resolv.conf` and the hosts file but NOT the NSS
  configuration, so names served only via nss-mdns (`.local`), LDAP
  or nss-resolve (without the stub listener) no longer resolve — use
  DNS-resolvable names or IP literals for `server_addr` and
  backends. Resolution is cancellable and shares the dial deadline.
  A resolver construction failure (e.g. `/etc/resolv.conf` missing
  at boot) is no longer cached for the process lifetime — the next
  dial retries (#361).

### Other changes

- **Docs restructure (#223).** New [docs/HARDENING.md](docs/HARDENING.md)
  (deploy-time hardening home: firewall, systemd, Docker, config,
  operational layers) and [docs/INSTALL.md](docs/INSTALL.md) (full install
  variants: real certificates, Docker server, migration, updates). The
  README landing page is shortened to a minimal quickstart (bare-metal
  server + docker client, self-signed demo CA + client `ca_cert`) with
  `QUICKSTART ONLY` banners in every copyable block; the examples carry
  the same banners. THREAT-MODEL accepted residuals cross-link their
  operator mitigations in HARDENING.md.
- **Server config: optional `token_sha256` (#211).** An `[[auth]]` rule
  may configure `token_sha256 = "<64 hex>"` (print with
  `openssl dgst -sha256`) instead of the plaintext `token` — the server
  then never holds the plaintext (lookup already works on SHA-256).
  Exactly one of the two must be set; client configs still hold the
  plaintext (the client needs the secret for the Bearer credential).
  Opt-in hardening against config leaks; no migration required.
- **Client config: `ca_cert_only` (#212).** Trust ONLY the configured
  `ca_cert` CA, dropping the built-in public roots — meaningful for
  private-CA deployments (incl. the demo quickstart); no effect on
  public-CA deployments. Requires `ca_cert`; fails closed otherwise.
  Does not pin the server key, so cert renewal keeps working.
- **Admission centralization (#176 step 1).** All permit/guard
  acquisition and phase transitions live in one server module
  (`admission.rs`) with named invariant tests; no behavior change by
  itself.
- **CI/publishing model.** `main` triggers no workflows at all (it only
  moves FF-only to an already-green, tag-published SHA — docs/RELEASE.md);
  CI now runs on all non-main branches, tags and PRs. Docker images are
  published **only on manual workflow dispatch** (any non-main branch,
  tagged with the sanitized branch name, gated on green CI for that
  SHA) or on version tags — dev pushes no longer publish. Version tags
  additionally get floating semver tags (`vX.Y` always, `vX` from 1.0
  on) for automatic updates. The `:main` Docker image tag is retired
  (it was published ungated on main pushes); `:latest` — published on
  version tags only — tracks the released state. Anyone pulling `:main`
  or `:dev` manually should switch to `:latest`, a pinned `vX.Y.Z` tag,
  or a manually dispatched branch image.

## [0.4.0] — 2026-12-27

Wire protocol v4 (protobuf control channel, #91) — a breaking release.
Pre-v4 clients and servers are not compatible with 0.4.0.

### Upgrade notes (action may be required)

- **Per-principal control connection cap decoupled (#154).** The cap on
  live control connections per token is now its own knob,
  `limits.max_control_connections_per_principal` (default **32**),
  instead of reusing `max_owners_per_principal` (256). If you share one
  token across many client labels (one connection each) and hold more
  than 32 live connections per token, raise `limits.max_control_connections_per_principal`
  (the 429 aggregate log reason is `principal_control_connection_limit`).
- **Client-side stream idle timeout (#155).** The client now enforces
  its own `stream_idle_timeout_secs` (default 300 s) independently of
  the server's `limits.stream_idle_timeout_secs`; the two knobs are not
  negotiated. If you rely on the server-side opt-out (`= 0`) for
  long-idle protocols (SSH, SSE), set `stream_idle_timeout_secs = 0` on
  the client too.
- **Dedicated control listener (#147/#149).** Listeners gained an
  `admission` policy: `data_capped` (default) or `control_only`. Put
  the control hostname on a dedicated `control_only` listener to make
  client reconnects immune to visitor floods on the data cap; on a
  shared port a flood can still drop reconnects at accept (before
  TLS/SNI, visitors and clients are indistinguishable).
- **Passthrough stream-limit responses (#157).** Passthrough listeners
  no longer answer the per-client stream limit with HTTP 503 bytes
  (raw-TCP protocols must never see HTTP); the connection is simply
  closed. The HTTP 503 remains on sni/HTTP paths.
- **Client label validation (#158).** The Unicode format-control (Cf)
  denylist is now complete (Unicode 16.0): labels containing any Cf
  character or variation selector (category Mn) are rejected —
  including ZWJ (U+200D), so emoji labels built from ZWJ sequences no
  longer validate. Labels are operator-chosen identifiers; use plain
  identifier characters (international letters like `Grüße` are fine).
- **Control-port handshake admission (#169).** `control_only` listeners
  no longer take the global control permit at accept: pre-auth
  handshakes hold handshake-phase slots only — a per-IP cap
  (`listeners[].max_handshakes_per_ip`, default **8**) plus a global
  backstop (`limits.max_control_handshakes`, default 1024) — and the
  real control permit is acquired only after auth. Unauthenticated
  peers can never spend authenticated control slots, and one source's
  flood holds only its own IP's slots. Same-IP boot bursts (e.g. ~25
  containers starting together) converge within seconds via the
  client's reconnect backoff; raise `max_handshakes_per_ip` for larger
  bursts.
- **Client stream-open rate knob (#167).** New client knob
  `max_inbound_streams_per_sec` (default **500/s** — raised from the
  initial 50/s in #196: the server's own per-source connection rate is
  20/s, so a few source addresses could otherwise keep the bucket empty
  and drop legitimate visitors; burst = `max_inbound_streams`, 0 = off):
  a malicious server is throttled at
  the data plane instead of being able to churn tasks, backend dials
  and logs. Reload changes reconnect (same class as
  `max_inbound_streams`, #151).
- **Arbitration probe cooldown (#163).** Duplicate Hellos for an owner
  key inside one `liveness_timeout` of the last probe are rejected
  with `probe cooldown — retry later`; the client retries with
  backoff, so a restarting duplicate converges within ~15–30 s instead
  of probing unboundedly.

### Security

- Edge permit lifecycle unified: pre-auth control handshakes stay
  globally bounded; dedicated `control_only` listeners never touch the
  data cap (#147, #149).
- One token bucket over all inbound control-channel frames (burst 64,
  10/s sustained) on both sides — floods can no longer starve liveness
  ticks or drive unthrottled snapshot work (#148, #153).
- Stream-open timeout now covers the channel send; the driver's
  pending-open queue is bounded (#150).
- Reload applies `stream_idle_timeout_secs` live and reconnects on
  `max_inbound_streams` changes instead of silently ignoring them
  (#151); the config/CA watcher seeds from main's loaded bytes (#152).
- CA-change acks are generation-scoped so a stale ack cannot clear a
  newer unconsumed revocation (#156).
- Unicode Cf denylist extended for log/label safety (#158).
- PEM watcher reads are size-capped (#161); release gate requires the
  distinct test/audit/e2e checks (#159); CI now runs the edge-limits
  suite (#160).
- Arbitration probes are throttled per owner key and Pong arrivals are
  recorded at read time, so a timely Pong cannot lose to a
  cross-driver tick; outstanding arbitration probes are capped (#163).
- Protobuf decode amplification is capped before validation: the hard
  route cap applies to both snapshot types on both roles, and known
  wrong-direction message types are rejected by header before payload
  decode (#164).
- Pre-auth handshake responses are fixed (no reflection of the offered
  version) and every handshake write runs under a deadline;
  version-rejection logs are sanitized and capped (#165).
- A liveness-timeout reload reschedules the ping schedule immediately
  instead of waiting for the old schedule (#166).
- PROXY header build errors are static (no peer content), the
  server-controlled peer string is length-capped, and peer-related
  client warnings run under a per-connection budget (#168).
- The self-update temp file is created 0600 and chmodded through the
  open descriptor (#170); client CA reads are size-capped at 1 MiB
  like the server's (#171).

### Fixed

- Logging (level/format) changes during live reload now warn
  "restart required" instead of being misreported as a routes-only
  reload (#172).
- An unreadable or deleted runtime config is reported once (latched)
  instead of being silently classified as unchanged (#173).
- Routes on a `control_only` port are rejected at snapshot validation
  (`port_not_routable`) instead of being acked as accepted while
  dispatch closes every visitor (#174).
- The e2e "#103 contender-death abort" phase waits out the #163 probe
  cooldown, and cooldown rejections now log their actual reason
  instead of a fixed "third connection" message (#175).
