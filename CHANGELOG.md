# Changelog

All notable changes to jumar are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/); versions follow
Semantic Versioning.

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
