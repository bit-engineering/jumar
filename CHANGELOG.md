# Changelog

All notable changes to jumar are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/); versions follow
Semantic Versioning.

## [0.4.0] — unreleased

Wire protocol v4 (protobuf control channel, #91) — a breaking release.
Pre-v4 clients and servers are not compatible with 0.4.0.

### Upgrade notes (action may be required)

- **Per-principal control connection cap decoupled (#154).** The cap on
  live control connections per token is now its own knob,
  `limits.max_control_connections_per_principal` (default **32**),
  instead of reusing `max_owners_per_principal` (256). If you share one
  token across many client labels (one connection each) and hold more
  than 32 live connections per token, raise the new knob — the 429 log
  names it.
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
  character are rejected — including ZWJ (U+200D) and variation
  selectors, so emoji labels built from ZWJ sequences no longer
  validate. Labels are operator-chosen identifiers; use plain
  identifier characters (international letters like `Grüße` are fine).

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
