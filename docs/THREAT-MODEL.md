# Threat model

> **Audience:** operators accepting residuals and developers preserving invariants.

What jumar protects, against whom, and which limitations are accepted design
decisions (not to be re-reported as findings). Every protection names its
mechanism so the release-step doc review (RELEASE.md) can check claims against
the code. Knob numbers: [LIMITS.md](LIMITS.md).

## Assets

- **Bearer tokens** — server config holds `token` (plaintext) or `token_sha256`
  (hash only, #211); a token grants route registration.
- **The routing table** — (port, optional hostname) → destination, incl. the
  internal control route (#66).
- **Visitor traffic** — piped raw between visitors and client backends.
- **Certificate private keys** on the server (PEM, file-watcher reload, #55).

## Actors

- **Visitors** (anonymous) — reach the configured listener ports (commonly 443)
  and dedicated raw-TCP ports.
- **Token holders** — operate client stacks; a token authenticates a principal
  (its `[[auth]]` rule, #58); one principal may serve several stacks (labels).
- **Network attackers** — TLS protects payload confidentiality (not metadata)
  on the server↔client leg and on sni visitor legs; passthrough pipes raw TCP.

## Protections (threat → mitigation → mechanism)

### Authentication & tokens

- **Token theft via config/log leak** → plaintext never logged (parse errors
  sanitized #75, Debug redacts #77, validation errors never echo #115); the
  server may store only the hash (`token_sha256`, #211) → SHA-256-keyed HashMap
  lookup (ordinary equality, #71). Client configs still hold the plaintext
  (Bearer credential).
- **Brute-force / scanner probing** → auth-failure throttling 401→429 +
  minimum-length plaintext tokens (LIMITS.md). Residual: a *valid* token holder
  resets only their finest-level counter; coarse /56-/48 levels survive on
  IPv6 (#90 decision A).
- **Credential confusion** → exactly one of `token`/`token_sha256` per rule (#211);
  duplicates rejected on the lookup key (#80); whitespace-padded tokens rejected (#116).

### Admission & flood protection

- **Slowloris / handshake floods** → ONE total pre-auth deadline
  (`handshake_timeout_secs`, #176) + hierarchical per-IP handshake cap
  (/64→/56→/48) + global backstop — **global across all listeners, so a
  dedicated control port does not isolate it**. Residual: a distributed
  slowloris can still fill the global backstop; mitigate with a firewall
  source-IP restriction (any port; HARDENING.md).
- **Visitor floods blocking client reconnects** → the data permit is acquired
  only at visitor dispatch (post-SNI on sni; immediately on passthrough),
  never by control (#130, #176 step 3) → **shared ports are fine**;
  `control_only` is optional operational separation, not a needed mitigation.
- **Connection/stream exhaustion** → per-IP connection cap, global visitor cap,
  per-client stream cap + per-source budget within each client (#201),
  connection/control rate buckets (LIMITS.md).
- **Authenticated memory growth** → label length cap (#70), owner stored once
  via Arc, snapshot soft cap + pre-decode raw hard cap (#104/#164), owner and
  control-connection caps (#129/#154). Fixed caps also exist (pending open
  requests, outstanding probes); `last_probe` is TTL-pruned — the overall bound
  relies on churn/rate assumptions.

### Route authorization & ownership

- **Unauthorized registration** → grants checked **before** listener disclosure
  (#189): `not_authorized` for uncovered hostnames/ports; `conflict` only after
  the grant check, on an already-owned route key.
- **Control-route takeover** → the internal route has owner `None` under its
  exact (port, hostname) key (#66); an external registration of that key is
  rejected as conflict — takeover/cleanup by an external owner is impossible.
- **Cross-principal takeover** → owner = (principal, client_id) (#58); a
  different principal is always a different owner.

### Arbitration & takeover

- **Stolen-token reconnect hijack** → probe-first arbitration (#91): the
  incumbent is probed and a timely Pong supersedes the contender; cooldown per
  owner key (#163); claim window for third Hellos (#186). Supersession is
  logged on the server and contender sides.
- **Malformed control input** → framing/sequence/state/outer-wire failures
  close the connection; unknown message types are skipped; nested route
  malformations become per-route rejections (#204). The client validates
  SnapshotAcks defensively (#144).

### Data plane & visitor IPs

- **Visitor IP spoofing** → the peer is observed from the accepted socket,
  never frame-supplied (`StreamOpenV4.peer`); carried to the stack only when
  PROXY protocol is enabled per route (v1 line / v2 binary header; default
  Off). Residual: a compromised server can forge peer/tls_terminated toward
  PROXY-trusting backends (#136).
- **Host-header confusion** → the edge never parses visitor HTTP on data
  routes; backends must validate `Host` themselves (limitation below).

### Certificates & TLS

- **MITM on the control leg** → TLS everywhere; webpki roots + optional
  `ca_cert`; `ca_cert_only` restricts trust to that CA (#212). Residual:
  public-CA misissuance / DNS hijack is still trusted (no key pinning —
  renewal would break pins); mitigate with CT monitoring (HARDENING.md, #223).
- **Visitor-leg eavesdropping** → TLS in `sni` mode; `passthrough` relies on
  application end-to-end TLS (#145).
- **Bad leaf certificates** → key match verified before swap (#55); SAN and
  expiry checks at load and reload (#199); expired refused at **reload**,
  warned at **startup** (#203); structural errors retry (startup: 30 attempts
  ~26 min then exit; reload: every 60 s indefinitely, old cert kept).

### Logging

- **Log flooding / injection** → edge rejections aggregated (10 s windows,
  exact counts, ≤256 sources/reason, capped hex details, #183); peer-supplied
  fields escaped and length-capped (#115); per-connection budgets for Result
  details; snapshot rejection logs capped at 512 B. Residual: peers can still
  send secret-looking strings — treat logs as peer-provided data.

## Accepted limitations (design decisions)

1. **Shared /64, NAT, shared hosts** — per-source limits cannot distinguish
   users behind one address or prefix; coarse-prefix aggregation trades
   precision for flood cost. Accepted; documented, not "fixed".
2. **SNI-only routing in `sni` mode** — a client without SNI gets no route;
   `passthrough` routes by port instead. Non-HTTPS protocols need passthrough
   or PROXY.
3. **Docker publishes ports on `0.0.0.0`** — published ports bypass jumar's
   per-source limits entirely (source becomes the Docker NAT gateway). Bind to
   `127.0.0.1` or use host networking where possible (mitigations: HARDENING.md;
   operational note: container-runtime behavior is not verifiable from this repo).
4. **A stolen token still authenticates** — arbitration makes silent takeover
   harder, not impossible; revocation/rotation is future work (#60/#98).
5. **Passthrough sees raw TCP only** — no HTTP semantics, no per-hostname
   routing; the backend sees the edge IP unless PROXY is enabled (#136).
6. **No clustering / persistence** — single server process, in-memory state; a
   restart drops all routes until clients re-snapshot.
7. **Control hostname reachable on other ports** — only with explicit grants +
   an explicit route + `sni` mode + not `control_only`; the internal route
   itself cannot be claimed (above).
8. **Config-permission warnings are warn-only** — the server logs but does not
   refuse a world-readable config (#124 decision); verify yourself (HARDENING.md).
9. **Route enumeration within a covered zone** — probing can distinguish "has a
   route" from "no route" by connection behavior; impact is small.
10. **Brute-force counters under IP rotation** — per-IP trackers evict above
    ~10k entries (#74); irrelevant with random ≥32-byte tokens (use
    `openssl rand -hex 32`), relevant for weak hand-picked ones (HARDENING.md).
11. **Timing side channels** — response timing may leak coarse information
    (e.g. digest-prefix length); not systematically analyzed, accepted.
12. **Backends must validate `Host` themselves** — the visitor controls the Host
    header; backends never see SNI (#83/#86). Case: shared reverse proxy, public
    + VPN-only vhost (e.g. Vaultwarden) on one listener.
