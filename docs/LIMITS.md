# Limit & knob catalog

> **Audience:** operators tuning capacity and abuse limits.

All concurrency caps derive from three base knobs (#176 step 4); abuse-semantic
and protocol-semantic knobs stay explicit. Server `[limits]` unless noted.
Threats and accepted residuals: [THREAT-MODEL.md](THREAT-MODEL.md).

## Base knobs (server `[limits]`)

| knob | default | derives |
|---|---|---|
| `expected_clients` (C) | 32 | control-plane caps |
| `expected_visitors_per_client` (V) | 64 | visitor/data-plane caps (the client config has the same knob for its inbound caps) |
| `expected_routes_per_client` (R) | 16 | snapshot route cap |

## Derived caps (server)

| cap | formula | default | bounds |
|---|---|---|---|
| connections per IP | 2×V | 128 | concurrent edge connections per source |
| streams per client | 4×V | 256 | concurrent visitor streams per control connection |
| streams per source within a client | min(pool−1, max(4, V/8)) | 8 | one source's share of the client pool (#201, #228: at V=1 capped to 3 of 4) |
| routes per snapshot (soft) | 4×R | 64 | accepted routes per snapshot; excess → `too_many_routes` |
| raw snapshot hard cap | 4× soft, min 256 | 256 | pre-decode route count; excess → protocol-error close (#104/#164) |
| control connections (global) | 8×C | 256 | live control connections; excess → 429 |
| control connections per principal | 2×C | 64 | incl. pre-Hello (#129/#154); excess → 429 |
| visitor connections (global data) | 16×C×V | 32768 | live visitor connections, acquired at dispatch post-SNI (#176 step 3) |
| handshakes per IP (pre-dispatch) | 2×C | 64 | pre-TLS handshakes per source, hierarchical /64→/56→/48 (multipliers [1,4,16]) |
| handshakes global backstop | 256×C | 8192 | pre-dispatch handshakes across **all** listeners (global — a dedicated control port does not isolate it) |

## Explicit knobs (server `[limits]`)

| knob | default | semantics |
|---|---|---|
| `handshake_timeout_secs` | 10 | ONE total pre-auth deadline (TLS + headers + Hello wait) (#176) |
| `liveness_timeout_secs` | 15 | control-channel liveness; ping interval = /3; arbitration deadlines derive from it |
| `stream_idle_timeout_secs` | 300 | silent-pipe teardown; 0 disables (the client has its own independent knob — set both to 0 for full opt-out, #155) |
| `conn_rate_per_sec` | 20 | new edge connections per source IP (token bucket) |
| `control_rate_per_min` | 30 | control handshakes per source IP (token bucket) |

## Listener knobs (`[[listeners]]`)

| knob | default | semantics |
|---|---|---|
| `port` | required | 1–65535 |
| `mode` | required | `sni` (TLS terminated, SNI routing) \| `passthrough` (raw TCP, port routing) |
| `address` | `0.0.0.0` | bind address; `[::]` for dual-stack |
| `admission` | `data_capped` | `data_capped` (visitor dispatch allowed) \| `control_only` (visitor dispatch refused, `port_not_routable`) — optional operational separation, not a needed mitigation since #176 step 3 |

## Client knobs

| knob | default | semantics |
|---|---|---|
| `server_addr` / `client_id` / `token` | required | identity + Bearer credential (plaintext — the client needs the secret) |
| `ca_cert` / `ca_cert_only` | none / false | extra root CA; trust **only** that CA (#212) |
| `expected_visitors_per_client` (V) | 64 | derives inbound stream cap 4×V and rate 8×V/s (bounds a malicious server, #167/#196) |
| `backend_connect_timeout_secs` | 10 | local backend dial timeout (#22) |
| `liveness_timeout_secs` | 15 | client-side control liveness |
| `stream_idle_timeout_secs` | 300 | client-side pipe idle timeout (independent of the server's, #155) |
| `log` | info | level/format |

## Fixed caps (not knobs)

- auth-failure throttle: fixed 5 failures / 60 s per source before 401→429
  (not a knob, #252); client label 128 B (#70); hostname 253 octets; frame payload 1 MiB;
  stream-open frame 4 KiB (#191); client open-frame read bound 10 s fixed
  (#247 — decoupled from `liveness_timeout_secs`); stream-open request channel capacity 64
  (fixed, main.rs) AND pending-out queue cap 4×V (derived, default 256) —
  two distinct mechanisms, #252; 64 outstanding arbitration probes (#163); edge-log 256 sources/reason
  (#183); per-IP tracker eviction threshold ~10k entries (#74 — rate/failure
  maps only; the connection limiter is bounded by live connections, #82).

## Certificates (`[[certificates]]`)

`zone` (wildcard or exact hostname), `cert_file`, `key_file` — the PEM
watcher polls every 60 s (#55).
