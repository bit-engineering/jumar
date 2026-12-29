# Architecture

> **Audience:** developers and coding agents working on the codebase.

## Components

**jumar server (edge)** — runs on a host with a public IP (or inside a VPN):
- Listens on the ports declared in the config's `[[listeners]]` table — one entry per port, each with a fixed mode (#62): `sni` (TLS terminated at the edge, routing by the TLS SNI name only, #83) or `passthrough` (raw TCP, port-based routing). Each listener also has an `admission` policy (#147/#149, #176 step 3): `data_capped` (default — visitor routes are dispatched; the data permit is acquired at dispatch, post-SNI) or `control_only` (dedicated control port — visitor dispatch is refused). On BOTH policies every accepted connection first holds handshake-phase slots — a per-IP cap (derived `2×C`, hierarchically aggregated per /56 and /48 since #176 step 2) plus a global backstop (derived `256×C`) — because before TLS/SNI nothing distinguishes visitors from clients; the real control permit is taken only post-auth (#169). Routes are per-port since #66 — a hostname must be registered on each port explicitly.
- Terminates TLS on sni listeners using one or more wildcard certificates, selected by SNI — unmatched SNI names are refused at the handshake (#73/#83). Each certificate is a PEM file pair renewed by an external ACME client (acme.sh, lego, certbot, ...); jumar reloads renewed files automatically via a file watcher (#55). Native ACME was removed in 0.3 (#56).
- Keeps an in-memory routing table keyed by **(edge port, optional hostname)** (#66) — exact lookup, no cross-port transparency; the same hostname on two ports is two independent routes. The reserved `control` address is pre-seeded under its (port, hostname) key with an internal destination for the control channel; all other entries point at clients
- Control channel lives on its configured sni-mode listener via HTTP Upgrade (Bearer token + version negotiation; identity and routes move into the v4 control stream as Hello/RouteSnapshot messages, #91), dispatched by SNI name (#83). The control port may be shared with visitor routes (default) or dedicated via `admission = "control_only"` on its listener (#147/#149). Since #176 step 3 the data permit is acquired only at visitor dispatch (post-SNI), so control connections never touch the data cap: a visitor flood holding every data slot can no longer drop client reconnects — on a shared port just as on a dedicated one (#130) — and unauthenticated peers can never spend authenticated control slots (#169); see THREAT-MODEL.md for the accepted handshake-backstop residual
- Authorizes each registration against the `[[auth]]` rules' `allowed_hostnames` grants (exact host or single-level wildcard) and `allowed_tcp_ports` grants (strict allowlist: configured passthrough listener ports only, #62)
- Forwards incoming connections to the client that registered the route — by (port, SNI name) on sni listeners or (port, none) on passthrough; the edge never parses visitor HTTP on data routes (#83)

**jumar client (agent)** — runs once per Docker stack (or per host):
- Dials out to the server's sni-mode listener (no inbound ports required)
- Authenticates with its bearer token (HTTP Upgrade) and declares the routes it serves from one unified `[[routes]]` list (#66) — `edge` (the route key: `host:port` or `:port`) + `backend` — via `Hello` + `RouteSnapshot` messages on the v4 control stream; the route → local backend mapping stays in the client's own config
- Pushes route changes as desired-state snapshots on the live connection (no reconnect); identity changes tear the connection down first and redial (#91)
- Forwards tunneled streams to local containers, optionally prepending a PROXY protocol header with the real visitor IP (#52/#63)

## Request flow

1. Client connects to the server's sni-mode listener with TLS (SNI = the control hostname) and performs the control handshake (Upgrade + Bearer + version offer only, #91 amendment §2)
2. Client opens the control stream (its one client-opened yamux stream), sends `Hello` (client_id), then pushes its desired route set as a `RouteSnapshot` (e.g. `toolb.example.com:443`); the mapping to its local backend (`127.0.0.1:3000`) stays on the client
3. Incoming connection to an sni listener → server terminates TLS and routes by the SNI name only (passthrough listeners route by port); the edge reads no visitor HTTP (#83)
4. Server looks up the (port, hostname) key in the routing table and forwards the connection over the client's yamux connection
5. Client resolves the same key in its own route list and forwards to the local backend

## Deployment contexts

The same binaries support multiple deployment scenarios without code changes — configuration only:

- **Public:** server on a public IP, clients behind NAT (the primary use case) — see [public.svg](diagrams/public.svg)
- **VPN:** a second server instance bound to a VPN IP with its own wildcard zone (`*.vpn.example.com`); clients reach it via your VPN/overlay network. Nothing leaves the VPN. Use this for high-security services (e.g. Vaultwarden) whose DNS record points at a private, VPN-only IP — see [vpn.svg](diagrams/vpn.svg)

Design principle: **new use cases may only produce new configuration, never new code paths.**

## Edge limits (abuse resistance)

The public edge is protected by per-source-IP limits, all configured in the
optional `[limits]` section of the server config (defaults in
`crates/common/src/lib.rs`, `LimitsConfig`). Since #176 step 4 the
concurrency caps are DERIVED from three base knobs — `expected_clients`
(C, default 32), `expected_visitors_per_client` (V, default 64),
`expected_routes_per_client` (R, default 16) — so operators tune
capacity expectations instead of ~20 individual caps:

- **Deadlines:** ONE total handshake deadline (`handshake_timeout_secs`,
  default 10 s) covering TLS + upgrade headers — slowloris protection; a
  drip-feeding client cannot hold a connection open indefinitely, and
  splitting across phases cannot double the budget.
- **Concurrent connections per IP** (derived `2×V`) and **concurrent
  streams per client connection** (derived `4×V`, plus a per-source
  budget `min(pool−1, max(4, V/8))` within each client, #201/#228) — a visitor opening
  idle connections cannot exhaust a stack's yamux streams; excess gets
  `503` on sni listeners, a plain close on passthrough (#157).
- **Token-bucket rate limits** for new edge connections and for control
  handshakes per source IP (excess handshakes get `429`).
- **Auth-failure throttling:** repeated bad tokens per source IP change the
  response from `401` to `429` after a configurable threshold; a successful
  auth resets the counter, so legitimate clients behind the same IP
  (NAT, docker gateway) are never locked out.
- **Idle timeout for piped streams** (`stream_idle_timeout_secs`,
  default 300 s since #72, 0 = off): no traffic in either direction for
  N seconds tears the pipe down, so silent connections cannot hold a
  stack's stream budget forever (#72). Operators serving long-idle
  protocols (WebSockets, downloads, SSE) can raise it or set it to 0.
  **The client has its own independent knob** (`stream_idle_timeout_secs`
  in the client config, default 300 s since #128, #155): the two are
  NOT negotiated, and a full opt-out requires setting **both** to 0 —
  the client-side timer alone tears the stream down after 300 s idle
  even when the server opted out. The client similarly bounds its
  backend connect (`backend_connect_timeout_secs`, default 10 s).
- **Authenticated growth bounds** (#70, #176 step 4): client labels are
  capped at 128 bytes (checked at `Hello` → `LABEL_INVALID`), each
  connection's owner is stored once and shared by its routes via `Arc`,
  and derived caps bound routes per snapshot (`4×R` → per-route
  `ROUTE_LIMIT`), live owners per principal (`8×C` →
  `OWNER_CAP_EXCEEDED` at Hello) and live control connections globally
  (`8×C` → 429 at the handshake). All concurrency caps derive from
  three base knobs — `expected_clients` (C),
  `expected_visitors_per_client` (V), `expected_routes_per_client` (R);
  only times, abuse rates and the auth throttle stay explicit.
- **Control-channel liveness** (#91/#181): `liveness_timeout_secs` (default
  15 s) — ping interval is timeout/3, no Pong within the timeout
  declares the peer dead. The arbitration response deadline starts at
  actual probe transmission; the HelloAck wait hint is 4× the timeout to
  cover queueing, the bounded write, the response window and margin.
  Worst-case visitor outage on a silently-dead path is ≈ 4× the timeout
  (a clean TCP death purges instantly).

Deliberate limitation: **request-level** rate limiting is not possible at
the edge — the server pipes raw bytes and routes per connection, never per
request. That belongs to the stack's reverse proxy, which (with the PROXY
protocol opt-in) even sees the real visitor IP. Rate-limit and auth-failure tracker maps are
bounded at 10k entries with oldest-first batch eviction (#74) — never a
wholesale clear, which would reset every client's buckets at once. The
per-IP connection-count map (ConnLimiter) is bounded by live connections
by construction (#82/C7), and edge-log source tracking caps at 256 sources
per reason — so a botnet cannot grow memory without bound.

**Docker networking note (#19):** all per-IP features depend on the server
seeing the real visitor source address. In setups where Docker masquerades
connections (userland-proxy, IPv6 NAT), every visitor appears as the
gateway IP — limits collapse into one shared budget and the PROXY line
names the gateway. Run the server container with `network_mode: host`
(or equivalent) so per-IP features see real visitor addresses.

## Logging (#4)

Both binaries log through a structured facade (tracing) to stderr, with an
optional `[log]` section in the config (server and client):

- `format = "human"` (default) — plain text lines, journald/docker-logs
  friendly; `format = "json"` — one JSON object per line for aggregators.
- `level = "error" | "warn" | "info" (default) | "debug" | "trace"`.

Lifecycle events (startup banner, handshakes, registrations, reloads,
renewals) log at `info`; limit hits, auth failures and connection errors
at `warn`; fatal startup errors after logging init log at `error` (before init — e.g. config
errors — they go to stderr via `eprintln!`, #76). CLI success output
(`--version`, `--self-update`) stays on stdout; refusals and failures go to stderr.

## Scope

jumar tunnels **any TCP traffic** on dedicated, configured ports (#51/#62), in two modes:

- **Passthrough with port-based routing** — the edge listens on a configured port and pipes raw bytes to one client backend; no host-name routing (plaintext protocols have no SNI). TLS stays end-to-end at the client (e.g. STARTTLS).
- **Edge TLS termination with SNI routing** (`sni` mode) — for implicit-TLS ports the edge terminates TLS and routes by SNI. This is also how HTTPS works since #83: the edge routes by SNI only and never parses visitor HTTP, so web traffic and implicit-TLS mail ports share one mechanism.

**Protocol knowledge is limited to TLS SNI** — the edge reads the SNI of a TLS ClientHello for routing, nothing else. Any other protocol knowledge (HTTP headers, SMTP commands, STARTTLS negotiation, IMAP, …) is out of scope on DATA routes: jumar pipes bytes unexamined, and application-protocol handling stays at the client backend. (The control handshake itself parses HTTP Upgrade headers — hardened with deadline + byte cap, #33; the only other HTTP bytes written are edge error responses 502/503 on sni visitor paths.)

Primary use case: **web services / self-hosted stacks behind NAT** (raw TCP
passthrough mainly serves mail servers). What jumar deliberately does not do
for mail: certificate management (STARTTLS certificates live at the client,
renewed by its own ACME client) and outbound deliverability (relay,
SPF/PTR/DKIM setup) — both are the operator's job.

Still out of scope: arbitrary port passthrough and client-initiated (outbound) tunneling (open-proxy risk).

- **Client-to-client traffic** between locations: direct via your VPN/overlay network, not relayed through the edge server.

## Non-goals (YAGNI)

- QUIC transport (TCP + multiplexing is sufficient)
- Raw TCP passthrough for arbitrary ports and client-initiated (outbound) tunneling — inbound TCP on dedicated, configured ports only (decided for 0.3, #51)
- Load balancing, health checks, metrics, plugin systems
- Persistence or clustering of the routing table (server restart = clients reconnect and re-register)

See [ROADMAP.md](ROADMAP.md) for details.
