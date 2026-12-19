# Architecture

## Components

**jumar server (edge)** — runs on a host with a public IP (or inside a VPN):
- Terminates TLS on :443 using one or more wildcard certificates, selected by SNI — each is either a manually provisioned PEM file or obtained automatically via ACME DNS-01 (hook command publishes the TXT record; certs are cached on disk and renewed before expiry)
- Keeps an in-memory routing table: hostname → destination. The reserved `control_hostname` is pre-seeded with an internal destination for the control channel; all other entries point at clients
- Control channel lives on :443 via HTTP Upgrade (Bearer token + route headers) — no separate control port
- Authorizes each registration against the `[[auth]]` rules' `allowed_hostnames` grants (exact host or single-level wildcard)
- Forwards incoming HTTP requests to the client that registered the hostname

**jumar client (agent)** — runs once per Docker stack (or per host):
- Dials out to the server's :443 (no inbound ports required)
- Authenticates with its bearer token and declares the hostnames it serves; the hostname → local backend mapping stays in the client's own config
- Forwards tunneled requests to local containers

## Request flow

1. Client connects to the server's :443 with TLS and performs the control handshake (Upgrade + Bearer + `X-Jumar-Route` headers)
2. Client registers the hostnames it serves (e.g. `toolb.example.com`); the mapping to its local backend (`127.0.0.1:3000`) stays on the client
3. Incoming request to :443 → server terminates TLS, reads the Host header
4. Server looks up the routing table and forwards the request over the client's yamux connection
5. Client forwards to the local backend

## Deployment contexts

The same binaries support multiple deployment scenarios without code changes — configuration only:

- **Public:** server on a public IP, clients behind NAT (the primary use case) — see [public.svg](diagrams/public.svg)
- **VPN:** a second server instance bound to a VPN IP with its own wildcard zone (`*.vpn.example.com`); clients reach it via your VPN/overlay network. Nothing leaves the VPN. Use this for high-security services (e.g. Vaultwarden) whose DNS record points at a private, VPN-only IP — see [vpn.svg](diagrams/vpn.svg)

Design principle: **new use cases may only produce new configuration, never new code paths.**

## Edge limits (abuse resistance)

The public edge is protected by per-source-IP limits, all configured in the
optional `[limits]` section of the server config (defaults in
`crates/common/src/lib.rs`, `LimitsConfig`):

- **Deadlines:** total header-read deadline and TLS-handshake deadline
  (slowloris protection — a drip-feeding client cannot hold a connection
  open indefinitely).
- **Concurrent connections per IP** and **concurrent streams per client
  connection** (a visitor opening idle connections cannot exhaust a stack's
  yamux streams; excess gets `503`).
- **Token-bucket rate limits** for new edge connections and for control
  handshakes per source IP (excess handshakes get `429`).
- **Auth-failure throttling:** repeated bad tokens per source IP change the
  response from `401` to `429` after a configurable threshold; a successful
  auth resets the counter, so legitimate clients behind the same IP
  (NAT, docker gateway) are never locked out.
- **Optional idle timeout for piped streams** (`stream_idle_timeout_secs`,
  default 0 = off): no traffic in either direction for N seconds tears the
  pipe down, so idle connections cannot hold a stack's stream budget
  forever. Off by default because long-lived streams (WebSockets,
  downloads, SSE) are legitimate. The client similarly bounds its backend
  connect (`backend_connect_timeout_secs`, default 10 s).

Deliberate limitation: **request-level** rate limiting is not possible at
the edge — the server pipes raw bytes and routes per connection, never per
request. That belongs to the stack's reverse proxy, which (with the PROXY
protocol opt-in) even sees the real visitor IP. Per-IP tracker maps are
bounded (cleared beyond 10k entries) so a botnet cannot grow memory
without bound.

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
at `warn`; fatal startup errors at `error`. CLI output (`--version`,
`--self-update`) is not logging and stays on stdout.

## Scope

jumar tunnels **HTTP(S) traffic only** today. Inbound raw TCP on dedicated, configured ports (mail: SMTP/IMAP) is planned for 0.3 as port-based routing (#51) — not arbitrary passthrough. Any other non-HTTP protocol stays out of scope: it is handled by other infrastructure (e.g. your VPN/overlay network), never by jumar.

- **Client-to-client traffic** between locations: direct via your VPN/overlay network, not relayed through the edge server.

## Non-goals (YAGNI)

- QUIC transport (TCP + multiplexing is sufficient)
- Raw TCP passthrough for arbitrary ports — inbound TCP on dedicated, configured ports is planned for 0.3 (#51); arbitrary passthrough remains out
- Load balancing, health checks, metrics, plugin systems
- Persistence or clustering of the routing table (server restart = clients reconnect and re-register)

See [ROADMAP.md](ROADMAP.md) for details.
