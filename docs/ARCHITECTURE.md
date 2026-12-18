# Architecture

## Components

**jumar server (edge)** — runs on a host with a public IP (or inside a VPN):
- Terminates TLS on :443 using a wildcard certificate obtained via ACME DNS-01 challenge
- Accepts outbound control connections from clients
- Keeps an in-memory routing table: hostname → client
- Forwards incoming HTTP requests to the client that registered the hostname

**jumar client (agent)** — runs once per Docker stack (or per host):
- Dials out to the server (no inbound ports required)
- Declares its services: hostnames and local backend addresses
- Forwards tunneled requests to local containers

## Request flow

1. Client connects to the server and authenticates with a pre-shared token
2. Client registers hostnames: `toolb.example.com → 127.0.0.1:3000`
3. Incoming request to :443 → server terminates TLS, reads the Host header
4. Server looks up the routing table and forwards the request over the client's connection
5. Client forwards to the local backend

## Deployment contexts

The same binaries support multiple deployment scenarios without code changes — configuration only:

- **Public:** server on a public IP, clients behind NAT (the primary use case)
- **VPN:** a second server instance bound to a VPN IP with its own wildcard zone (`*.vpn.example.com`); clients reach it via WireGuard. Nothing leaves the VPN.

Design principle: **new use cases may only produce new configuration, never new code paths.**

## What stays outside the tunnel

- **Mail (SMTP):** inbound mail ports and outbound mail delivery (PTR/SPF/DKIM on the egress IP) are handled by the existing WireGuard setup, not by jumar. Revisit only after the MVP is stable.
- **Client-to-client traffic** between locations: direct via WireGuard, not relayed through the edge server.

## Non-goals (YAGNI)

- QUIC transport (TCP + multiplexing is sufficient)
- SOCKS5 reverse proxy for outbound traffic
- Raw TCP passthrough for arbitrary ports (mail)
- Load balancing, health checks, metrics, plugin systems
- Persistence or clustering of the routing table (server restart = clients reconnect and re-register)

See [ROADMAP.md](ROADMAP.md) for details.
