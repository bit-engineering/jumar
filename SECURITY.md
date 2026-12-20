# Security policy

## Reporting a vulnerability

Please report security issues privately rather than in a public issue:

- Use GitHub's private vulnerability reporting (Security → Advisories →
  "Report a vulnerability" on this repository), or
- email **malte.bitter@bit-engineering.com** (BIT Engineering GmbH).

Do not open public issues for unpatched security problems. We will
acknowledge reports within a few days and credit reporters on request.

## Supported versions

Only the latest release on `main` receives security fixes. Older releases
(v0.1.x) do not include the edge hardening (rate limits, auth-failure
throttling, slowloris deadlines) and the protocol v2 fixes — upgrade.

## Scope

jumar terminates TLS on a public edge and authenticates clients with
bearer tokens. See [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) for what
is protected, what is deliberately out of scope, and the accepted
design tradeoffs.
