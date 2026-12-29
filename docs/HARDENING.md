# Hardening

> **Audience:** operators deploying jumar in production. The "how" sibling of [THREAT-MODEL.md](THREAT-MODEL.md) (why / accepted residuals) and [LIMITS.md](LIMITS.md) (knob catalog). Install variants: [INSTALL.md](INSTALL.md).

**The quickstart and examples are safe-minimal, not hardened. Apply the layers below before exposing a server to untrusted networks.** Every copyable quickstart block carries a `# QUICKSTART ONLY` banner pointing here.

## OS level

**Restrict who can reach the server at all — a firewall source-IP rule beats every in-app limit.**

- **Firewall source-IP restriction** (any port): the per-IP limits and the global handshake backstop are keyed by source address, so a distributed flood can still fill the global backstop (THREAT-MODEL, "Admission & flood protection"). Restricting source IPs at the firewall removes the problem entirely. A dedicated `control_only` port is optional operational separation, **not** a required mitigation — the handshake backstop is global across listeners (#176 step 3) and the data permit is acquired only at visitor dispatch, so shared ports are fine (#130).
- **Dedicated user** (optional): the example unit runs as root (binds :443, reads certificate keys). Alternative: a dedicated user with `AmbientCapabilities=CAP_NET_BIND_SERVICE` and group-read access to the certs — the Docker image takes a similar route (uid 65534 + file capability, #198). Or no capability at all: `net.ipv4.ip_unprivileged_port_start=0`.
- **File permissions**: config and certificate keys `chmod 600`, owned by the service user. Permission warnings are warn-only — the server logs but does not refuse a world-readable config (#124), so verify permissions yourself. Client configs hold the plaintext token (Bearer credential): keep them 0600 and out of backups' reach.

## systemd

**The example unit already sandboxes the service; know what each directive does and what stays outside.**

[examples/jumar-server.service](../examples/jumar-server.service) activates `NoNewPrivileges`, `PrivateTmp`, `ProtectHome`, `ProtectSystem=full`, `CapabilityBoundingSet=CAP_NET_BIND_SERVICE` and `ProtectKernelTunables/Modules/ControlGroups` — the server keeps no state on disk (in-memory routing table, logs to journald), so a read-only filesystem is fine. Root keeps only the one capability needed (binding :443); file access works via uid-0 ownership, not capabilities.

- **Self-update runs outside the sandbox by design**: `sudo jumar-server --self-update` from a shell is unaffected by the unit's sandbox — that is how updates are done (then `systemctl restart`).
- **fd budget**: `LimitNOFILE=65535` in the example — size it for peak concurrent connections + streams; the systemd default (1024) is reached quickly under load, and new connections are then refused until fds free up (#87).

## Docker / compose

**Hardened containers need the sysctl route, not file capabilities — and host networking, not published ports.**

- The image runs as numeric uid/gid 65534 with file capability `cap_net_bind_service=+ep` (#198), so binding :443 works without `--cap-add`.
- **#210 interaction**: with `security_opt: no-new-privileges:true` the kernel does not grant file capabilities (binding :443 fails); with `cap_drop: [ALL]` the binary does not even start. Hardened deployments should instead set `sysctls: net.ipv4.ip_unprivileged_port_start=0` (compose) / `--sysctl net.ipv4.ip_unprivileged_port_start=0` (docker run) — no capability needed at all.
- **Use `--network host`, not `-p 443:443`**: with port publishing every visitor appears as the docker gateway IP — per-IP limits collapse into one shared budget and PROXY lines name the gateway (THREAT-MODEL accepted limitation 3). Host networking is Linux only (not on Docker Desktop).
- **Mounted files must be readable by uid 65534**: root-owned 0600 files are not. `configs:` mounts are world-readable (0444) by default; bind-mounted configs need `chown 65534:65534` or world-readable copies — a default `/etc/letsencrypt` is root-only, so emit world-readable PEM copies from your ACME hook.

## Config level

**Keep secrets out of the server config where the code allows it, and trust only the CA you mean.**

- **`token_sha256` (#211)**: an `[[auth]]` rule may store only the SHA-256 of the token — print with `printf '%s' 'TOKEN' | openssl dgst -sha256`. Exactly one of `token`/`token_sha256` must be set; the server then never holds the plaintext. Client configs still need the plaintext.
- **Tokens**: random, ≥32 bytes — `openssl rand -hex 32`. Weak hand-picked tokens are the real brute-force risk under IP rotation (THREAT-MODEL limitation 10).
- **`ca_cert` / `ca_cert_only` (#212)**: trust an additional private CA, or only that CA (drops the public roots). Does not pin the server key, so renewal keeps working. Residual: with public roots, public-CA misissuance / DNS hijack is still trusted — mitigate with CT monitoring (THREAT-MODEL, "Certificates & TLS").
- **Logs are peer-provided data**: peer-supplied fields are escaped and length-capped (#115), but treat log content as untrusted; under flood, journald rate-limits and can drop legitimate entries — the edge aggregates rejections (#183).

## Operational

**Monitor what the code cannot enforce for you.**

- **Certificate expiry**: startup serves an expired leaf with a loud warning (#203) — strict clients refuse it, so that zone is effectively down; reload refuses expired certs and keeps the previous one. Monitor expiry (e.g. alert at 14 days) so renewal failures surface early. Renewals themselves are picked up automatically (PEM watcher, ~60 s poll, up to ~2 min for two-step cert+key replacement) — renewal scheduling is your ACME client's cron/timer concern, not jumar's.
- **Backups**: the server config holds the token or its hash, client configs the plaintext token — 0600 and private storage; a leaked client config is a leaked credential.
- **Self-update verification**: `--self-update` verifies the `.sha256` checksum, which comes from the same release as the binary — release signing is still open (#68). Until then, verify checksums out-of-band for high-value deployments.
