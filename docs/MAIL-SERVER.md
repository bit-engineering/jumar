# Hosting a mail server behind jumar

> **Audience:** operators running a mail server behind jumar (example deployment).

Supported since **0.3** (raw-TCP listeners and per-port route keys,
#51/#61–#63/#66). The examples use **Stalwart** on the client site and
**OpenSMTPD** on the edge for outbound relay — any MTA works the same
way; only the MTA-specific snippets differ.

jumar covers **inbound** mail (internet → edge → tunnel → your MTA).
**Outbound** mail is *not* a jumar feature: your MTA relays through a
small SMTP relay running directly on the edge host (OpenSMTPD example
below), which the client reaches with a plain outbound connection —
NAT-friendly, no tunnel involved.

![Mail server use case](diagrams/mail.svg)

*Overview: inbound SMTP/SMTPS/IMAPS arrive at the edge — TLS terminated there on SNI-routed ports, end-to-end on passthrough — and tunnel to the MTA; outbound mail goes MTA → OpenSMTPD relay on the edge → internet. Certificates come from each site's own ACME client (DNS challenge); the edge server's PEM file watcher picks them up. Diagram source: [diagrams/diagrams.json](diagrams/diagrams.json).*

```
internet                    edge (public IP)                     client site (NAT)
   |                            |                                      |
   | SMTP :25 (STARTTLS)        | passthrough listener :25             |
   | -------------------------->|====== raw TCP == tunnel ==========>| MTA :25 (own TLS cert)
   | SMTPS :465 / IMAPS :993    | sni listeners :465 / :993            |
   | -------------------------->|== TLS terminated, SNI routing =====>| MTA :1465/:1993 (plain + PROXY v2-ssl)
   |                            |                                      |
   |                            | OpenSMTPD :587 (submission, auth)    |
   |   outbound mail            |<-------- MTA relays via -------------|
   |<---------------------------|   (plain outbound TCP, NAT-friendly) |
```

One hostname, `mail.example.com`, serves everything below (MX target,
SMTPS, IMAPS, relay HELO) and resolves to the **edge IP**. Since #66
routes are keyed by (port, hostname), the same hostname on ports 465 and
993 maps to two different MTA listeners — separate `smtp.`/`imap.`
hostnames also work if you prefer them. The edge's own control hostname
is `edge.example.com`.

## 1. DNS records

| Record | Value | Why |
|---|---|---|
| `example.com MX 10 mail.example.com` | mail hostname | inbound mail arrives at the edge |
| `mail.example.com A <edge-ip>` | edge IP | visitors reach the passthrough/sni listeners |
| PTR of `<edge-ip>` → `mail.example.com` | reverse DNS | deliverability: receiving MTAs check it; the relay's HELO name must match |
| `example.com TXT "v=spf1 ip4:<edge-ip> -all"` | SPF | all outbound mail leaves from the edge IP (relay) |
| `selector._domainkey.example.com TXT "v=DKIM1; k=rsa; p=…"` | DKIM public key | signing happens at your MTA (see below) |
| `_dmarc.example.com TXT "v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com"` | DMARC | policy + reporting; aligned via SPF or DKIM |

## 2. Server config (edge)

```toml
control = "edge.example.com:443"

[[listeners]]
port = 443
mode = "sni"               # HTTPS, TLS terminated at the edge, routed by SNI

[[listeners]]
port = 25
mode = "passthrough"      # SMTP with STARTTLS, TLS end-to-end to the MTA

[[listeners]]
port = 465
mode = "sni"              # SMTPS, TLS terminated at the edge

[[listeners]]
port = 993
mode = "sni"              # IMAPS, TLS terminated at the edge

[[certificates]]
zone = "*.example.com"    # must cover every SNI name used on sni listeners
cert_file = "/etc/letsencrypt/live/edge/fullchain.pem"
key_file = "/etc/letsencrypt/live/edge/privkey.pem"

[[auth]]
token = "change-me-please-use-a-long-random-token"
allowed_hostnames = ["mail.example.com"]   # SNI-routed names
allowed_tcp_ports = [25]                   # passthrough ports (strict allowlist)
```

- Port 587 for the outbound relay (section 5) is **not** a jumar
  listener — OpenSMTPD binds it directly on the edge host.
- Edge firewall: inbound 25/465/993 for jumar, inbound 587 for the
  relay, outbound 25 must be open (the relay delivers to the internet).
- Grant port 25 only to the mail principal — `allowed_tcp_ports` is a
  strict allowlist.

## 3. Client config (MTA site)

```toml
server_addr = "edge.example.com:443"
client_id = "mail"
token = "change-me-please-use-a-long-random-token"

# One unified [[routes]] list; `edge` is the route key in `host:port` /
# `:port` form (#66). Each route is registered on exactly the port it
# should answer on — the same hostname on 465 and 993 below maps to two
# different MTA listeners.

# SMTPS (465): the edge terminates the visitor's TLS and pipes plaintext.
# The MTA listener expects PROXY v2 with the SSL flag (see section 4).
[[routes]]
edge = "mail.example.com:465"
backend = "stalwart:1465"
proxy_protocol = "v2-ssl"

# IMAPS (993): same pattern, different MTA listener.
[[routes]]
edge = "mail.example.com:993"
backend = "stalwart:1993"
proxy_protocol = "v2-ssl"

# SMTP (25, passthrough): the visitor's STARTTLS session is end-to-end,
# so the MTA terminates TLS itself with its own certificate (DNS-01
# challenge on the client site — jumar stays out of it). PROXY v1/v2
# WITHOUT the SSL flag; the real visitor IP reaches the MTA for spam
# scoring.
[[routes]]
edge = ":25"
backend = "stalwart:25"
proxy_protocol = "v1"
```

After startup, `docker compose logs jumar-client` (or the journal) shows
the registered keys — `registered: mail.example.com:465,
mail.example.com:993, :25` — which is the first thing to check when a
port does not answer.

## 4. MTA listeners (Stalwart)

Three listeners, each bound to an address only the jumar client can
reach (docker-internal or 127.0.0.1) — never expose them publicly:

| Edge port | MTA listener | TLS on the listener | PROXY protocol |
|---|---|---|---|
| 465 (sni) | `stalwart:1465` | off (`useTls = false`) — the edge terminated it | v2, trust only the jumar client IP; the PP2_CLIENT_SSL flag tells Stalwart the visitor used TLS |
| 993 (sni) | `stalwart:1993` | off (`useTls = false`) | same as 465 |
| 25 (passthrough) | `stalwart:25` | on — STARTTLS with the MTA's own certificate | v1/v2, trust only the jumar client IP |

In Stalwart terms (see the [PROXY protocol docs](https://stalw.art/docs/server/reverse-proxy/proxy-protocol/)
and [listener settings](https://stalw.art/docs/server/listener/)):

- Set the listener's `overrideProxyTrustedNetworks` to the jumar
  client's IP (or docker network) — connections from trusted networks
  **must** begin with a PROXY header and are dropped otherwise.
- **Trusted networks must be limited to the jumar client IPs** —
  otherwise anyone who can reach the MTA directly could spoof their IP
  with a PROXY line.
- Add the jumar client IP to Stalwart's **auto-ban allowlist** as well —
  the listener setting does not exempt the proxy from auto-ban, and a
  banned proxy IP breaks every route at once.
- For the sni-routed listeners the edge already terminated TLS, so
  `useTls = false`; the PROXY v2 SSL flag (jumar sets it automatically
  from the stream frame) tells Stalwart the visitor's session was
  encrypted.

## 5. Outbound relay: OpenSMTPD on the edge

Residential connections can't deliver mail directly (port 25 blocked, no
PTR, poor reputation). Relay outbound mail through the edge's public IP.
This runs **directly on the edge host** — not through jumar; the MTA
dials out to it, which works through NAT.

`/etc/smtpd.conf` (OpenSMTPD):

```conf
# HELO name — must match the PTR record of the edge IP
listen on all hostname mail.example.com port 587 tls-require \
    pki mail.example.com auth <secrets>

pki mail.example.com cert "/etc/letsencrypt/live/edge/fullchain.pem"
pki mail.example.com key "/etc/letsencrypt/live/edge/privkey.pem"

table secrets file:/etc/mail/secrets

action "relay" relay

# Only authenticated sessions may relay — never an open relay
match auth <secrets> from any for any action "relay"
```

- Credentials: `/etc/mail/secrets` holds `user:encrypted-password`
  entries (generate with `smtpctl encrypt`); `chmod 600`.
- Validate with `smtpd -n`, then reload (`rcctl reload smtpd` on
  OpenBSD, `systemctl reload opensmtpd` on Linux). Check `man smtpd.conf`
  for your version's exact grammar.
- MTA side (Stalwart): **Settings › MTA › Outbound › Routes** → create a
  *Relay* route to `mail.example.com:587` with the credentials and TLS,
  then set the outbound strategy to route all remote recipients via it
  ([Stalwart outbound routing docs](https://stalw.art/docs/mta/outbound/routing/)).

## 6. Verify each hop

Work through these in order — each one isolates one layer:

```bash
# 1. Edge listener answers TLS with the right certificate (SNI):
openssl s_client -connect mail.example.com:465 -servername mail.example.com \
  </dev/null 2>/dev/null | openssl x509 -noout -subject

# 2. SMTPS through the tunnel (edge TLS + PROXY v2-ssl to the MTA):
openssl s_client -connect mail.example.com:465 -servername mail.example.com -quiet
#    expect the MTA's SMTP greeting (220 ...)

# 3. IMAPS through the tunnel:
openssl s_client -connect mail.example.com:993 -servername mail.example.com -quiet
#    expect the MTA's IMAP greeting (* OK ...)

# 4. SMTP STARTTLS end-to-end (MTA terminates TLS itself):
openssl s_client -connect mail.example.com:25 -starttls smtp -crlf -quiet
#    expect the MTA's SMTP greeting after the handshake

# 5. Submission/relay directly on the edge (no tunnel involved):
openssl s_client -connect mail.example.com:587 -servername mail.example.com -quiet
```

If a hop fails: check the jumar client log for the registered keys
(section 3), the server log for aggregated `reason=no_route` summaries (the
route is not registered on that port), and the MTA log for PROXY
errors (trusted networks misconfigured, section 4).

## 7. Deliverability checklist

- **PTR:** the edge IP reverse-resolves to the relay's HELO name
  (`mail.example.com` above).
- **SPF:** authorize the edge IP — all outbound mail leaves from it
  (`v=spf1 ip4:<edge-ip> -all`).
- **DKIM:** sign at your MTA (Stalwart signs outgoing mail); signatures
  survive relaying as long as nothing rewrites body or signed headers.
  Publish the public key as a `selector._domainkey` TXT record.
- **DMARC:** publish a policy aligned via SPF (edge IP) or DKIM; start
  with `p=none` + reporting, then move to `quarantine`/`reject`.
- **Test:** send to a Gmail/Outlook address and inspect the headers
  (SPF=pass, DKIM=pass, DMARC=pass), or use a service like
  mail-tester.com. Check the edge IP against blocklists (mxtoolbox.com)
  and warm up slowly.

## Security notes

- The relay **must** require authentication (`match auth …`) — an open
  relay is abused within hours.
- jumar's per-IP edge limits apply to mail listeners too; consider
  fail2ban on the edge for SMTP auth failures against the relay.
- Keep PROXY trusted networks on the MTA restricted to the jumar client
  IPs (section 4) — this is what makes the visitor IP trustworthy for
  spam scoring.
