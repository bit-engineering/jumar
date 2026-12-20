# Hosting a mail server behind jumar

Supported since **0.3** (raw-TCP listeners, #51/#61–#63). The examples use
**Stalwart** on the client site and **OpenSMTPD** on the edge for outbound
relay — any MTA works the same way; only the MTA-specific snippets differ.

jumar covers **inbound** mail (internet → edge → tunnel → your MTA). 
**Outbound** mail is *not* a jumar feature: your MTA relays through a small
SMTP relay running directly on the edge host (OpenSMTPD example below),
which the client reaches with a plain outbound connection — NAT-friendly,
no tunnel involved.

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

Hostnames used below: `smtp.example.com` (MX target, submission) and
`imap.example.com` — both resolve to the **edge IP**. The edge's own
control/web hostname is `edge.example.com`.

## DNS records

| Record | Value | Why |
|---|---|---|
| `example.com MX 10 smtp.example.com` | mail hostname | inbound mail arrives at the edge |
| `smtp.example.com A <edge-ip>` | edge IP | visitors reach the passthrough/sni listeners |
| `imap.example.com A <edge-ip>` | edge IP | same for IMAPS |
| PTR of `<edge-ip>` → `smtp.example.com` | reverse DNS | deliverability: receiving MTAs check it; the relay's HELO name must match |
| `example.com TXT "v=spf1 ip4:<edge-ip> -all"` | SPF | all outbound mail leaves from the edge IP (relay) |
| `selector._domainkey.example.com TXT "v=DKIM1; k=rsa; p=…"` | DKIM public key | signing happens at your MTA (see below) |
| `_dmarc.example.com TXT "v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com"` | DMARC | policy + reporting; aligned via SPF or DKIM |

## Server config (edge)

```toml
control_hostname = "edge.example.com"

[[listeners]]
port = 443
mode = "https"

[[listeners]]
port = 25
mode = "passthrough"      # SMTP with STARTTLS, TLS end-to-end to the MTA

[[listeners]]
port = 465
mode = "sni"             # SMTPS, TLS terminated at the edge

[[listeners]]
port = 993
mode = "sni"             # IMAPS, TLS terminated at the edge

[[certificates]]
zone = "*.example.com"    # covers smtp.example.com / imap.example.com (SNI)
cert_file = "/etc/letsencrypt/live/edge/fullchain.pem"
key_file = "/etc/letsencrypt/live/edge/privkey.pem"

[[auth]]
token = "change-me-please-use-a-long-random-token"
allowed_hostnames = ["smtp.example.com", "imap.example.com"]  # SNI-routed names
allowed_tcp_ports = [25]                                       # passthrough ports
```

Notes:

- The certificate zone must cover every SNI name used on `sni` listeners.
- Port 587 for the outbound relay (below) is **not** a jumar listener —
  OpenSMTPD binds it directly on the edge host.
- Edge firewall: inbound 25/465/993 for jumar, inbound 587 for the relay,
  outbound 25 must be open (the relay delivers to the internet).
- `allowed_tcp_ports` is a strict allowlist — grant port 25 only to the
  mail principal.

## Client config (MTA site)

```toml
server_addr = "edge.example.com:443"
client_id = "mail"
token = "change-me-please-use-a-long-random-token"

# SNI-routed implicit TLS (465/993): the edge terminates the visitor's TLS
# and pipes plaintext; the MTA listener expects PROXY v2 with the SSL flag
# (useTls = false, trusted networks = this client — see below).
[[routes]]
hostname = "smtp.example.com"
backend = "stalwart:1465"
proxy_protocol = "v2-ssl"

[[routes]]
hostname = "imap.example.com"
backend = "stalwart:1993"
proxy_protocol = "v2-ssl"

# Passthrough SMTP (25): the visitor's STARTTLS session is end-to-end, so
# the MTA terminates TLS itself with its own certificate (DNS-01 challenge
# on the client site — jumar stays out of it). PROXY v1/v2 WITHOUT the SSL
# flag; the real visitor IP reaches the MTA for spam scoring.
[[tcp_routes]]
port = 25
backend = "stalwart:25"
proxy_protocol = "v1"
```

Operational notes:

- **Hostname routes resolve by hostname only (0.3).** On `sni` listeners
  the server's routing table has one entry per hostname (one owning
  client), and the client resolves hostname frames by hostname — so the
  same hostname on ports 465 and 993 reaches the same backend. The frame
  does carry the edge port (and the PROXY line's destination port), so a
  single backend can demux per port via PROXY. Per-port backends for the
  same hostname need dedicated hostnames for now (e.g. `smtp.`/`imap.`),
  or use **passthrough** listeners instead: port-keyed `[[tcp_routes]]`
  are independent per port and per owner, so two ports can map to two
  backends — even on two different jumar clients — at the cost of TLS
  being end-to-end (the MTA terminates it and needs its own certificates).
- **MTA listeners (Stalwart terms):** for the sni-routed ports, bind
  dedicated listeners to private addresses with `useTls = false` and
  `overrideProxyTrustedNetworks` limited to the jumar client IP — the edge
  already terminated TLS, and the PROXY v2 SSL flag tells the MTA so
  ([Stalwart PROXY protocol docs](https://stalw.art/docs/server/reverse-proxy/proxy-protocol/)).
  For passthrough port 25, the MTA's SMTP listener keeps STARTTLS with its
  own certificate and has PROXY protocol enabled with trusted networks =
  the jumar client IP.
- **Trusted networks must be limited to the jumar client IPs** — otherwise
  anyone who can reach the MTA directly could spoof their IP with a PROXY
  line.

## Outbound relay: OpenSMTPD on the edge

Residential connections can't deliver mail directly (port 25 blocked, no
PTR, poor reputation). Relay outbound mail through the edge's public IP.
This runs **directly on the edge host** — not through jumar; the MTA dials
out to it, which works through NAT.

`/etc/smtpd.conf` (OpenSMTPD):

```conf
# HELO name — must match the PTR record of the edge IP
listen on all hostname smtp.example.com port 587 tls-require \
    pki smtp.example.com auth <secrets>

pki smtp.example.com cert "/etc/letsencrypt/live/edge/fullchain.pem"
pki smtp.example.com key "/etc/letsencrypt/live/edge/privkey.pem"

table secrets file:/etc/mail/secrets

action "relay" relay

# Only authenticated sessions may relay — never an open relay
match auth <secrets> from any for any action "relay"
```

- Credentials: `/etc/mail/secrets` holds `user:encrypted-password` entries
  (generate with `smtpctl encrypt`); `chmod 600`.
- Validate with `smtpd -n`, then reload (`rcctl reload smtpd` on OpenBSD,
  `systemctl reload opensmtpd` on Linux). Check `man smtpd.conf` for your
  version's exact grammar.
- MTA side (Stalwart): **Settings › MTA › Outbound › Routes** → create a
  *Relay* route to `smtp.example.com:587` with the credentials and TLS,
  then set the outbound strategy to route all remote recipients via it
  ([Stalwart outbound routing docs](https://stalw.art/docs/mta/outbound/routing/)).

## Deliverability checklist

- **PTR:** the edge IP reverse-resolves to the relay's HELO name
  (`smtp.example.com` above).
- **SPF:** authorize the edge IP — all outbound mail leaves from it
  (`v=spf1 ip4:<edge-ip> -all`).
- **DKIM:** sign at your MTA (Stalwart signs outgoing mail); signatures
  survive relaying as long as nothing rewrites body or signed headers.
  Publish the public key as a `selector._domainkey` TXT record.
- **DMARC:** publish a policy aligned via SPF (edge IP) or DKIM; start with
  `p=none` + reporting, then move to `quarantine`/`reject`.
- **Test:** send to a Gmail/Outlook address and inspect the headers
  (SPF=pass, DKIM=pass, DMARC=pass), or use a service like mail-tester.com.
  Check the edge IP against blocklists (mxtoolbox.com) and warm up slowly.

## Security notes

- The relay **must** require authentication (`match auth …`) — an open
  relay is abused within hours.
- jumar's per-IP edge limits apply to mail listeners too; consider fail2ban
  on the edge for SMTP auth failures against the relay.
- Keep PROXY trusted networks on the MTA restricted to the jumar client
  IPs (see above) — this is what makes the visitor IP trustworthy for spam
  scoring.
