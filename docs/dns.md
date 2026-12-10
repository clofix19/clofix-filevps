# CloFix DNS

`/dns` manages the controller zone (default `clofix.internal`) and the security layer of the controller DNS server: recursive resolver with DNSSEC validation, DNS Firewall, malicious domain blocking, rate limiting, DDoS protection, and optional health-checked failover records.

## Overview

```
 guest VPS ──► worker stub 10.231.0.1:53 ──► controller :53 ──► upstream (1.1.1.1, 8.8.8.8)
 (resolv.conf)   adds guest IP as ECS        │
                                             ├─ ban / global QPS / per-client rate limit
                                             ├─ DNS Firewall rules (first match by priority)
                                             ├─ malicious domain blocklist (allow list wins)
                                             ├─ local zone answer (with failover selection)
                                             └─ forward + cache + DNSSEC validation, RRL on UDP
```

- The controller listens on UDP and TCP port 53. The lab Compose file publishes it on `127.0.0.1:53` only.
- Each worker runs a stub on the guest bridge (`10.231.0.1:53`). Guest `/etc/resolv.conf` becomes `nameserver 10.231.0.1` while the stub is active.
- The stub forwards to the controller and puts the guest IP in EDNS Client Subnet (ECS), so rate limits, bans, firewall CIDRs and events see the real guest. The controller only trusts ECS from **trusted forwarders**, and only for subnets inside `10.231.0.0/16`.
- If the controller is unreachable, the stub fails open to `1.1.1.1` / `8.8.8.8` and logs that at most once a minute, so guests keep resolving.

## Zone and automatic records

Creating a VPS, load balancer, database, managed app or worker adds records automatically (`{id}.vps.`, `{id}.lb.` / `{id}.alb.`, `{id}.db.`, `{id}.app.`, `{id}.worker.`).

- VPS records carry the published **HTTP and HTTPS** ports. SSH is not exported; use ConnectX for shell access.
- Load balancer, database and app records carry their listener port.
- Ports are exported as SRV lines in the BIND-style zone file, available from the API only (`GET /api/dns/zonefile`).

## Your domains

**Zone settings → Your domains** adds customer domains such as `example.com` next to the CloFix zone. The controller then answers that domain authoritatively, and records, HTTP routing and certificates work for its names.

1. Enter the domain and press **Add domain**. The page shows the CloFix nameservers.
2. At the registrar where the domain was bought, replace its nameservers with those, then press **Verify** (or **Check nameservers**). The check asks public resolvers (1.1.1.1, then 8.8.8.8) for the domain's NS records.
   - Added by a platform admin: active at once; the check only confirms delegation.
   - Added by anyone else: **Pending** until the nameservers point here, or until the TXT record shown (`_clofix-challenge.example.com` = `"clofix-verify=…"`) exists. Pending domains are never answered, so nobody can take over a domain they do not control.
3. Add records on **Records**: pick the domain in the selector at the top (each domain lists only its own records), then **Add record**. `www` becomes `www.example.com`; `@` is the apex.

The nameservers come from **Zone settings → Nameservers for customer domains**, else `CLOFIX_DNS_NAMESERVERS` (comma separated), else `ns1.<zone>` and `ns2.<zone>`. They must be public hostnames that resolve to this controller (usually under a domain you own, with glue records at its registrar). The zone name itself (`clofix.internal`) is fixed and no longer edited on the page.
3. Optional, admins only: **Add all CloFix names** mirrors the CloFix zone, so `wp.clofix.internal` also answers as `wp.example.com`. This covers every automatic VPS, ALB, CKS, app and Docker name, including HTTP routing on :80/:443. Records you add in the domain take priority.
4. Request a Let's Encrypt certificate for any of its names on **Certificates**.

To serve the domain publicly, delegate it to this controller at the registrar (NS records pointing at a name that resolves to the controller's public address) and open UDP/TCP 53.

Rules: domains cannot overlap the CloFix zone or another added domain. Deleting a domain also deletes its manual records. Each account can add up to 50 domains.

## Manual records

**Records** → **Add record**:

1. Choose a target (FileVPS, load balancer, database, app, worker) or enter a value manually.
2. Set the hostname, type, TTL and optional port.
3. Save. The controller answers for it immediately.

| Type | Value format | Example |
|---|---|---|
| A | IPv4 address | `192.0.2.10` |
| AAAA | IPv6 address | `2001:db8::10` |
| CNAME | Hostname | `app.example.com` |
| TXT | Text, up to 255 characters | `v=spf1 include:_spf.example.com ~all` |
| MX | Priority and mail server | `10 mail.example.com` |
| SRV | Priority, weight, port and target | `10 5 443 app.example.com` |
| CAA | Flags, tag (`issue`, `issuewild`, `iodef`) and quoted value | `0 issue "letsencrypt.org"` |
| NS | Nameserver hostname | `ns1.example.com` |
| PTR | Hostname | `host.example.com` |

MX, SRV, CAA, NS and PTR records always use **Manual address** as the target and keep **Port** at 0 (SRV carries its port in the value). Hostnames in values are stored fully qualified. TXT, MX, SRV, CAA, NS and PTR can have several records with the same name, as long as the values differ. A, AAAA and CNAME allow only one record per name unless failover is used.

## Optional: health check and failover

Failover is **off by default**. A normal record does not need any of these fields.

Use it when one name should point at a backup target while the main one is down.

1. Create the **primary** record: add the record, open **Health check & failover · optional**, tick **Turn on health check & failover for this record**, and set:
   - **Role**: Primary.
   - **Check**: TCP connect, HTTP 2xx/3xx or HTTPS 2xx/3xx.
   - **Check port**: `0` uses the record port.
   - **HTTP path**: for HTTP/HTTPS checks (default `/`).
   - **Interval** (default 10s, 5 to 3600), **Down after** failures (default 3), **Up after** passes (default 2).
   - **Pool**: optional. Records with the same name, type and pool form one failover group.
2. Create the **secondary** record with the same name, type and pool, and set **Role** to Secondary. A check is optional for a secondary; with **None**, it is always treated as healthy.
3. Watch **Health & failover** (or **Security activity**). Each record shows healthy, down or pending, plus whether it is being served.

Rules:

- Only A, AAAA and CNAME records can fail over.
- A primary needs a health check. A secondary needs at least one primary in its group.
- Two records with the same name and type are allowed only when every record in that group uses failover.
- A CNAME group allows one primary and one secondary.
- Failover records have their TTL capped at 30 seconds so clients pick up the change quickly.
- Turning failover off on a record clears its role, pool and check.

Answer selection for a group:

1. All healthy primaries.
2. If no primary is healthy, all healthy secondaries (counted as a failover).
3. If nothing is healthy, all primaries (fail open, so the name never disappears).

Guest VPS targets (`10.231.*`) are checked through the worker host and the VPS published port. Record states also show on `/health-checks` as `dns:<record>` entries.

API example:

```bash
curl -X POST localhost:8080/api/dns/records -H 'Content-Type: application/json' -b cookies.txt -d '{
  "name": "app", "type": "A", "value": "10.231.0.12", "ttl": 30,
  "failover": "primary", "pool": "web",
  "health": {"type": "http", "port": 8080, "path": "/health", "interval": 10, "fall": 3, "rise": 2}
}'
curl -X POST localhost:8080/api/dns/records -H 'Content-Type: application/json' -b cookies.txt -d '{
  "name": "app", "type": "A", "value": "10.231.0.13", "ttl": 30,
  "failover": "secondary", "pool": "web"
}'
```

## Resolver and DNSSEC

**Resolver & DNSSEC** settings:

| Setting | Default | Notes |
|---|---|---|
| Enabled | on | Off: names outside the zone get REFUSED. |
| Upstreams | `1.1.1.1`, `8.8.8.8` | IP or `IP:port`. Tried in order, UDP then TCP on truncation. |
| DNSSEC | `validate` | `off`, `validate` or `strict`. |
| Allowed clients | loopback + private ranges | Prevents an open resolver. `/0` is rejected. |
| Trusted forwarders | private ranges | Sources whose ECS is trusted (the worker stubs). |
| Cache size | 10000 | Entries. Positive answers are cached for the minimum TTL (max 1h), negative ones for the SOA minimum (max 5 min). |

DNSSEC modes:

- **off**: forward with CD set and do not validate.
- **validate**: build the chain from the root trust anchors (KSK 20326 and 38696) through DS and DNSKEY. Bogus answers become SERVFAIL. Secure answers get the AD flag. Unsigned (insecure) zones pass without AD. Negative answers pass without AD.
- **strict**: like validate, and the signatures on denial records (SOA, NSEC, NSEC3) in negative answers must also verify.

DNSSEC records are removed from the answer when the client did not set the DO bit. Local zone names (`clofix.internal`) are answered authoritatively and are not signed.

Limitations: NSEC/NSEC3 denial proofs are not checked cryptographically for coverage (strict mode only checks their signatures), and the trust anchors are built in (no RFC 5011 automatic rollover).

## DNS Firewall

**DNS Firewall** → **Add rule**. Rules are checked in priority order (lowest first). The first match wins.

| Field | Values |
|---|---|
| Match | `*` (everything), `example.com` (exact), `*.example.com` (the domain and all subdomains), `regex:^ads[0-9]+\.` (Go regular expression on the lowercase name without the trailing dot) |
| Query types | Optional list such as `A, AAAA, TXT`. Empty matches all types. |
| Client CIDRs | Optional list such as `10.231.0.0/16`. Empty matches all clients. |
| Action | `allow` (skip the blocklist), `block` (NXDOMAIN or sinkhole, like the blocklist), `refuse` (REFUSED), `drop` (no answer), `redirect` |
| Redirect to | For `redirect`: an IP (A or AAAA answer) or a hostname (CNAME plus its addresses) |

Each rule shows its hit count.

## Malicious domain blocking

**Malicious domains** settings:

- **Feeds** (refreshed every 12 hours by default):
  - URLhaus malware hosts (abuse.ch, served via the public malware-filter mirror). On.
  - Phishing Army. On.
  - StevenBlack unified hosts (ads and malware). Off.
  - Use **＋ Add feed**, **Edit**, **Activate** / **Disable** and **Delete** to manage feeds (up to 16). Adding, activating or changing the URL of a feed downloads it in the background.
- **Custom domains**: one row per domain, managed with **＋ Add domain**, **Edit**, **Activate** / **Disable** and **Delete**. Each row has an action, `block` or `allow`, and an optional note. A domain also covers its subdomains. Allow rows always win. Disabled rows are kept but have no effect. The old one-domain-per-line block and allow lists are converted to active rows automatically.
- **Response**: `nxdomain` (default) or `sinkhole` (`0.0.0.0` / `::`, TTL 300).
- **Refresh now** fetches all enabled feeds in the background.

Feeds accept hosts-file lines (`0.0.0.0 bad.example`) and plain domain lines. Downloaded domains are cached in `dns-blocklist.txt` next to `dns.json` in the controller data directory, so a restart does not wait for downloads. If a feed fails, its previously cached domains stay active, the error is shown on the feed, and it is retried hourly. A feed that has never been fetched is fetched at startup.

## Rate limiting and DDoS protection

**Rate limit & DDoS** settings and defaults:

| Setting | Default | Meaning |
|---|---|---|
| Per-client QPS | 50 | Token bucket per client prefix. |
| Burst | 100 | Bucket size. |
| IPv4 / IPv6 prefix | /24, /56 | Clients in the same prefix share a bucket. |
| Action | slip | `slip` sends every Nth limited reply as truncated (TC=1) so real clients retry over TCP; `drop` sends nothing. |
| Slip | 2 | N for slip. `0` drops all limited replies. |
| Global QPS | 5000 | Whole-server limit; queries above it are dropped. |
| RRL per answer | 10 | Response rate limiting per client prefix and answer (UDP only). NXDOMAIN answers share one key per parent domain, which stops random-subdomain floods. |
| Max UDP without EDNS | 512 | Larger answers are truncated. |
| Answer ANY minimally | on | ANY gets a single HINFO `RFC8482` record. |
| Ban after | 5 | Seconds over the limit before the client is banned. |
| Ban duration | 15 min | Banned clients are dropped. Unban from **Security activity**. |
| TCP connections | 256 total, 16 per IP | Extra connections are closed. |
| TCP idle timeout | 5 s | |
| UDP workers | 512 | Maximum UDP queries in progress at once. |

## Security activity

**Security activity** refreshes every 10 seconds and shows:

- Counters: queries, forwarded, cached, blocked by firewall, blocked malicious, rate limited, dropped (DDoS), DNSSEC secure, DNSSEC bogus, SERVFAIL, failovers.
- The last 200 events (client, name, type, reason).
- Active bans, with **Unban**.
- Failover record health.

## Certificates and HTTPS names

**DNS → Certificates** points a hostname at a resource and gives it HTTPS. The controller serves these names on `:80` and `:443` and proxies to the resource.

| Target | Resource | Backend port when left empty |
|---|---|---|
| VPS | Any VPS with an address | Guest HTTP. `80` = guest HTTP, `443` = guest HTTPS, a value of 1024 or more = that published host port. |
| Docker app | Docker application | First published port |
| CKS | Cluster, Service or Ingress | Cluster HTTP ingress |
| Managed app | Managed application | Application port |
| ALB | HTTP load balancer | ALB listener |

- **Names in the zone** (`shop.clofix.internal`) are signed immediately by the CloFix internal CA (90-day leaves, renewed automatically). Trust the CA once from **Download CloFix internal CA**. The CA is name-constrained to the zone.
- **Public names** (`app.example.com`) get a free Let's Encrypt certificate (90 days) via HTTP-01. Point the A/AAAA record at the controller and make TCP 80 reachable from the internet. In the lab, `docker-compose.yml` publishes 80/443 on `127.0.0.1` only; on a public server, publish them on the public address. For ALBs and managed apps the domain is also attached to the resource.
- **Issuer** in the request form: *Auto* (CloFix CA for zone names, Let's Encrypt otherwise), *Let's Encrypt*, or *CloFix internal CA*. Mismatches are rejected.

### Let's Encrypt settings and auto renew

| Setting | Default | Notes |
|---|---|---|
| Account email | `CLOFIX_ACME_EMAIL` | Saved in `certificates.json`; overrides the env value. Required for public names. |
| Environment | Production | *Staging* issues untrusted test certificates without production rate limits. `CLOFIX_ACME_DIRECTORY` still sets a custom ACME server. |
| Renew before expiry | 30 days | 1–60. |
| Auto renew | On | Global switch; each certificate also has its own **Auto-renew** checkbox. |

- The renewal job runs 1 minute after start and then every 6 hours. Let's Encrypt certificates renew inside the window above; CloFix CA certificates renew 7 days before expiry.
- Failed or interrupted requests are retried with backoff: 1 h, then doubling up to 24 h.
- A failed renewal keeps serving the current certificate until it really expires, and shows the error.
- **Renew now** (or **Retry**) runs an issue immediately.
- One ACME account key (`acme-account.key` in the data directory) is reused for every order, so Let's Encrypt's new-account rate limit is not hit.
- Only platform administrators can change these settings.
- A zone name that already has a DNS record for a different resource is rejected (409), because DNS records take priority when routing.
- A hostname bound to another account's resource cannot be taken over. Non-admins only see and delete certificates for resources they can access.
- Deleting a certificate also removes the route.

## API reference

All security routes require an admin session.

| Method and path | Purpose |
|---|---|
| `GET /api/dns` | Zone, records, view data |
| `PUT /api/dns/zone` | Zone settings |
| `POST /api/dns/records` | Create record (optional `zone`, `failover`, `pool`, `health`) |
| `POST /api/dns/domains` | Add a domain `{name, mirror}` |
| `PUT /api/dns/domains/{name}` | `{mirror}` (admins) |
| `POST /api/dns/domains/{name}/verify` | Check the TXT record |
| `DELETE /api/dns/domains/{name}` | Delete the domain and its manual records |
| `PUT /api/dns/records/{id}` | Update record |
| `DELETE /api/dns/records/{id}` | Delete record |
| `GET /api/dns/zonefile` | BIND-style zone file |
| `GET /api/dns/security` | Security settings (`resolver`, `rate_limit`, `ddos`, `firewall`, `blocklist`) |
| `PUT /api/dns/security` | Save settings. Firewall rules are managed by the routes below. |
| `POST /api/dns/firewall/rules` | Create firewall rule |
| `PUT /api/dns/firewall/rules/{id}` | Update firewall rule |
| `DELETE /api/dns/firewall/rules/{id}` | Delete firewall rule |
| `POST /api/dns/blocklist/refresh` | Refresh feeds now (202, runs in background) |
| `POST /api/dns/blocklist/entries` · `PUT`/`DELETE /api/dns/blocklist/entries/{id}` | Add, edit (including `enabled`) and delete custom domains: `{domain, action: block\|allow, note, enabled}` |
| `POST /api/dns/blocklist/feeds` · `PUT`/`DELETE /api/dns/blocklist/feeds/{id}` | Add, edit (including `enabled`) and delete feeds: `{name, url, enabled}` |
| `GET /api/dns/activity` | Counters, events, bans, cache size, blocklist size, health |
| `DELETE /api/dns/bans/{ip}` | Remove a ban |
| `GET /api/dns/ca.crt` | Download the CloFix internal CA |
| `GET /api/certificates` | Certificates you can access |
| `POST /api/certificates` | `{domain, target: vps\|docker\|cks\|managed-app\|alb, resource_id, port?}`. 201 when issued by the internal CA, 202 when queued for ACME. |
| `DELETE /api/certificates/{domain}` | Remove the certificate and its route |
| `POST /api/certificates/{domain}/renew` | Renew now (200 for CloFix CA, 202 queued for Let's Encrypt) |
| `PUT /api/certificates/{domain}/auto-renew` | `{auto_renew: bool}` for one certificate |
| `PUT /api/certificates/settings` | `{email, staging, auto_renew, renew_days}` (platform admins) |

## Checking it

From the controller host:

```bash
dig @127.0.0.1 clofix.internal SOA +short     # authoritative zone
dig @127.0.0.1 cloudflare.com A +dnssec       # flags include "ad"
dig @127.0.0.1 dnssec-failed.org A            # status: SERVFAIL (bogus)
dig @127.0.0.1 cloudflare.com ANY +short      # "RFC8482" ""
```

From a guest VPS: `cat /etc/resolv.conf` shows `nameserver 10.231.0.1`, and `dig cloudflare.com` goes through the stub.

## Troubleshooting

- **Guests still use public resolvers**: the stub only binds once the guest bridge (`10.231.0.1`) exists. The worker log shows `guest DNS stub on 10.231.0.1:53 → <controller>:53` when it is active.
- **Stub cannot reach the controller**: the worker uses the controller URL host plus `:53`. Override with `CLOFIX_DNS_RESOLVER=host:port` on the worker, or set `CLOFIX_DNS_RESOLVER_ADDR` on the controller to send workers a fixed address. While unreachable, guests fail open to public resolvers.
- **Everything outside the zone is REFUSED**: the resolver is off, or the client is not in **Allowed clients**.
- **Guest limits and events show the worker IP**: add the worker address to **Trusted forwarders**.
- **A feed shows an error**: check the URL from the controller host. abuse.ch's own download URLs now need an auth key; older saved configs are moved to the mirror automatically.
- **SERVFAIL for one domain**: check the domain with `dig +cd`. If that answers, its DNSSEC is broken (bogus). A firewall `allow` rule does not bypass validation; set DNSSEC to `off` only if you must.
