# CloFix ConnectX

ConnectX is the secure shell path for FileVPS. Operators approve access with an opaque **pairing key** plus a **dashboard OTP**. There is no marketed public `ssh root@vps-ip` product path.

Related package docs: [`connectx/docs/CONNECTX.md`](../connectx/docs/CONNECTX.md) (same content, kept next to the Go module).

---

## 1. Goals

| Goal | Approach |
|------|----------|
| No public SSH as product login | Guest SSH gateway off; shell via relay + worker attach |
| Client must not embed Admin URL | Discovery resolves route → signed Admin/Relay + host key |
| Token not sitting on agent/VPS | Pairing secret never delivered to worker/agent |
| One-time pairing | CF key burns on first pair; **5m** unused TTL |
| Idle session logout | **15m** idle on relay after login (pairing expiry does not kill active shell) |
| Never log secrets | Guest passwords / OTPs / CF tokens omitted or redacted in audit |
| Operator approval gate | Dashboard OTP after pairing challenge |
| Harder casual reverse-engineering | Opaque key `CF-<TOKEN><ROUTE>` (e.g. `…C9X1`) |
| OpenSSH-class data-plane crypto | SSH (Ed25519 host key, modern ciphers) between client/worker ↔ relay |

### Non-goals (MVP)

- Embedding Admin URLs in the client binary
- Requiring public `ssh user@host` for ConnectX users
- Full mTLS on Admin HTTP control plane
- Direct peer (ICE) connectivity
- Replacing the in-browser Terminal (`#detail-terminal`)

---

## 2. Components

```
  Operator (browser)          User (Mac)              Infrastructure
  ┌─────────────────┐         ┌──────────┐            ┌──────────────────┐
  │ FileVPS Admin UI│         │  clofix  │──discover─▶│ clofix-discovery │
  │ ConnectX panel  │         │  client  │──pair/otp─▶│ Admin APIs       │
  └────────┬────────┘         └────┬─────┘            └────────┬─────────┘
           │ OTP / keys            │ SSH data plane            │ connectx-attach job
           ▼                       ▼                           ▼
                                  Relay ◀────────────── Worker (nsenter + PTY → guest)
                              :8091 HTTP+SSH mux
```

| Piece | Binary / unit | Role |
|-------|---------------|------|
| **Client** | `clofix` | Discover → pair → OTP → guest login → SSH client attach |
| **Discovery** | `clofix-discovery` | Signed `admin_url`, `relay_url`, `relay_ssh`, `host_key` |
| **Admin** | `clofix-controller` (+ UI) | Issue keys, OTP, sessions, queue worker attach |
| **Relay** | `clofix-relay` | One port (`:8091`): HTTP control + SSH data plane (mux) |
| **Worker (prod attach)** | FileVPS worker | SSH agent attach → guest shell via `nsenter` + PTY |
| **Agent (lab)** | `clofix-agent` | Optional outbound SSH attach for lab/Mac; **never** receives pairing token |

Production Mac → VPS shell uses **Admin → worker attach**, not “run shell on the Mac agent”.

### Transport model

- **Control plane:** ConnectX HTTP (pair → OTP → guest user/password → IP lockout).
- **Data plane:** `golang.org/x/crypto/ssh` with Ed25519 host key pinned via **signed discovery**.
- **Auth on SSH:** username `client` or `agent`; password = relay `session_id` (not the VPS password).
- **Ciphers / KEX:** modern only (`chacha20-poly1305`, `aes*-gcm`, curve25519 / NIST P-256 KEX).

---

## 3. Who knows what (security split)

| Party | Has | Never has |
|-------|-----|-----------|
| **Client (`clofix`)** | Discovery URL, trust-anchor public key, route (`C9X1`), pasted key/OTP, pinned relay host key | Hardcoded Admin URL; long-lived stored pairing secret; VPS public SSH endpoint |
| **Discovery** | Route map → Admin/Relay/SSH/host key | Pairing token, OTP, shell bytes meaning |
| **Admin** | Token **HMAC**, challenges, OTP hash, session bind, worker jobs | Plaintext CF key after pair (burned); guest passwords; raw OTP after issue |
| **Relay** | Session IDs; SSH-encrypted streams; host private key | Pairing token; OTP; VPS guest credentials |
| **Worker / guest** | Relay SSH + host key + session ID **after** OTP session | Pairing CF key; OTP |
| **`clofix-agent` (lab)** | Same as worker for attach | Pairing CF key; OTP |
| **Operator → user** | Out-of-band: full key or route + token | — |

---

## 4. How it works (end-to-end)

### 4.1 Operator (FileVPS UI)

1. Open instance → **ConnectX** (`#detail-ssh-secure`).
2. **Generate pairing key** — copy opaque `CF-…C9X1` (**one-time**, **5 minute** unused TTL).
3. When the client pairs, the key is **burned** and a **pending challenge** appears (`auth_method = connectx`).
4. **Generate OTP** — 8 digits, 5 minutes, max 5 attempts, shown once (never logged).
5. After OTP + guest login, the shell stays up until **15 minutes idle** (pairing expiry does not kill an active session).

Access panel (`#detail-access`) does **not** show SSH login commands. Create VPS is ConnectX-only (no PEM/PAM required).

### 4.2 Client (`clofix`)

```bash
# Trust anchor only — no Admin URL / token baked into the binary
export CLOFIX_DISCOVERY_URL=http://127.0.0.1:8092
export CLOFIX_DISCOVERY_PUBLIC_KEY=<base64 ed25519 from /v1/trust-anchor>

clofix 'CF-<32CHARTOKEN>C9X1'
```

Sequence:

1. Parse key → normalize route (`cx01` / `CX01` → `C9X1`).
2. `GET /v1/discover/{route}` → verify Ed25519 signature (covers `relay_ssh` + `host_key`).
3. `POST /v1/connectx/pair` with full key (token not logged).
4. Prompt for OTP → `POST /v1/connectx/otp`.
5. Create relay session (HTTP) → prompt **real guest username/password** → `POST /v1/connectx/connect`.
6. SSH dial `relay_ssh` as user `client`, password = session id, host key must match discovery.
7. Worker attaches as SSH user `agent` into guest PTY.

Wrong host key → client refuses connect.

### 4.3 Admin authorize → worker

After login:

1. Client creates a relay session id (HTTP `:8091`).
2. Admin `POST /v1/connectx/connect` verifies guest password, enqueues `connectx-attach` with `ConnectXRelaySSH` + `ConnectXHostKey`.
3. Worker `ConnectXAttach`:
   - SSH dials relay as `agent`
   - `nsenter` into guest PID + PTY + interactive shell for the verified user  
   - Pairing tokens never appear in this path

### 4.4 Lab agent (optional)

`clofix-agent` listens on **`:8094`** (HTTP notify) and SSH-attaches to the relay data plane. Prefer worker attach for real VPS shells.

---

## 5. Pairing key format

Opaque `CF-<TOKEN><ROUTE>` (example route suffix `C9X1`). See `connectx/pairing/` for HMAC and parse rules.

| Property | Value |
|----------|--------|
| Unused TTL | **5 minutes** (`PairTTL`) |
| Reuse | **None** — first successful `POST /v1/connectx/pair` burns the key (`pending` → `used`) |
| Reveal | Show/Copy only while `unused` and not expired |
| Agent / worker | Never receives the CF token |

---

## 6. Guest login

After OTP, `clofix` prompts for a **real guest system user and password** (`/etc/shadow` verify on the worker). Guest passwords and OTPs are **never written to audit logs**. Root is allowed by default; operators can disable **Root user login** under ConnectX → Zero Trust policy. Escalating IP lockout applies on failed pair/login; operators can Allow from ConnectX.

A wrong or empty username/password does **not** close the client: `clofix` shows the error (`invalid username or password (N attempts left)`) and prompts again on the same OTP session. Root-disabled, allowlist and transient password-check errors (queue/timeout, HTTP 503) also re-prompt. After **5 wrong logins** the admin revokes the session (`connectx.login.fail` audit, then revoke reason `too many failed guest logins`) and the client exits with "generate a new pairing key in FileVPS → ConnectX".

### Guest shell resources

The worker starts the guest shell (`nsenter` + PTY) inside the VPS cgroup. Everything run from a ConnectX session counts against the VPS RAM/CPU/PID limits and sees the plan's CPU count (`nproc`) and RAM (`free`). See [vps-guest-runtime.md](vps-guest-runtime.md).

### VPS Details terminal and Files panel

The in-browser Terminal on VPS Details (`#detail-terminal`) has a right-side **Files** panel. The folder icon in the terminal header opens/closes it; the icon in the Files header hides it. Actions: browse, open/edit/save, new file/folder, upload, download, delete, **Rename** (move within the same folder), **Move**, right-click context menu, `F2` = rename, `Delete` = delete. CKS clusters have the same terminal + Files system (see [cks.md](cks.md)).

### Session lifetime

| Phase | Rule |
|-------|------|
| Pairing key unused | **5 minutes**, then auto-delete |
| Pairing key use | **One person / one-time** — the first submit burns the key, even if OTP is never completed (Ctrl-C, timeout, policy deny). Reuse returns `409` with when it was used; generate a new key. Used keys are purged when their 5-minute TTL ends, after which the key reads as invalid |
| After login | No wall-clock kill from pairing; **idle logout** (default **15m**, UI: 5 / 15 / 30 / 60) — keystrokes extend the window on the relay |

---

## 7. Relay port

| Port | Protocol | Purpose |
|------|----------|---------|
| `:8091` | HTTP **or** SSH (mux) | Sessions / host-key / health **and** encrypted data plane |

No separate SSH listen port. First bytes `SSH-` → SSH; otherwise HTTP. Host key path: `CLOFIX_RELAY_HOST_KEY` (default `~/.clofix/relay_host_ed25519`).

---

## 8. Zero Trust Policy (MVP)

UI: instance → **ConnectX** (`#detail-ssh-secure`) tabs: **Keys & OTP** · **Zero Trust** · **Sessions** · **Lockouts**.

Zero Trust sub-tabs: **Session** · **Access** · **Commands** · **Network** · **Authentication** · **File Transfer** · **Audit**.

Each control is tagged **Live** (enforced), **Best-effort** (line filter; bypassable), or **Planned** (saved for roadmap). Command deny-list is **not** a substitute for OS-level capabilities / seccomp / LSM.

Every ConnectX shell path re-checks identity and policy before attach:

| Check | Where |
|-------|--------|
| Pairing key → challenge for **this VPS** (one-time) | `POST /v1/connectx/pair` |
| Pairing / OTP / lockout / rate from ZT Auth + Network | IssuePairing TTL, SubmitPair rate, OTP TTL/attempts, IP lockout |
| OTP → active admin session (admin approval gate) | `POST /v1/connectx/otp` + dashboard OTP generate |
| Session active / not idle / hard expiry / reauth | `connect` + revoke sweep + relay idle + `expires_at` |
| Session resume deny | Re-connect with existing `RelaySessionID` rejected when disabled |
| Single-device session | OTP success revokes other active sessions for the VPS |
| Device verification / new-device reauth | `client_id` required when set; OTP generate approves device |
| Geo allow/block | `CF-IPCountry` / `X-Clofix-Country` vs ZT country list |
| Connection timeout | Relay bind `connect_timeout_sec` (drop if both sides not attached) |
| Max concurrent sessions | `MaxSessions` ∩ `ConcurrentLimit` (1/2/3/5, default 3) |
| Access schedule | `Mon-Fri 09:00-18:00 UTC` (empty = always) |
| Guest user/password (never logged) | Worker `/etc/shadow` verify |
| Root login policy | `ConnectXRootLogin` (default allowed) |
| Bind source IP (optional) | OTP `SourceIP` must match connect IP |
| Shell not blocked | `SSHLoginBlocked` + ZT Shell Access |
| Idle logout (`connectx_idle_minutes`) | Relay `idle_seconds` + admin `IdleExpiresAt` |
| Command deny-list + category toggles / builtins / strict / files | Relay line filter (best-effort) |
| Command audit stream | Relay posts each Enter to Admin `connectx.command` events when enabled |
| Max file size + file ACLs | Instance File Explorer API (`MaxFileMB`, upload/download/paths) |

### Idle logout

Active ConnectX shells use a configurable **idle** window (**5 / 10 / 15 / 30 minutes**, default **15**). Set under ConnectX → Zero Trust → Session. Relay traffic extends the deadline; after the idle window with no client keystrokes the tunnel is closed. Pairing-key expiry never terminates an already-logged-in session.

### Security guarantees

| Guarantee | How |
|-----------|-----|
| Never log guest passwords or OTPs | OTP stored as keyed hash only; audit detail redacts `password`/`otp`/`token`/`secret`; issue audit omits CF key |
| Random, one-time relay session credentials | Relay `session_id` is CSPRNG; SSH password = that id; second client/agent attach rejected |
| Bind session to VPS, user, worker | Admin session + worker `connectx-attach` carry instance, guest username, worker id |
| Prevent simultaneous unauthorized reuse | Pairing burned on first pair; OTP challenge consumed; relay side attach is single-use |
| Tamper-evident audit logs | Access events carry `prev_hash` / `event_hash` hash chain |
| Rate limiting | Pair/issue/OTP buckets by IP, instance, account; escalating IP lockout |
| Secret / host-key rotation | `CLOFIX_CONNECTX_PEPPER` / OTP pepper; relay Ed25519 via `CLOFIX_RELAY_HOST_KEY` + rediscovery |
| Independent worker authentication | Worker ↔ Admin control plane is separate from pairing/OTP; worker never receives CF key or OTP |

### Emergency Kill Switch

Dashboard **Kill session** revokes the admin session **and** `POST`s relay `/v1/relay/sessions/{id}/close`, dropping client and worker sides immediately. Live `clofix` / worker PTY ends when the tunnel drops.

### Command Policy Engine (line deny-list)

Keystrokes go to the guest immediately (Tab completion works). **Enter is withheld** until policy check; denied commands are cleared (Ctrl-U) and never submitted — client sees `[connectx] command blocked by policy`.

#### Profiles (`deny_profile`)

| Profile | Behavior |
|---------|----------|
| `custom` (UI: **Managed deny list**) | Only instance `deny_extra` from UI (no in-code command table) |
| `strict` | [`defaults.json`](../connectx/policy/defaults.json) (+ optional extras); override path via `CLOFIX_DENY_DEFAULTS_FILE` |
| `off` | No line filtering |

**No deny commands are hardcoded in Go matching logic.** Defaults ship as data (`defaults.json`); operators add plain names in the UI (`passwd`, `reboot`, …).

Relay forwards keystrokes immediately (**Tab completion works**) but **withholds Enter**. Denied commands are cleared (Ctrl-U); client sees `[connectx] command blocked by policy`.

#### Deny list UI (add / edit / delete)

On ConnectX → **Deny list**:

| Action | How |
|--------|-----|
| **View** | Smart view — chips grouped by risk |
| **Add** | Type a **plain command** (e.g. `passwd`) → **Add** → **Save deny list** |
| **Edit** | Chip **Edit** → change text → **Update** → **Save deny list** |
| **Delete** | Chip **×** → **Save deny list** |
| **Reset defaults** | Reloads `defaults.json` plain commands (still need Save) |
| **Save policy** | Saves root login + deny profile + managed deny list |

Operators do **not** need regex: `passwd` is enough; the engine matches `passwd`, `sudo passwd`, etc. Regex remains optional for advanced cases. Defaults ship as data (`connectx/policy/defaults.json`), not an in-code command table.

Rules persist on the instance spec and are bound on connect via `/v1/relay/sessions/{id}/bind` (`idle_seconds` + deny profile).

Limits: editors/binary paste can bypass — not a substitute for LSM/seccomp.

### Session Recording

**Later** — not shipped in this MVP.

---

## 9. Multi-user / multi-server

Many users and many VPS/servers can use ConnectX at the same time on **one** muxed relay port. That is by design — no per-user or per-server SSH port is required.

| Layer | Isolation |
|-------|-----------|
| Pairing / OTP | Per ConnectX challenge (operator-gated) |
| Guest login | Per VPS `/etc/shadow` user; IP lockout per client IP |
| Relay | Each connect creates its own `session_id` |
| Transport | Each client/worker gets its own TCP + SSH session |
| Worker attach | Queued per instance; PTY bound to that guest only |

The `:8091` mux only classifies a connection as HTTP vs SSH. It does **not** share shell bytes across sessions.

**Scale notes**

- Normal multi-tenant / multi-user load shares one relay process safely.
- Very large concurrent session counts may need horizontal capacity (more relay capacity or separate relays).
- Separate regions/clusters: publish another discovery route → Admin/Relay endpoints (and host key) for that fleet.

---

## 10. APIs (summary)

### Admin (UI)

| Method | Path | Purpose |
|--------|------|---------|
| `POST` | `/api/instances/{id}/ssh-secure/pairing` | Issue pairing key |
| `GET` | `/api/instances/{id}/ssh-secure/pairing` | List keys |
| `GET` | `/api/instances/{id}/ssh-secure/pairing/{pid}` | Reveal full key |
| `DELETE` | `/api/instances/{id}/ssh-secure/pairing/{pid}` | Delete key |
| `POST` | `/api/instances/{id}/ssh-secure/otp` | Generate OTP for challenge |
| `POST` | `/api/instances/{id}/ssh-secure/sessions/{sid}/revoke` | Kill session (revoke + close relay) |
| `GET` | `/api/instances/{id}/connectx/policy` | `idle_minutes`, `max_sessions`, `bind_source_ip`, `root_login`, deny fields |
| `PUT` | `/api/instances/{id}/connectx/policy` | Save session/access/command Zero Trust fields |

### Client (ConnectX)

| Method | Path | Purpose |
|--------|------|---------|
| `GET` | Discovery `/v1/discover/{route}` | Signed Admin + Relay + SSH + host_key |
| `GET` | Discovery `/v1/trust-anchor` | Public key |
| `POST` | Admin `/v1/connectx/pair` | Submit pairing key |
| `POST` | Admin `/v1/connectx/otp` | Verify OTP → session |
| `POST` | Admin `/v1/connectx/connect` | Authorize + queue worker attach |
| `POST` | Relay `/v1/relay/sessions` | Create tunnel session |
| `GET` | Relay `/v1/relay/host-key` | Public host key / fingerprint |
| `POST` | Relay `/v1/relay/sessions/{id}/bind` | Idle TTL (`idle_seconds`) + deny-list policy |
| `POST` | Relay `/v1/relay/sessions/{id}/close` | Emergency kill |
| SSH | same Relay `:8091` | Client/agent data plane (muxed) |

---

## 11. Local lab (Mac)

Typical LaunchAgents:

| Label | Service | Default listen |
|-------|---------|----------------|
| `com.clofix.discovery` | `clofix-discovery` | `127.0.0.1:8092` |
| `com.clofix.relay` | `clofix-relay` | muxed `0.0.0.0:8091` |
| `com.clofix.agent` | `clofix-agent` | notify `127.0.0.1:8094` (lab only) |

Example relay LaunchAgent env:

```xml
<key>CLOFIX_RELAY_LISTEN</key><string>0.0.0.0:8091</string>
<key>CLOFIX_RELAY_SSH_ADVERTISE</key><string>127.0.0.1:8091</string>
```

Discovery should advertise:

```xml
<key>CLOFIX_RELAY_SSH</key><string>127.0.0.1:8091</string>
```

Trust pub often stored at `~/.clofix/discovery.pub.b64`.

```bash
clofix 'CF-…C9X1'
# then OTP from FileVPS ConnectX panel, then guest user/password
```

---

## 12. Environment variables

| Variable | Used by | Meaning |
|----------|---------|---------|
| `CLOFIX_DISCOVERY_URL` | client | Discovery base URL |
| `CLOFIX_DISCOVERY_PUBLIC_KEY` | client | Trust-anchor public key |
| `CLOFIX_CONNECTX_ADMIN_ROUTE` | discovery, admin | Canonical route (default `C9X1`) |
| `CLOFIX_ADMIN_URL` / `CLOFIX_RELAY_URL` | discovery | HTTP endpoints published for the route |
| `CLOFIX_RELAY_SSH` | discovery, client, admin | Muxed relay `host:port` (same as HTTP, default `:8091`) |
| `CLOFIX_RELAY_SSH_INTERNAL` | admin | Worker-facing mux address (Docker: `host.docker.internal:8091`) |
| `CLOFIX_RELAY_HOST_KEY` | relay | Path to Ed25519 host private key |
| `CLOFIX_RELAY_HOST_KEY_PUB` / `CLOFIX_RELAY_HOST_KEY` | discovery / admin | Wire-base64 public key (else fetch `/v1/relay/host-key`) |
| `CLOFIX_DISCOVERY_PRIVATE_KEY` | discovery | Signing key (base64) |
| `CLOFIX_CONNECTX_PEPPER` | admin | HMAC pepper for pairing tokens |
| `CLOFIX_AGENT_NOTIFY_URL` | client | Optional lab agent notify (default lab port `:8094`) |
| `CLOFIX_SSH_GATEWAY` | worker/guest | `0` = no guest SSH gateway |
| `CLOFIX_RELAY_CONTROL_TOKEN` | relay, admin | Shared secret for bind/close + command-audit (`X-Clofix-Relay-Token`) |
| `CLOFIX_ADMIN_URL_INTERNAL` | admin | Base URL the **relay** uses to POST `/v1/connectx/command-audit` (host-reachable) |
| `CLOFIX_DENY_DEFAULTS_FILE` | policy | Optional JSON array file replacing packaged `defaults.json` |

---

## 13. Source map

| Area | Path |
|------|------|
| Pairing crypto / format | `connectx/pairing/` |
| Discovery | `connectx/discovery/`, `connectx/cmd/clofix-discovery/` |
| SSH transport helpers | `connectx/sshtunnel/` |
| Command deny-list | `connectx/policy/` |
| Client | `connectx/cmd/clofix/` |
| Relay (mux + bind/close + filter) | `connectx/relay/`, `connectx/cmd/clofix-relay/` |
| Lab agent | `connectx/cmd/clofix-agent/` |
| Admin ConnectX HTTP | `admin/internal/server/connectx.go`, `connectx_policy.go` |
| Admin pairing store | `admin/internal/connectx/` |
| Secure session / idle / kill | `admin/internal/sshsecure/` |
| UI (Zero Trust + deny list CRUD) | `admin/web/admin-ui/assets/ssh-secure.js`, `pages/details.html` (`#detail-ssh-secure`) |
| Worker attach (PTY in VPS cgroup) | `worker/internal/engine/lifecycle/connectx.go` |
| Browser Files panel | `admin/web/admin-ui/assets/vps-files.js`, `pages/details.html` |
| Spec fields | `connectx_idle_minutes`, `connectx_max_sessions`, `connectx_bind_source_ip`, `connectx_root_login`, deny fields on `InstanceSpec` |
