# CloFix StateGuard

Host-enforced trusted VPS state. Privileged capture, verify, heal, and activate run on the **worker host** or **controller** — never trusted from inside the guest.

## Architecture

| Layer | Role |
|---|---|
| Dashboard / API | Commit, push, sign, activate, settings, audit |
| Controller Postgres | Settings, commits, artifacts, deployments, verifications, signing key **public** meta |
| Objectstore | One object per commit: `stateguard/{tenant}/{vps}/{commitID}__{message-slug}.json` (recoverable snapshot) |
| Worker | Overlay upper inventory, bare git under `instances/<id>/stateguard/`, activate/verify/heal |
| Guest `clofix stateguard` | Read-only / host-proxied only |

## Lifecycle

`UNINITIALIZED` → `READY` → capture → `COMMITTING` → `PENDING_APPROVAL` → push/sign → `ACTIVATING` → `PROTECTED` → periodic verify → `DRIFT_DETECTED` → heal/rollback.

## API (controller)

- `GET /api/instances/{id}/stateguard` — status overview (+ license GB cap when licensed)
- `GET …/diff` · `GET …/history` · `GET …/audit`
- `POST …/init` · `…/capture` · `…/commit` · `…/push` · `…/activate`
- `POST …/verify` · `…/heal` · `…/rollback` · `…/quarantine`
- `PUT …/settings` — `enabled`, `mode` (`monitor` \| `auto-heal` \| `strict`), `interval_seconds`

Commit/push require an active Secure SSH session when Secure SSH is enabled on the VPS. Strict mode requires Protection Mode ON.

## CLI

```bash
# Worker host
clofix-worker stateguard init|status|diff|capture|activate|verify|heal <instance-id> [commit-id]

# Inside VPS (auto-installed Host API on create/start → http://10.231.0.1:7591)
clofix stateguard status|init|diff|capture|verify|request-commit
# heal / activate / push / commit remain dashboard/host-only (Ed25519 signing)
# Guest ops report via worker heartbeat → Dashboard Details → StateGuard
```

## Billing & license

- Plan entitlement: `max_stateguard_storage_gb` (0 = excluded, unset = unlimited until set).
- Billing resource: `stateguard_storage` (GB-month) on live inventory.
- Push fails closed when projected CAS usage exceeds the license GiB cap.

## Scheduler

`RunStateGuardScheduler` ticks every 60s and queues `stateguard-verify` for enabled VPS past `next_verify_at` (default interval 3600s). Auto-heal / strict modes queue heal on drift.

## Security notes

- Ed25519 private keys live under `$CLOFIX_DATA_DIR/stateguard-keys/` (mode 0700); DB stores public key + kid only.
- Commit rejects obvious plaintext secret paths (`.pem`, `id_rsa`, `.env`, `shadow`, …).
- Quarantine revokes active Secure SSH sessions.
- Guest cannot disable or heal StateGuard.
