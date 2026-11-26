# StateGuard security & performance notes

## Threat model (summary)

| Threat | Control |
|---|---|
| Guest disables protection | Guest CLI returns UNSUPPORTED; host enforces |
| Plaintext secrets in commit | Path heuristics reject known secret files |
| Unsigned activate | Activate requires signed (or pushed) commit |
| Cross-tenant CAS collide | Artifact unique on `(account_id, content_hash)` |
| Over-quota growth | Push gated by `max_stateguard_storage_gb` |
| Compromised VPS | Quarantine + Secure SSH revoke + forensic copies under `stateguard/forensics/` |
| Key theft from DB | Only public keys in Postgres; private keys on controller filesystem |

## Test matrix covered in unit tests

- Init / status / diff before init
- Secret path rejection
- Commit → push/sign → activate → verify drift → heal → rollback
- Quarantine lifecycle

## Performance posture

- Incremental: verify walks overlay upper vs trusted hash map (exclusions skip logs/tmp/DB dirs)
- CAS dedupe per account content hash
- Scheduler: at most 25 due verifies per tick; interval default 3600s
- Shared base OS layers are not uploaded as StateGuard artifacts in Phase 2–6 (manifest/metadata CAS only); full upper tarball packaging remains a future optimization
