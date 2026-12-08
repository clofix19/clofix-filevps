# CloFix ConnectX

CISP pairing, discovery, relay, worker attach, and `clofix` client for FileVPS ConnectX OTP approval.

**Docs:** [docs/CONNECTX.md](docs/CONNECTX.md) · repo [docs/connectx.md](../docs/connectx.md)

## Build

```bash
go build -trimpath -ldflags='-s -w' -o bin/clofix ./cmd/clofix
go build -trimpath -ldflags='-s -w' -o bin/clofix-discovery ./cmd/clofix-discovery
go build -trimpath -ldflags='-s -w' -o bin/clofix-relay ./cmd/clofix-relay
go build -trimpath -ldflags='-s -w' -o bin/clofix-agent ./cmd/clofix-agent
```

## Packages

- `pairing` — opaque `CF-<TOKEN>C9X1` encode/decode/hash (**one-time**, **5m** unused TTL; legacy forms still accepted)
- `otp` — 8-digit / 5m / 5-attempt helpers (never logged)
- `discovery` — signed Admin endpoint responses
- `identity` — agent CF-ID + Ed25519
- `relay` — muxed hub + **15m idle** logout + deny-list filter
- `policy` — command deny-list from `defaults.json` (no in-code command table)

Session after login: pairing expiry does not kill the shell; **15 minutes idle** closes the tunnel.
