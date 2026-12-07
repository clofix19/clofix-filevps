# Optimization Modes (V2)

| Mode | Interval default | Reclaim aggressiveness | Notes |
|------|------------------|------------------------|-------|
| balanced | 60s | ~½ MaxReclaimMB | Default |
| aggressive | 30s | MaxReclaimMB | |
| max_density | 10s | 2× MaxReclaimMB | Higher reclaim; still seat-safe |
| custom | IntervalSec override (else 60s) | Admin MaxReclaimMB + Advanced knobs | No silent entitlement cuts |

Workload profiles (`general`, `web`, `database`, `memory_intensive`, `cpu_intensive`, `low_latency`, `max_density`) only scale reclaim batch / pressure sensitivity — they never edit customer app config.
