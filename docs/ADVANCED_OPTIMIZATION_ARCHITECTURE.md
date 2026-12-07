# Advanced Optimization V2 Architecture

Single optimizer loop — no second engine.

```
Admin UI → /api/vre/optimization* → Heartbeat.VRE config
  → vresource.Engine → Optimizer.maybeTick → runCycle (13 steps)
       → advanced.Controller (caps 1–40, capability-gated)
       → reclaim / cpuObserve / ZRAM stats
```

## 13-step controller

1. Capability filter / refresh  
2. Collect PSI, ZRAM, RSS, seats  
3. Analyze (advanced phase)  
4. Expect benefit / refault gate  
5. Budget (+ adaptive batch scale)  
6. Select hotspot candidates  
7. Execute reclaim (sem + timeout)  
8. Measure (CPU observe)  
9. Validate  
10. Backoff on failure / thrash / refault  
11. Reuse fingerprint (idempotent)  
12. History  
13. Telemetry (efficiency score + capability reports)

## Safety invariants

- Preserve configured vRAM/vCPU seats and guest visibility totals.
- ZRAM never counted as RAM; no unsafe active-device reset.
- KSM never enables unrestricted cross-tenant merge by default.
- Host-wide actions require explicit admin flags.
