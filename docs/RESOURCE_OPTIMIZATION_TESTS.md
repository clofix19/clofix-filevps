# Resource Optimization Tests

## Unit

```bash
cd worker && go test ./internal/vresource/ ./pkg/vresource/
```

Covers: mode intervals, skip-when-free, reclaim history counters, config normalize.

## Integration (Linux worker)

1. Enable `CLOFIX_VRE_ENABLED=true`, mode `aggressive`.
2. Create idle VPS guests; confirm `memory.current` << `memory.max`.
3. Raise PSI artificially (stress) and confirm bounded reclaim events in history.
4. Disable optimization for one VPS id; confirm it is skipped.
5. Pause engine; confirm no new reclaim events.
6. Optimize Now while paused → rejected or no-op per API.
7. With ZRAM present: confirm mm_stat deltas and effective savings > 0 for compressible workloads.

## Application stability

Compare latency/error rates for nginx/php/mysql/redis with optimization on vs off under the same density.
