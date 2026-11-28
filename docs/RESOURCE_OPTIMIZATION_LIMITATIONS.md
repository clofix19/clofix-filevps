# Resource Optimization Limitations

- Shared-kernel FileVPS: no hardware isolation; optimizer cannot invent free RAM or CPU.
- `memory.reclaim` and `cpu.max.burst` require capable kernels; probes skip unsupported knobs.
- Docker Desktop / linuxkit often lack the `zram` module — ZRAM optimization is config-only until a real Linux worker.
- Compression ratios are measured, never hardcoded; incompressible workloads save little.
- OOM and CPU contention cannot be guaranteed away under pathological simultaneous working sets.
- Guest `/proc/meminfo` / `/proc/cpuinfo` visibility remains bind-mount based; totals are not silently reduced by optimization.
- Optimize Now still respects safety gates and may skip.
