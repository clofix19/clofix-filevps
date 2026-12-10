# FileVPS Guest Runtime

What every FileVPS guest gets automatically at create and on every start: the
init process, service tooling, Library app activation, performance tuning and
how CPU/RAM are presented. None of this needs action from the client.

## Boot and PID 1

`fx-init` (worker) builds the guest root, then execs the guest init:

```
PID 1  /dev/.clofix-init -g --      (static tini, ~0.5 MB RSS)
  └─ /bin/sh -c "<boot script>"  →  exec /bin/sleep infinity
```

- **Zombie reaper.** A shell or `sleep infinity` as PID 1 never reaps orphaned
  processes, so daemons that fork (Apache, MariaDB, `service` scripts) leave
  `<defunct>` entries behind. The worker copies `tini-static` into the guest's
  private `/dev` tmpfs (nothing is written to the user's root filesystem) and
  runs the init under it. `-g` forwards stop signals to the whole process group.
- Guests whose init is already an init system (`/sbin/init`, `systemd`,
  `tini`, `dumb-init`, `s6-svscan`, `runit`) are not wrapped.
- If the worker host has no `tini-static` (`/usr/bin/tini-static` or
  `/usr/local/lib/clofix/tini-static`), the guest boots without a reaper.
  Worker hosts must install the `tini` package; the dev image includes it.
- The boot script creates `/run/lock`, `/run/mysqld`, `/run/redis`, etc. (`/run`
  starts empty), then starts installed SysV services in a double-forked
  background subshell so it is reparented to the reaper. Output goes to
  `/tmp/clofix-boot-services.log`.
- Older VPSs with the previous default init are upgraded on their next start.

## `service` and `systemctl`

Every VPS has both tools. Builtin images (Ubuntu 22.04/24.04, CloFix Linux) ship
`systemd` and `sysvinit-utils`. For other rootfs images the worker installs the
missing package into the guest root on start (`ensureServiceToolsOnRoot`).
Services are driven through SysV `service`; PID 1 is not systemd, so units
without an init script are not started at boot.

## Library VPS software: installed means running

After the packages of a Library item install, the worker runs an activation
script (`worker/internal/engine/lifecycle/service_activate.go`) before marking
the install `INSTALLED`:

| Step | Details |
|---|---|
| Runtime dirs | `/run/lock` (mode 1777), `/run/mysqld`, ... |
| Apache modules | `rewrite`, `headers`, `alias`, installed `php*` |
| WordPress | Alias `/wordpress` (`wordpress-clofix.conf`), creates DB + user, writes `/etc/wordpress/config-default.php` with random password and salts. Credentials: `/root/clofix-wordpress-db.txt` (mode 600). |
| Redis | `daemonize yes` |
| Start | Dependent units (e.g. WordPress → `mariadb`, `apache2`), PHP-FPM; reload if already running |
| Reload | `apache2ctl graceful` / `nginx` reload — never `restart`, which can hang in these guests |

WordPress is reachable at `http://<vps-http>/wordpress/` right after install.

The VPS **Services** tab hides helpers that are not meant to run as daemons
(`rsync`, `apache-htcacheclean`, ...), so they no longer show as
"Enabled · not running".

## Automatic performance tuning

### Application auto-tune (on Library install)

Sized from the guest RAM (`/proc/meminfo`) and vCPU (`nproc`). Distro defaults
target dedicated servers; on a 512 MB VPS they alone exceed half of RAM.

| Component | Rule | 512 MB / 1 vCPU | Default |
|---|---|---|---|
| Apache prefork `MaxRequestWorkers` | `(RAM−160)/35`, min 4, max `vCPU×16`, ≤150 | 10 | 150 |
| Apache spare/start servers | workers / 4 | 2 | 5 |
| Apache `KeepAliveTimeout` / `Timeout` | fixed | 2 s / 60 s | 5 s / 300 s |
| MariaDB/MySQL `innodb_buffer_pool_size` | RAM/16 (≤2 GB), else RAM/4; min 16 MB | 32 MB | 128 MB |
| `key_buffer_size` | fixed | 8 MB | 128 MB |
| `max_connections` | 40 (≤1 GB), else 151 | 40 | 151 |
| `performance_schema` | off | off | — |
| PHP opcache memory | 48 MB (≤1 GB), else 128 MB | 48 MB | 128 MB |
| opcache files / revalidate | 4000 / 60 s | | 10000 / 2 s |

Files written: `/etc/apache2/conf-available/clofix-mpm-tune.conf`,
`/etc/mysql/{mariadb,mysql}.conf.d/99-clofix-tune.cnf`,
`/etc/php/*/{apache2,fpm,cli}/conf.d/99-clofix-tune.ini`. Dynamic MariaDB
variables are applied live (`SET GLOBAL`), so no DB restart is needed. Edit or
delete these files to override.

Measured on a 512 MB / 1 vCPU WordPress VPS (ApacheBench, homepage):

| | Before | After |
|---|---|---|
| 50 concurrent | stalled (swap storm, 144 s requests) | 0 failed |
| Idle process memory (anon) | 126 MB | 86 MB |
| Idle cgroup total | 280 MB | ~174 MB |
| opcache | — | 30 MB used of 48 MB, 99.8% hit |

### Kernel network tuning (every start)

Applied by `fx-init` inside each VPS's own network namespace
(`worker/internal/engine/namespaces/sysctl.go`). Host-wide settings (`vm.*`,
`net.core.netdev_*`, `fs.*`) are never changed, so one VPS cannot affect others.

| Sysctl | Value |
|---|---|
| `net.core.somaxconn`, `net.ipv4.tcp_max_syn_backlog` | 65535 |
| `net.ipv4.ip_local_port_range` | `10240 65535` (keeps low service ports free) |
| `tcp_tw_reuse` / `tcp_fin_timeout` / `tcp_max_tw_buckets` | 1 / 15 / 262144 |
| `tcp_keepalive_time` / `_intvl` / `_probes` | 300 / 30 / 5 |
| `tcp_fastopen` | 3 (client + server) |
| `tcp_slow_start_after_idle` | 0 |
| `tcp_mtu_probing` / `tcp_notsent_lowat` / `tcp_syncookies` | 1 / 16384 / 1 |
| `tcp_rmem` / `tcp_wmem` | `4096 131072 16777216` / `4096 65536 16777216` |
| `tcp_congestion_control` | `bbr` when the host kernel has it (worker runs `modprobe tcp_bbr`), else kernel default |

Writes are best effort: a knob missing on an older kernel is skipped. In
user-namespace mode the same values are set after `unshare --net`. The guest
root can still change its own netns values.

## CPU and RAM the guest sees

The guest sees exactly its plan, never host totals.
See [VRESOURCE_GUEST_VISIBILITY.md](VRESOURCE_GUEST_VISIBILITY.md).

- **CPU:** each VPS cgroup gets a `cpuset.cpus` of `ceil(vCPU)` host CPUs
  (start CPU derived from the VPS id to spread load), plus `cpu.max` quota.
  `nproc`, `sched_getaffinity`, `/proc/cpuinfo`, `lscpu` all report the plan.
- **RAM:** `/proc/meminfo` shows the plan's total with live used/free/cache.
- **Dashboard RAM** shows *used* like `free`: cgroup usage minus page cache
  (cache is dropped by the kernel before the limit is hit). Limits and OOM
  behaviour are unchanged.
- **Terminal sessions** (ConnectX browser terminal, `fx exec`, service
  actions) run inside the VPS cgroup, so they count against its RAM/CPU limits
  and see the same CPU count.

## Source map

| Area | Path |
|---|---|
| Default init, upgrade rule | `worker/internal/engine/lifecycle/lifecycle.go` (`defaultGuestInit`, `guestInitNeedsUpgrade`) |
| Reaper install / wrap | `worker/internal/engine/namespaces/init.go` (`installGuestReaper`, `wrapWithReaper`) |
| Netns sysctls | `worker/internal/engine/namespaces/sysctl.go` |
| App activation + auto-tune | `worker/internal/engine/lifecycle/service_activate.go` |
| cpuset | `worker/internal/engine/cgroups/cgroups.go`, `lifecycle/disk.go` (`guestCPUSet`) |
| ProcFS views | `worker/internal/vresource/guestvis.go` |
