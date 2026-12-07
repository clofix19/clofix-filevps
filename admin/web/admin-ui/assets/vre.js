(() => {
  if (typeof page === 'undefined' || page !== 'vre') return;
  const msg = document.getElementById('vre-page-message');
  const setMsg = (t, tone) => { if (!msg) return; msg.textContent = t || ''; msg.dataset.tone = tone || ''; };
  const ALGOS = ['lz4', 'zstd', 'lzo', 'lzo-rle'];
  const HIST_KEY = 'cf_vre_usage_hist_v1';
  let pollTimer = null;

  function fmtBytes(n) {
    n = Number(n) || 0;
    if (n >= 1 << 30) return (n / (1 << 30)).toFixed(2) + ' GiB';
    if (n >= 1 << 20) return (n / (1 << 20)).toFixed(1) + ' MiB';
    if (n >= 1 << 10) return (n / (1 << 10)).toFixed(0) + ' KiB';
    return n + ' B';
  }
  function pct(used, total) {
    const t = Number(total) || 0, u = Math.max(0, Number(used) || 0);
    return t > 0 ? Math.max(0, Math.min(100, (u / t) * 100)) : 0;
  }
  function level(p) { return p >= 90 ? 'level-bad' : p >= 70 ? 'level-warn' : 'level-good'; }

  function setVal(id, value) {
    const el = document.getElementById(id);
    if (!el) return;
    if (el.type === 'checkbox') el.checked = !!value;
    else el.value = value == null ? '' : String(value);
  }
  function setAlgo(value) {
    const el = document.getElementById('vre-zram-algo');
    if (!el) return;
    const v = String(value || 'lz4').toLowerCase();
    el.value = ALGOS.includes(v) ? v : 'lz4';
  }
  function optBadge(on, label, stateText) {
    const text = stateText || (on ? 'on' : 'off');
    const ok = !!on;
    return `<span style="display:inline-block;margin:0 .5rem .35rem 0;padding:.2rem .55rem;border-radius:999px;border:1px solid ${ok ? 'var(--ok,#2a7)' : 'var(--border,#8884)'};opacity:${ok ? 1 : .55}">${label}: ${text}</span>`;
  }

  function setMeter(barId, p) {
    const bar = document.getElementById(barId);
    if (!bar) return;
    bar.style.width = p.toFixed(1) + '%';
    bar.className = 'meter-fill ' + level(p);
  }

  function svgEl(name, attrs) {
    const n = document.createElementNS('http://www.w3.org/2000/svg', name);
    Object.entries(attrs || {}).forEach(([k, v]) => n.setAttribute(k, String(v)));
    return n;
  }

  function drawDonut(svgId, p, color, size) {
    const svg = document.getElementById(svgId);
    if (!svg) return;
    svg.replaceChildren();
    const S = size || 72;
    const cx = S / 2, cy = S / 2;
    const r = S >= 110 ? 44 : 26;
    const sw = S >= 110 ? 12 : 8;
    const c = 2 * Math.PI * r, val = Math.max(0, Math.min(100, p));
    svg.setAttribute('viewBox', `0 0 ${S} ${S}`);
    svg.append(svgEl('circle', { cx, cy, r, fill: 'none', stroke: '#263443', 'stroke-width': sw }));
    const arc = svgEl('circle', {
      cx, cy, r, fill: 'none', stroke: color || '#30c7b7', 'stroke-width': sw,
      'stroke-linecap': 'round',
      'stroke-dasharray': `${(val / 100) * c} ${c}`,
      transform: `rotate(-90 ${cx} ${cy})`
    });
    svg.append(arc);
    const t = svgEl('text', { x: cx, y: cy + (S >= 110 ? 6 : 4), 'text-anchor': 'middle', fill: 'currentColor', 'font-size': S >= 110 ? 20 : 12, 'font-weight': 700 });
    t.textContent = val.toFixed(0) + '%';
    svg.append(t);
  }

  function loadHist() {
    try {
      const raw = JSON.parse(localStorage.getItem(HIST_KEY) || '[]');
      return Array.isArray(raw) ? raw.filter(p => p && Number(p.at)) : [];
    } catch (_) { return []; }
  }
  function saveHist(list) {
    try { localStorage.setItem(HIST_KEY, JSON.stringify(list.slice(-120))); } catch (_) {}
  }
  function pushSample(sample) {
    const list = loadHist();
    const last = list[list.length - 1];
    if (last && sample.at - last.at < 4000) {
      list[list.length - 1] = sample;
    } else list.push(sample);
    saveHist(list);
    return list;
  }

  function drawSpark(svgId, history, series, height) {
    const svg = document.getElementById(svgId);
    if (!svg) return;
    svg.replaceChildren();
    const W = 640, H = height || 160, pad = 18, plotW = W - pad * 2, plotH = H - pad * 2;
    svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
    svg.append(svgEl('rect', { x: pad, y: pad, width: plotW, height: plotH, rx: 8, fill: '#0d1a28', stroke: '#273646' }));
    if (!history.length) {
      const t = svgEl('text', { x: W / 2, y: H / 2, 'text-anchor': 'middle', fill: '#91a2b5', 'font-size': 12 });
      t.textContent = 'Collecting samples…';
      svg.append(t);
      return;
    }
    const vals = history.flatMap(p => series.map(s => Number(p[s.key]) || 0));
    const maxV = Math.max(1, ...vals) * 1.15;
    const x = i => pad + (history.length <= 1 ? plotW / 2 : (i / (history.length - 1)) * plotW);
    const y = v => pad + plotH - (Math.max(0, v) / maxV) * plotH;
    series.forEach(s => {
      let d = '';
      history.forEach((p, i) => {
        const px = x(i), py = y(Number(p[s.key]) || 0);
        d += (i ? ' L' : 'M') + px.toFixed(1) + ',' + py.toFixed(1);
      });
      svg.append(svgEl('path', { d, fill: 'none', stroke: s.color, 'stroke-width': 2.4, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }));
      if (s.area) {
        const lastX = x(history.length - 1), firstX = x(0);
        svg.append(svgEl('path', {
          d: d + ` L${lastX.toFixed(1)},${(pad + plotH).toFixed(1)} L${firstX.toFixed(1)},${(pad + plotH).toFixed(1)} Z`,
          fill: s.color, opacity: '.18', stroke: 'none'
        }));
      }
    });
  }

  function fillWorkerTable(tableId, workers, cols) {
    const tw = document.getElementById(tableId);
    if (!tw) return;
    tw.innerHTML = `<thead><tr>${cols.map(c => `<th>${c.label}</th>`).join('')}</tr></thead><tbody></tbody>`;
    const tb = tw.querySelector('tbody');
    (workers || []).forEach(w => {
      const tr = document.createElement('tr');
      tr.innerHTML = cols.map(c => `<td>${c.cell(w)}</td>`).join('');
      tb.appendChild(tr);
    });
  }

  function fillForm(cfg) {
    cfg = cfg || {};
    const vram = cfg.vram_pool || {};
    const vcpu = cfg.vcpu_pool || {};
    const zram = cfg.zram || {};
    setVal('vre-vram-factor', vram.factor != null ? vram.factor : 1.5);
    setVal('vre-vcpu-factor', vcpu.factor != null ? vcpu.factor : 2);
    setVal('vre-host-reserve', cfg.host_reserve_mb != null ? cfg.host_reserve_mb : 512);
    setVal('vre-max-psi', cfg.max_psi_mem != null ? cfg.max_psi_mem : 25);
    setVal('vre-opt-interval', cfg.optimize_interval_sec != null ? cfg.optimize_interval_sec : 30);
    setVal('vre-zram-enabled', !!zram.enabled);
    setVal('vre-optimize-ram', cfg.optimize_ram !== false);
    setVal('vre-optimize-cpu', cfg.optimize_cpu !== false);
    setVal('vre-zram-size', zram.size_mb != null ? zram.size_mb : 0);
    setVal('vre-zram-mem-limit', zram.mem_limit_mb != null ? zram.mem_limit_mb : 0);
    setAlgo(zram.algorithm || 'lz4');
    setVal('vre-keep-seat', cfg.keep_seat_when_stopped !== false);
    const opt = cfg.optimization || {};
    setVal('vre-opt-enabled', opt.enabled == null ? true : !!opt.enabled);
    setVal('vre-opt-mode', opt.mode || 'balanced');
    setVal('vre-opt-interval-custom', opt.interval_sec != null ? opt.interval_sec : 0);
    setVal('vre-opt-max-reclaim', opt.max_reclaim_mb != null ? opt.max_reclaim_mb : 128);
    setVal('vre-opt-host-free-skip', opt.host_free_skip_mb != null ? opt.host_free_skip_mb : 1024);
    setVal('vre-opt-psi-mem', opt.max_psi_mem != null ? opt.max_psi_mem : 25);
    setVal('vre-opt-psi-cpu', opt.max_psi_cpu != null ? opt.max_psi_cpu : 40);
    const adv = opt.advanced || {};
    setVal('vre-adv-enabled', adv.enabled !== false);
    setVal('vre-adv-workload', adv.workload_profile || 'general');
    setVal('vre-adv-min-benefit', adv.min_benefit_mb != null ? adv.min_benefit_mb : 16);
    setVal('vre-adv-max-scan', adv.max_scan_pages != null ? adv.max_scan_pages : 1024);
    setVal('vre-adv-allow-host', !!adv.allow_host_wide_changes);
    setVal('vre-adv-allow-ksm', !!adv.allow_ksm);
    setVal('vre-adv-allow-damon', !!adv.allow_damon_reclaim);
    setVal('vre-adv-allow-compact', !!adv.allow_compaction);
    setVal('vre-adv-allow-zram-recomp', !!adv.allow_zram_recompress);
    const live = document.getElementById('vre-active-factors');
    if (live) {
      live.textContent = `Active pools: vRAM ${Number(vram.factor || 0).toFixed(1)}× · vCPU ${Number(vcpu.factor || 0).toFixed(1)}×` +
        (zram.enabled ? ` · ZRAM ${zram.size_mb || 0} MiB (${String(zram.algorithm || 'lz4').toUpperCase()})` : ' · ZRAM off');
    }
  }

  function renderOptimization(data, cfg) {
    const t = data.totals || {};
    const o = data.optimization || {};
    const mode = o.mode || cfg?.optimization?.mode || 'balanced';
    setText('vre-opt-status', o.status || (o.paused ? 'paused' : (o.enabled === false ? 'disabled' : 'idle')));
    setText('vre-opt-mode-label', `mode ${mode} · interval ${o.interval_sec || '-'}s`);
    setText('vre-opt-phys-ram', `${fmtBytes(t.ram_used)} / ${fmtBytes(t.ram_total)}`);
    setText('vre-opt-vram-cap', `configured vRAM ${fmtBytes(t.virtual_ram)} · actual seats ${fmtBytes(t.alloc_ram)}`);
    setText('vre-opt-reclaimed', fmtBytes(o.reclaimed_bytes || 0));
    const reclaimable = Math.max(0, (Number(t.virtual_ram) || 0) - (Number(t.ram_used) || 0));
    setText('vre-opt-reclaimable', `logical headroom ~ ${fmtBytes(reclaimable)}`);
    setText('vre-opt-zram-saved', fmtBytes(o.zram_saved || 0));
    const zo = Number(t.zram_original) || 0, zm = Number(t.zram_used) || 0;
    setText('vre-opt-zram-ratio', zo > 0 ? `orig ${fmtBytes(zo)} · phys ${fmtBytes(zm)} · device ${fmtBytes(t.zram_logical)}` : 'no compressed pages yet');
    const busy = Number(t.cpu_busy) || ((Number(t.cpu_util) || 0) * (Number(t.cpu_cores) || 0));
    setText('vre-opt-cpu', `${((Number(t.cpu_util) || 0) * 100).toFixed(1)}% util · ${busy.toFixed(1)} / ${Number(t.cpu_cores || 0).toFixed(1)} busy cores`);
    setText('vre-opt-cpu-sub', `vCPU seats ${Number(t.alloc_cpu || 0).toFixed(1)} / ${Number(t.virtual_cpu || 0).toFixed(1)}`);
    setText('vre-opt-ops', `${o.success || 0} / ${o.failed || 0} / ${o.skipped || 0}`);
    setText('vre-opt-ops-sub', 'successful · failed · skipped');
    const last = o.last_opt_unix ? new Date(o.last_opt_unix * 1000).toISOString() : 'never';
    setText('vre-opt-last', last);
    const interval = Number(o.interval_sec) || 60;
    setText('vre-opt-next', o.last_opt_unix ? `next ~ ${new Date((o.last_opt_unix + interval) * 1000).toISOString()}` : 'waiting for first cycle');
    setText('vre-opt-overhead', `${Number(o.overhead_ms || 0).toFixed(1)} ms`);
    setText('vre-opt-rss', `engine RSS ${fmtBytes(o.engine_rss || 0)}`);
    renderAdvanced(data, cfg);

    const ot = document.getElementById('vre-opt-vps-table');
    if (ot) {
      ot.innerHTML = '<thead><tr><th>VPS</th><th>Worker</th><th>State</th><th>vRAM</th><th>vCPU</th><th>Opt</th></tr></thead><tbody></tbody>';
    }
  }

  function renderAdvanced(data, cfg) {
    const o = data.optimization || {};
    const adv = o.advanced || cfg?.optimization?.advanced || {};
    setText('vre-adv-efficiency', Number(o.efficiency_score || 0).toFixed(1));
    setText('vre-adv-efficiency-method', '50 + 0.5×saved_MiB − overhead_ms/10 (measured)');
    setText('vre-adv-caps-count', `${o.adv_supported || 0} · ${o.adv_enabled_caps || 0} · ${o.adv_unsupported || 0}`);
    setText('vre-adv-ram-saved', fmtBytes(o.adv_ram_saved || 0));
    setText('vre-adv-workload-label', adv.workload_profile || 'general');
  }

  async function loadAdvancedCaps() {
    const tbl = document.getElementById('vre-adv-caps-table');
    if (!tbl) return;
    try {
      const data = await api('GET', '/api/vre/optimization/capabilities');
      const caps = data.capabilities || [];
      const workers = data.workers || [];
      let html = '<thead><tr><th>ID</th><th>Configured</th><th>Worker probe</th><th>Notes</th></tr></thead><tbody>';
      const wHint = workers.length
        ? `workers: ${workers.map(w => `${w.worker_id} eff=${Number(w.efficiency_score||0).toFixed(0)} supp=${w.supported} unsup=${w.unsupported}`).join('; ')}`
        : 'no active VRE workers yet — probe status appears after heartbeat';
      for (const c of caps) {
        const disabled = c.status === 'UNSUPPORTED' ? 'disabled' : '';
        html += `<tr><td><code>${c.id}</code></td><td>${c.status || '-'}</td><td>${disabled ? 'probe on worker' : 'see worker'}</td><td>${c.failure_reason || ''}</td></tr>`;
      }
      html += `</tbody><tfoot><tr><td colspan="4" class="muted">${wHint}<br>${data.efficiency_method || ''}</td></tr></tfoot>`;
      tbl.innerHTML = html;
    } catch (e) {
      tbl.innerHTML = `<tbody><tr><td class="muted">${e.message || e}</td></tr></tbody>`;
    }
  }

  function zramLabel(w, cfg) {
    const active = !!(w && w.zram_active);
    const logical = Number(w?.zram_logical) || 0;
    const enabled = !!(cfg?.zram?.enabled);
    if (active && logical) {
      return `${fmtBytes(w.zram_used || w.zram_compressed || 0)} / ${fmtBytes(logical)}`;
    }
    if (enabled) return 'unavailable';
    return 'off';
  }

  function renderMetrics(totals, cfg) {
    const t = totals || {};
    const ramTotal = Number(t.ram_total) || 0;
    const ramUsed = Number(t.ram_used) || 0;
    const vpsActual = Number(t.vps_actual_ram) || 0;
    const cpuCores = Number(t.cpu_cores) || 0;
    const cpuBusy = Number(t.cpu_busy) || ((Number(t.cpu_util) || 0) * cpuCores);
    const cpuUtil = (Number(t.cpu_util) || 0) * 100;
    const vramTotal = Number(t.virtual_ram) || 0;
    const vramUsed = Number(t.alloc_ram) || 0;
    const vcpuTotal = Number(t.virtual_cpu) || 0;
    const vcpuUsed = Number(t.alloc_cpu) || 0;
    const zramActiveLogical = Number(t.zram_logical) || 0;
    const zramConfigured = (cfg?.zram?.enabled ? Number(cfg.zram.size_mb) || 0 : 0) << 20;
    const zramLogical = zramActiveLogical || (cfg?.zram?.enabled ? zramConfigured : 0);
    const zramOrig = Number(t.zram_original) || 0;
    const zramComp = Number(t.zram_compressed) || 0;
    const zramUsed = Number(t.zram_used) || zramComp;

    const ramP = pct(ramUsed, ramTotal);
    const cpuP = Math.min(100, cpuUtil);
    const vramP = pct(vramUsed, vramTotal);
    const vcpuP = pct(vcpuUsed, vcpuTotal);
    const zramP = zramActiveLogical ? pct(zramUsed || zramOrig, zramActiveLogical) : 0;

    const ramEl = document.getElementById('vre-num-ram');
    if (ramEl) ramEl.innerHTML = `${fmtBytes(ramUsed)} <span class="muted" style="font-size:.85rem;font-weight:500">/ ${fmtBytes(ramTotal)}</span><div class="muted" style="font-size:.8rem;font-weight:500">${ramP.toFixed(0)}% host · VPS cgroup ${fmtBytes(vpsActual)} · avail ${fmtBytes(t.mem_available || 0)}</div>`;
    const cpuEl = document.getElementById('vre-num-cpu');
    if (cpuEl) cpuEl.innerHTML = `${cpuBusy.toFixed(1)} <span class="muted" style="font-size:.85rem;font-weight:500">/ ${cpuCores.toFixed(1)} busy cores</span><div class="muted" style="font-size:.8rem;font-weight:500">${cpuUtil.toFixed(1)}% host util · vCPU seats ${vcpuUsed.toFixed(1)}/${vcpuTotal.toFixed(1)}</div>`;
    const vramEl = document.getElementById('vre-num-vram');
    if (vramEl) vramEl.innerHTML = `${fmtBytes(vramUsed)} <span class="muted" style="font-size:.85rem;font-weight:500">/ ${fmtBytes(vramTotal)}</span><div class="muted" style="font-size:.8rem;font-weight:500">${vramP.toFixed(0)}% seats · physical ${fmtBytes(vpsActual || ramUsed)}</div>`;
    const vcpuEl = document.getElementById('vre-num-vcpu');
    if (vcpuEl) vcpuEl.innerHTML = `${vcpuUsed.toFixed(1)} <span class="muted" style="font-size:.85rem;font-weight:500">/ ${vcpuTotal.toFixed(1)} vCPU</span><div class="muted" style="font-size:.8rem;font-weight:500">${vcpuP.toFixed(0)}% seats · host ${cpuUtil.toFixed(1)}% util</div>`;
    const zramEl = document.getElementById('vre-num-zram');
    if (zramEl) {
      if (!cfg?.zram?.enabled) {
        zramEl.innerHTML = `Off`;
      } else if (!zramActiveLogical) {
        zramEl.innerHTML = `Unavailable<div class="muted" style="font-size:.8rem;font-weight:500">configured ${cfg.zram.size_mb || 0} MiB · kernel device not active</div>`;
      } else {
        zramEl.innerHTML = `${fmtBytes(zramUsed || zramOrig)} <span class="muted" style="font-size:.85rem;font-weight:500">/ ${fmtBytes(zramActiveLogical)}</span><div class="muted" style="font-size:.8rem;font-weight:500">compressed ${fmtBytes(zramComp)} · orig ${fmtBytes(zramOrig)}</div>`;
      }
    }

    setMeter('vre-bar-ram', ramP);
    setMeter('vre-bar-cpu', cpuP);
    setMeter('vre-bar-vram', vramP);
    setMeter('vre-bar-vcpu', vcpuP);
    setMeter('vre-bar-zram', zramActiveLogical ? zramP : 0);
    drawDonut('vre-donut-ram', ramP, '#69bafa');
    drawDonut('vre-donut-cpu', cpuP, '#f0b429');
    drawDonut('vre-donut-vram', vramP, '#30c7b7');
    drawDonut('vre-donut-vcpu', vcpuP, '#a78bfa');
    drawDonut('vre-donut-zram', zramActiveLogical ? zramP : 0, '#f06475');

    // --- dedicated vRAM page ---
    const vramFree = Math.max(0, vramTotal - vramUsed);
    setText('vre-vram-card-used', fmtBytes(vramUsed));
    setText('vre-vram-card-pool', fmtBytes(vramTotal));
    setText('vre-vram-card-free', fmtBytes(vramFree));
    setText('vre-vram-card-phys', `${fmtBytes(ramUsed)} / ${fmtBytes(ramTotal)}`);
    setText('vre-vram-card-pool-sub', `factor ${cfg?.vram_pool?.factor ?? '-'}× · VPS actual ${fmtBytes(vpsActual)}`);
    setText('vre-vram-card-phys-sub', `${ramP.toFixed(0)}% physical used · avail ${fmtBytes(t.mem_available || 0)}`);
    setText('vre-vram-numbers', `${fmtBytes(vramUsed)} seats · ${fmtBytes(vramFree)} free · ${fmtBytes(vramTotal)} pool`);
    setText('vre-vram-bar-caption', `${vramP.toFixed(1)}% of virtual RAM seats in use`);
    setMeter('vre-vram-page-bar', vramP);
    drawDonut('vre-vram-page-donut', vramP, '#30c7b7', 120);

    // --- dedicated vCPU page ---
    const vcpuFree = Math.max(0, vcpuTotal - vcpuUsed);
    setText('vre-vcpu-card-used', vcpuUsed.toFixed(1));
    setText('vre-vcpu-card-pool', vcpuTotal.toFixed(1));
    setText('vre-vcpu-card-free', vcpuFree.toFixed(1));
    setText('vre-vcpu-card-phys', `${cpuBusy.toFixed(1)} / ${cpuCores.toFixed(1)}`);
    setText('vre-vcpu-card-pool-sub', `factor ${cfg?.vcpu_pool?.factor ?? '-'}×`);
    setText('vre-vcpu-card-phys-sub', `${cpuUtil.toFixed(1)}% host util (busy cores)`);
    setText('vre-vcpu-numbers', `${vcpuUsed.toFixed(1)} seats · ${vcpuFree.toFixed(1)} free · ${vcpuTotal.toFixed(1)} pool`);
    setText('vre-vcpu-bar-caption', `${vcpuP.toFixed(1)}% of virtual CPU seats in use`);
    setMeter('vre-vcpu-page-bar', vcpuP);
    drawDonut('vre-vcpu-page-donut', vcpuP, '#a78bfa', 120);

    // --- dedicated ZRAM page ---
    const ratio = zramComp > 0 ? (zramOrig / zramComp) : 0;
    setText('vre-zram-card-size', zramActiveLogical ? fmtBytes(zramActiveLogical) : (cfg?.zram?.enabled ? `${cfg.zram.size_mb || 0} MiB (unavailable)` : 'Off'));
    setText('vre-zram-card-algo', cfg?.zram?.enabled ? `algo ${(cfg.zram.algorithm || 'lz4').toUpperCase()}` : 'disabled');
    setText('vre-zram-card-orig', fmtBytes(zramOrig));
    setText('vre-zram-card-comp', fmtBytes(zramComp));
    setText('vre-zram-card-ratio', ratio > 0 ? `${ratio.toFixed(2)}× compression` : 'no data yet');
    setText('vre-zram-card-mem', fmtBytes(zramUsed));
    setText('vre-zram-numbers', zramActiveLogical
      ? `${fmtBytes(zramOrig)} stored → ${fmtBytes(zramComp)} compressed on ${fmtBytes(zramActiveLogical)}`
      : (cfg?.zram?.enabled ? 'Configured, but kernel zram device is not active on workers' : 'ZRAM Kernel Integration is off'));
    setText('vre-zram-bar-caption', zramActiveLogical ? `${zramP.toFixed(1)}% of device capacity (by mem used)` : (cfg?.zram?.enabled ? 'No active zram device (module/host unsupported)' : 'ZRAM disabled'));
    setMeter('vre-zram-page-bar', zramActiveLogical ? zramP : 0);
    drawDonut('vre-zram-page-donut', zramActiveLogical ? zramP : 0, '#f06475', 120);

    const hist = pushSample({
      at: Date.now(),
      ramUsedGiB: ramUsed / (1 << 30),
      vramUsedGiB: vramUsed / (1 << 30),
      vcpuUsed: vcpuUsed,
      cpuPct: cpuUtil,
      zramCompGiB: zramComp / (1 << 30),
      zramOrigGiB: zramOrig / (1 << 30)
    });
    drawSpark('vre-spark', hist, [
      { key: 'ramUsedGiB', color: '#69bafa' },
      { key: 'vramUsedGiB', color: '#30c7b7' },
      { key: 'cpuPct', color: '#f0b429' }
    ], 160);
    drawSpark('vre-vram-spark', hist, [
      { key: 'vramUsedGiB', color: '#30c7b7', area: true },
      { key: 'ramUsedGiB', color: '#69bafa' }
    ], 140);
    drawSpark('vre-vcpu-spark', hist, [
      { key: 'vcpuUsed', color: '#a78bfa', area: true },
      { key: 'cpuPct', color: '#f0b429' }
    ], 140);
    drawSpark('vre-zram-spark', hist, [
      { key: 'zramCompGiB', color: '#f06475', area: true },
      { key: 'zramOrigGiB', color: '#f0b429' }
    ], 140);
  }

  function setText(id, text) {
    const el = document.getElementById(id);
    if (el) el.textContent = text;
  }

  async function load() {
    setMsg('');
    try {
      const gate = await api('GET', '/api/vre/gate');
      if (!gate.enabled) {
        setMsg('VRE is not enabled for this installation (CLOFIX_VRE_ENABLED).', 'warn');
        return;
      }
      const cfg = await api('GET', '/api/vre/settings');
      lastLoadedCfg = cfg || {};
      fillForm(cfg);

      const data = await api('GET', '/api/vre/overview');
      const overviewCfg = data.config || cfg;
      lastLoadedCfg = overviewCfg || lastLoadedCfg;
      fillForm(overviewCfg);
      const workers = data.workers || [];
      const totals = data.totals || {};
      renderMetrics(totals, overviewCfg);

      const workerColsAll = [
        { label: 'Worker', cell: w => w.worker_id || '' },
        { label: 'Status', cell: w => w.status || '' },
        { label: 'Host RAM', cell: w => {
          const used = Number(w.ram_used) || Math.max(0, (Number(w.ram_total) || 0) - (Number(w.mem_available) || 0));
          return `${fmtBytes(used)} / ${fmtBytes(w.ram_total)}`;
        }},
        { label: 'VPS RAM', cell: w => fmtBytes(w.vps_actual_ram || 0) },
        { label: 'vRAM seats', cell: w => `${fmtBytes(w.alloc_ram)} / ${fmtBytes(w.virtual_ram)}` },
        { label: 'CPU util', cell: w => {
          const cores = Number(w.cpu_cores) || 0;
          const busy = Number(w.cpu_busy) || ((Number(w.cpu_util) || 0) * cores);
          return `${busy.toFixed(1)} / ${cores.toFixed(1)} (${((Number(w.cpu_util) || 0) * 100).toFixed(1)}%)`;
        }},
        { label: 'vCPU seats', cell: w => `${Number(w.alloc_cpu || 0).toFixed(1)} / ${Number(w.virtual_cpu || 0).toFixed(1)}` },
        { label: 'ZRAM', cell: w => zramLabel(w, overviewCfg) },
        { label: 'PSI', cell: w => `mem ${Number(w.psi_mem_some10 || 0).toFixed(1)}% · cpu ${Number(w.psi_cpu_some10 || 0).toFixed(1)}%` },
        { label: 'Opt', cell: w => w.opt_status || (overviewCfg.optimization?.paused ? 'paused' : (overviewCfg.optimization?.enabled === false ? 'off' : '—')) }
      ];
      fillWorkerTable('vre-workers-table', workers, workerColsAll);
      fillWorkerTable('vre-vram-workers-table', workers, [
        { label: 'Worker', cell: w => w.worker_id || '' },
        { label: 'Status', cell: w => w.status || '' },
        { label: 'Host RAM', cell: w => {
          const used = Number(w.ram_used) || Math.max(0, (Number(w.ram_total) || 0) - (Number(w.mem_available) || 0));
          return `${fmtBytes(used)} / ${fmtBytes(w.ram_total)} (${pct(used, w.ram_total).toFixed(0)}%)`;
        }},
        { label: 'VPS cgroup', cell: w => fmtBytes(w.vps_actual_ram || 0) },
        { label: 'vRAM seats', cell: w => fmtBytes(w.alloc_ram) },
        { label: 'vRAM pool', cell: w => fmtBytes(w.virtual_ram) },
        { label: 'Seats %', cell: w => `${pct(w.alloc_ram, w.virtual_ram).toFixed(0)}%` },
        { label: 'Available', cell: w => fmtBytes(Math.max(0, (Number(w.virtual_ram) || 0) - (Number(w.alloc_ram) || 0))) }
      ]);
      fillWorkerTable('vre-vcpu-workers-table', workers, [
        { label: 'Worker', cell: w => w.worker_id || '' },
        { label: 'Status', cell: w => w.status || '' },
        { label: 'Busy cores', cell: w => {
          const cores = Number(w.cpu_cores) || 0;
          const busy = Number(w.cpu_busy) || ((Number(w.cpu_util) || 0) * cores);
          return `${busy.toFixed(1)} / ${cores.toFixed(1)}`;
        }},
        { label: 'Host util', cell: w => `${((Number(w.cpu_util) || 0) * 100).toFixed(1)}%` },
        { label: 'vCPU seats', cell: w => Number(w.alloc_cpu || 0).toFixed(1) },
        { label: 'vCPU pool', cell: w => Number(w.virtual_cpu || 0).toFixed(1) },
        { label: 'Seats %', cell: w => `${pct(w.alloc_cpu, w.virtual_cpu).toFixed(0)}%` },
        { label: 'Available', cell: w => Math.max(0, (Number(w.virtual_cpu) || 0) - (Number(w.alloc_cpu) || 0)).toFixed(1) }
      ]);
      fillWorkerTable('vre-zram-workers-table', workers, [
        { label: 'Worker', cell: w => w.worker_id || '' },
        { label: 'Status', cell: w => w.status || '' },
        { label: 'State', cell: w => zramLabel(w, overviewCfg) },
        { label: 'Device', cell: w => w.zram_logical ? fmtBytes(w.zram_logical) : (overviewCfg.zram?.enabled ? `${overviewCfg.zram.size_mb || 0} MiB cfg` : '—') },
        { label: 'Original', cell: w => fmtBytes(w.zram_original) },
        { label: 'Compressed', cell: w => fmtBytes(w.zram_compressed) },
        { label: 'Mem used', cell: w => fmtBytes(w.zram_used) },
        { label: 'Ratio', cell: w => {
          const o = Number(w.zram_original) || 0, c = Number(w.zram_compressed) || 0;
          return c > 0 ? `${(o / c).toFixed(2)}×` : '-';
        }}
      ]);

      let allocR = 0, virtR = 0, allocC = 0, virtC = 0;
      workers.forEach(w => { allocR += w.alloc_ram || 0; virtR += w.virtual_ram || 0; allocC += w.alloc_cpu || 0; virtC += w.virtual_cpu || 0; });
      const vs = document.getElementById('vre-vram-summary');
      if (vs) vs.textContent = `Fleet allocated ${fmtBytes(allocR)} of ${fmtBytes(virtR)} virtual RAM (factor ${overviewCfg.vram_pool?.factor ?? '-'}×).`;
      const cs = document.getElementById('vre-vcpu-summary');
      if (cs) cs.textContent = `Fleet allocated ${allocC.toFixed(1)} of ${virtC.toFixed(1)} virtual CPU (factor ${overviewCfg.vcpu_pool?.factor ?? '-'}×).`;
      const zs = document.getElementById('vre-zram-summary');
      const anyZramActive = workers.some(w => w.zram_active && Number(w.zram_logical) > 0);
      if (zs) {
        if (!overviewCfg.zram?.enabled) zs.textContent = 'ZRAM Kernel Integration off';
        else if (!anyZramActive) zs.textContent = `ZRAM configured (${overviewCfg.zram.size_mb || 0} MiB · ${(overviewCfg.zram.algorithm || 'lz4').toUpperCase()}) but no active kernel device on workers`;
        else zs.textContent = `ZRAM active · ${overviewCfg.zram.size_mb || 0} MiB · ${(overviewCfg.zram.algorithm || 'lz4').toUpperCase()}`;
      }
      const badges = document.getElementById('vre-opt-badges');
      const autoOn = overviewCfg.optimize_ram !== false && overviewCfg.optimization?.enabled !== false && !overviewCfg.optimization?.paused;
      const zramBadge = !overviewCfg.zram?.enabled
        ? optBadge(false, 'ZRAM', 'off')
        : (anyZramActive ? optBadge(true, 'ZRAM', 'on') : optBadge(false, 'ZRAM', 'unavailable'));
      if (badges) badges.innerHTML = zramBadge + optBadge(overviewCfg.optimize_ram !== false, 'RAM Optimization') + optBadge(overviewCfg.optimize_cpu !== false, 'CPU Optimization') + optBadge(autoOn, 'Auto Optimize') + optBadge(overviewCfg.optimization?.advanced?.enabled !== false, 'Advanced V2');
      renderOptimization(data, overviewCfg);
      await loadAdvancedCaps();

      const vps = await api('GET', '/api/vre/vps');
      const vt = document.getElementById('vre-vps-table');
      if (vt) {
        vt.innerHTML = '<thead><tr><th>VPS</th><th>Worker</th><th>State</th><th>RAM</th><th>CPU</th></tr></thead><tbody></tbody>';
        const tb = vt.querySelector('tbody');
        (vps || []).forEach(i => {
          const tr = document.createElement('tr');
          tr.innerHTML = `<td>${i.id || ''}</td><td>${i.worker_id || ''}</td><td>${i.state || ''}</td><td>${i.ram_mb || 0} MiB</td><td>${i.cpu || 0}</td>`;
          tb.appendChild(tr);
        });
      }
      const otb = document.getElementById('vre-opt-vps-table')?.querySelector('tbody');
      if (otb) {
        otb.innerHTML = '';
        const disabled = new Set((overviewCfg.optimization?.disabled_vps || []).map(String));
        (vps || []).forEach(i => {
          const tr = document.createElement('tr');
          const on = !disabled.has(String(i.id));
          tr.innerHTML = `<td>${i.id || ''}</td><td>${i.worker_id || ''}</td><td>${i.state || ''}</td><td>${i.ram_mb || 0} MiB</td><td>${i.cpu || 0}</td><td><label class="check-row"><input type="checkbox" data-opt-vps="${i.id || ''}" ${on ? 'checked' : ''}> proactive</label></td>`;
          otb.appendChild(tr);
        });
      }
      const hist = data.history || [];
      const ht = document.getElementById('vre-history-table');
      if (ht) {
        ht.innerHTML = '<thead><tr><th>When</th><th>Action</th><th>Actor</th><th>Summary</th></tr></thead><tbody></tbody>';
        const tb = ht.querySelector('tbody');
        hist.slice().reverse().forEach(h => {
          const tr = document.createElement('tr');
          tr.innerHTML = `<td>${h.at || ''}</td><td>${h.action || ''}</td><td>${h.actor || ''}</td><td>${h.summary || ''}</td>`;
          tb.appendChild(tr);
        });
      }
    } catch (e) {
      setMsg(e.message || String(e), 'warn');
    }
  }

  function disabledVPSFromTable() {
    const disabled = [];
    document.querySelectorAll('[data-opt-vps]').forEach(el => {
      if (!el.checked && el.getAttribute('data-opt-vps')) disabled.push(el.getAttribute('data-opt-vps'));
    });
    return disabled;
  }

  function advancedFormConfig(baseAdv) {
    const prev = baseAdv || {};
    return {
      enabled: !!document.getElementById('vre-adv-enabled')?.checked,
      workload_profile: document.getElementById('vre-adv-workload')?.value || 'general',
      allow_host_wide_changes: !!document.getElementById('vre-adv-allow-host')?.checked,
      allow_ksm: !!document.getElementById('vre-adv-allow-ksm')?.checked,
      allow_ksm_cross_tenant: false,
      allow_damon_reclaim: !!document.getElementById('vre-adv-allow-damon')?.checked,
      allow_thp_host: !!prev.allow_thp_host,
      allow_swappiness_host: !!prev.allow_swappiness_host,
      allow_compaction: !!document.getElementById('vre-adv-allow-compact')?.checked,
      allow_irq_affinity: !!prev.allow_irq_affinity,
      allow_cpufreq: !!prev.allow_cpufreq,
      allow_zram_recompress: !!document.getElementById('vre-adv-allow-zram-recomp')?.checked,
      trusted_vps: prev.trusted_vps || [],
      max_optimizer_cpu_pct: prev.max_optimizer_cpu_pct || 5,
      max_optimizer_rss_mb: prev.max_optimizer_rss_mb || 128,
      max_scan_pages: Number(document.getElementById('vre-adv-max-scan')?.value) || 1024,
      min_benefit_mb: Number(document.getElementById('vre-adv-min-benefit')?.value) || 16,
      swappiness_min: prev.swappiness_min || 10,
      swappiness_max: prev.swappiness_max || 60,
      capabilities: prev.capabilities || {}
    };
  }

  function optFormConfig(base) {
    const cur = (base && base.optimization) || {};
    const enabledEl = document.getElementById('vre-opt-enabled');
    return {
      enabled: enabledEl ? !!enabledEl.checked : (cur.enabled !== false),
      paused: !!cur.paused,
      mode: document.getElementById('vre-opt-mode')?.value || 'balanced',
      interval_sec: Number(document.getElementById('vre-opt-interval-custom')?.value) || 0,
      max_reclaim_mb: Number(document.getElementById('vre-opt-max-reclaim')?.value) || 128,
      max_concurrent_reclaims: cur.max_concurrent_reclaims || 2,
      min_reclaim_interval_sec: cur.min_reclaim_interval_sec || 30,
      vps_cooldown_sec: cur.vps_cooldown_sec || 120,
      max_psi_mem: Number(document.getElementById('vre-opt-psi-mem')?.value) || 25,
      max_psi_cpu: Number(document.getElementById('vre-opt-psi-cpu')?.value) || 40,
      max_swap_activity: cur.max_swap_activity || 50,
      host_free_skip_mb: Number(document.getElementById('vre-opt-host-free-skip')?.value) || 1024,
      backoff_sec: cur.backoff_sec || 120,
      disabled_vps: disabledVPSFromTable(),
      force_run_seq: cur.force_run_seq || 0,
      advanced: advancedFormConfig(cur.advanced)
    };
  }

  let lastLoadedCfg = {};

  function formConfig() {
    return {
      enabled: true,
      vram_pool: { factor: Number(document.getElementById('vre-vram-factor').value) },
      vcpu_pool: { factor: Number(document.getElementById('vre-vcpu-factor').value) },
      host_reserve_mb: Number(document.getElementById('vre-host-reserve').value),
      max_psi_mem: Number(document.getElementById('vre-max-psi').value),
      optimize_interval_sec: Number(document.getElementById('vre-opt-interval').value),
      keep_seat_when_stopped: document.getElementById('vre-keep-seat').checked,
      optimize_ram: document.getElementById('vre-optimize-ram').checked,
      optimize_cpu: document.getElementById('vre-optimize-cpu').checked,
      optimization: optFormConfig(lastLoadedCfg),
      zram: {
        enabled: document.getElementById('vre-zram-enabled').checked,
        size_mb: Number(document.getElementById('vre-zram-size').value) || 0,
        mem_limit_mb: Number(document.getElementById('vre-zram-mem-limit')?.value) || 0,
        algorithm: document.getElementById('vre-zram-algo').value || 'lz4',
        priority: 100
      }
    };
  }

  document.getElementById('vre-refresh')?.addEventListener('click', load);
  document.getElementById('vre-settings-form')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const saved = await api('POST', '/api/vre/apply', formConfig());
      fillForm(saved);
      setMsg(`Applied: vRAM ${saved.vram_pool?.factor}× · vCPU ${saved.vcpu_pool?.factor}×`, 'ok');
      await load();
    } catch (e) { setMsg(e.message || String(e), 'warn'); }
  });
  document.getElementById('vre-opt-form')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const cur = await api('GET', '/api/vre/settings');
      lastLoadedCfg = cur || {};
      const saved = await api('PUT', '/api/vre/optimization', optFormConfig(cur));
      lastLoadedCfg = { ...(cur || {}), optimization: saved };
      fillForm(lastLoadedCfg);
      setMsg(`Optimization policy saved (${saved.mode}).`, 'ok');
      await load();
    } catch (e) { setMsg(e.message || String(e), 'warn'); }
  });
  document.getElementById('vre-opt-now')?.addEventListener('click', async () => {
    try {
      const r = await api('POST', '/api/vre/optimization/run', {});
      setMsg(`Optimize Now queued (seq ${r.force_run_seq}).`, 'ok');
      await load();
    } catch (e) { setMsg(e.message || String(e), 'warn'); }
  });
  document.getElementById('vre-opt-pause')?.addEventListener('click', async () => {
    try {
      await api('POST', '/api/vre/optimization/pause', {});
      setMsg('Optimization paused.', 'ok');
      await load();
    } catch (e) { setMsg(e.message || String(e), 'warn'); }
  });
  document.getElementById('vre-opt-resume')?.addEventListener('click', async () => {
    try {
      await api('POST', '/api/vre/optimization/resume', {});
      setMsg('Optimization resumed.', 'ok');
      await load();
    } catch (e) { setMsg(e.message || String(e), 'warn'); }
  });
  document.getElementById('vre-adv-form')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const cur = await api('GET', '/api/vre/settings');
      lastLoadedCfg = cur || {};
      const opt = optFormConfig(cur);
      const saved = await api('PUT', '/api/vre/optimization', opt);
      lastLoadedCfg = { ...(cur || {}), optimization: saved };
      fillForm(lastLoadedCfg);
      setMsg('Advanced Optimization policy saved.', 'ok');
      await loadAdvancedCaps();
      await load();
    } catch (e) { setMsg(e.message || String(e), 'warn'); }
  });
  document.getElementById('vre-adv-refresh-caps')?.addEventListener('click', async () => {
    try {
      await loadAdvancedCaps();
      setMsg('Capabilities refreshed.', 'ok');
    } catch (e) { setMsg(e.message || String(e), 'warn'); }
  });
  document.getElementById('vre-reset')?.addEventListener('click', async () => {
    try {
      const saved = await api('POST', '/api/vre/reset', {});
      fillForm(saved);
      setMsg('Reset to defaults.', 'ok');
      await load();
    } catch (e) { setMsg(e.message || String(e), 'warn'); }
  });
  document.getElementById('vre-rollback')?.addEventListener('click', async () => {
    try {
      const saved = await api('POST', '/api/vre/rollback', {});
      fillForm(saved);
      setMsg('Rolled back.', 'ok');
      await load();
    } catch (e) { setMsg(e.message || String(e), 'warn'); }
  });

  if (window.applySettingsNav) window.applySettingsNav();
  load();
  pollTimer = setInterval(load, 8000);
  window.addEventListener('beforeunload', () => { if (pollTimer) clearInterval(pollTimer); });
})();
